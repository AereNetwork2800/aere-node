/*
 * Copyright contributors to Besu / AERE Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconSigner;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.quality.Strictness;

/**
 * D-141. THE SECOND HALF OF THE FLEET-RESTART CHAIN DEATH: the heard seals themselves.
 *
 * <p>MEASURED ON A NETWORK FIRST, NOT ASSUMED. With the anchor armed at K&gt;0, a SIMULTANEOUS
 * restart of all seven validators kills the chain permanently (rehearsal
 * repetitie-activare-2026-08-05, isolated chain 330858). The FIRST half of that deadlock was the
 * registry, repaired the same day: it now activates at start-up from chain-head state, and all
 * seven nodes reported "anchor activation at STARTUP from head state: SUCCEEDED". The chain died
 * anyway. The refusal only changed shape, from "registry address-bound=false" to "registry
 * address-bound=TRUE ... Heard 0 seal(s)", frozen 150 s then 298 s.
 *
 * <p>THE SECOND CIRCLE. The Falcon seals over M(head) travel on nothing but the Commit messages of
 * the head block, and those are never replayed after a restart. They exist nowhere else: the head's
 * own header carries a certificate over its PARENT, not over itself. So every node came back holding
 * zero seals, none could reach K, none could propose, and therefore none ever sent another Commit
 * for another node to hear. Seals come from Commits, Commits come from proposals, proposals need
 * seals.
 *
 * <p>WHAT THIS CLASS MEASURES, one test per link, with the causal chain driven in BOTH directions so
 * that "refuses" is never satisfied by a producer that always refuses:
 *
 * <ol>
 *   <li>{@link #restartWithNoFileIsTheMeasuredDeadlockAndTheFileIsTheWayOut()} - the whole thing
 *       end to end: the same node, the same head, the same K. Without the file the producer throws;
 *       with the file restored it produces a K-seal certificate whose digest matches. This is the
 *       chain death and its exit, in one method.
 *   <li>{@link #aForgedSealInTheFileIsRejectedAtReadAndNeverEntersTheCache()} - THE SECURITY
 *       PROPERTY, and the test the build-time negative control turns RED. Three shapes of forgery in
 *       one file: a signature over the wrong message, random bytes, and a genuine seal re-labelled
 *       under someone else's index. None survives, and the genuine ones alongside them do.
 *   <li>{@link #aCorruptFileDoesNotStopTheNode()} - truncated, random, empty, a directory where the
 *       file should be. Every one of them yields an empty cache and no exception.
 *   <li>{@link #aFileFromAnotherHeightOrAnotherChainIsIgnored()} - the binding checks, before a
 *       single signature is verified.
 *   <li>{@link #theWriteIsAtomicUnderAConcurrentReader()} - a reader hammering the file across 120
 *       writes never observes a partial file.
 *   <li>{@link #thePathComesFromTheDataDirectory()} - the path is derived, never configured.
 *   <li>{@link #whatOneWriteCostsAgainstTheBlockInterval()} - the price of doing this on the
 *       consensus thread, as a number rather than as a hope.
 * </ol>
 *
 * <p>NOT MEASURED here, and named so it is not read as covered: that seven live nodes recover from a
 * real simultaneous restart with a binary built from this tree. That needs the rehearsal network and
 * is separate evidence. This class measures every decision that recovery depends on.
 */
// The D-141 label is our internal finding id. It names a fact about this
// code, not anything outside it.
public class PqSealPersistenceTest {

  /** Anchor activation height H. */
  private static final long H = 1_000L;

  /** Seal-attachment height, comfortably below H. */
  private static final long ATTACH = 900L;

  /** Height from which the staged threshold K is in force. */
  private static final long K_AT = H + 10L;

  /** The founder's decision of 2026-08-05: N=7 stays, and K=3 is the value with full margin. */
  private static final int K = 3;

  private static final int N = 7;

  private static final long CHAIN_ID = 2_800L;

  /** Measured block interval on the live chain, in milliseconds. */
  private static final long BLOCK_INTERVAL_MS = 523L;

  @TempDir private Path tmp;

  /** Stands in for the node's data directory, which is where the real path comes from. */
  private Path dataDirectory;

  private final List<Address> validators = new ArrayList<>();
  private final List<FalconPrivateKeyParameters> privateKeys = new ArrayList<>();
  private BlockHeader head;
  private ProtocolContext context;
  private BftExtraData base;

  @BeforeEach
  public void setUp() throws Exception {
    dataDirectory = Files.createDirectories(tmp.resolve("besu-data"));

    // AERE D-146 (2026-08-06): v2, proof-bound, bound at H. See PqV2Fixture.
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest =
        new StringBuilder("{\"config\":{\"aereFalconRegistry\":{")
            .append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
    for (int i = 0; i < N; i++) {
      privateKeys.add(PqV2Fixture.privateKey(i));
      validators.add(PqV2Fixture.address(i));
      final byte[] anchoredRow = PqV2Fixture.anchorPreimageRow(i);
      kd.update(anchoredRow, 0, anchoredRow.length);
      manifest.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, H));
    }
    final byte[] anchoredHash = new byte[32];
    kd.doFinal(anchoredHash, 0);
    manifest
        .append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x")
        .append(Bytes.wrap(anchoredHash).toUnprefixedHexString())
        .append("\"}}}}");
    final Path genesisPath = tmp.resolve("genesis-registry.json");
    Files.writeString(genesisPath, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesisPath.toAbsolutePath().toString());
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));

    resetFalconSingleton();
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0, K_AT, K), OptionalInt.empty(), false));

    head = new BlockHeaderTestFixture().number(K_AT + 20L).buildHeader();
    context = contextWith(validators);
    base =
        new BftExtraData(
            Bytes32.ZERO,
            Collections.emptyList(),
            Optional.empty(),
            0,
            validators,
            Collections.emptyList(), java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND);
  }

  @AfterEach
  public void tearDown() throws Exception {
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty("aere.falcon.attachBlock");
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
    resetFalconSingleton();
  }

  // -------------------------------------------------------------------------------------------
  // 1. The chain death, and its exit, in one method.
  // -------------------------------------------------------------------------------------------

  @Test
  public void restartWithNoFileIsTheMeasuredDeadlockAndTheFileIsTheWayOut() {
    // Fixture control: without a genuinely armed registry every assertion below would be about
    // nothing at all.
    assertThat(FalconSealSupport.instance().genesisAnchored()).isTrue();
    assertThat(FalconSealSupport.instance().addressBound()).isTrue();
    assertThat(FalconSealSupport.instance().registrySize()).isEqualTo(N);

    // --- BEFORE THE RESTART. The node is running, persistence is on, and it hears K Commits for
    //     its head exactly the way QbftRound.pqCacheHeardSeals feeds them in.
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    final Path file = PqSealStore.fileIn(dataDirectory);
    for (int i = 0; i < K; i++) {
      PqSealCache.instance().record(head.getNumber(), head.getHash(), 0, List.of(genuineSeal(i)));
    }
    assertThat(file).exists();
    assertThat(PqSealCache.instance().sealCount(head.getHash())).isEqualTo(K);

    // --- THE RESTART. A fresh process: the map is gone, the file is not. Nothing else changes.
    PqSealCache.instance().clear();
    assertThat(PqSealCache.instance().sealCount(head.getHash()))
        .describedAs("the in-memory map does not survive a restart, which is the whole problem")
        .isZero();

    // --- THE DEADLOCK, as measured on the seven-node network. Without the file this is terminal:
    //     no proposal means no Commit, and no Commit means no seal, for ever.
    assertThatThrownBy(() -> PqAnchorProducer.apply(base, head, context))
        .describedAs(
            "the measured chain death: a restarted node holds no seals over M(head), so it cannot "
                + "assemble a certificate and cannot propose")
        .isInstanceOf(PqAnchorNotReadyException.class)
        .hasMessageContaining("Heard 0 seal(s)");

    // --- THE REPAIR. One read, every seal re-verified, and the same producer on the same inputs
    //     now produces a certificate. This is the ONLY thing the start-up code adds.
    final int restored =
        PqSealCache.instance()
            .restoreFromDisk(
                head.getNumber(), head.getHash(), PqSignerRegistry.falconSealSupport());
    assertThat(restored).isEqualTo(K);
    assertThat(PqSealCache.instance().sealCount(head.getHash())).isEqualTo(K);

    final BftExtraData produced = PqAnchorProducer.apply(base, head, context);
    assertThat(produced.getFalconSeals())
        .describedAs("the restarted node can propose again, carrying a K=%d certificate", K)
        .hasSize(K);
    assertThat(PqAnchor.hasStrictlyIncreasingIndices(produced.getFalconSeals())).isTrue();
    assertThat(produced.getVanityData())
        .describedAs("and the anchor digest is the one the validator side will recompute")
        .isEqualTo(
            PqAnchor.anchorDigest(
                CHAIN_ID,
                head.getNumber(),
                head.getHash().getBytes(),
                PqAnchor.sortedByIndex(produced.getFalconSeals())));
  }

  // -------------------------------------------------------------------------------------------
  // 2. THE SECURITY PROPERTY. This is the test the build-time negative control turns RED.
  // -------------------------------------------------------------------------------------------

  /**
   * Persisting seals is only defensible because a seal is SELF-AUTHENTICATING: it is re-verified at
   * read, against the anchored registry, over M rebuilt from the head this process just loaded. If
   * that were not so, the file would be exactly defect A8 in another coat - state believed because
   * it sits in a file a node can be pointed at.
   *
   * <p>Three shapes of forgery are in the one file, because "a forged seal" is not one thing:
   *
   * <ol>
   *   <li>index 3, a REAL Falcon signature by validator 3, but over another block's M. This is the
   *       replay an attacker with access to any past Commit traffic actually has.
   *   <li>index 4, random bytes of exactly the right length. The cheapest forgery there is.
   *   <li>index 5, validator 0's GENUINE signature over the right M, re-labelled as index 5. This
   *       one is the reason index alone can never be the check: the bytes are valid, the claim is
   *       not.
   * </ol>
   */
  @Test
  public void aForgedSealInTheFileIsRejectedAtReadAndNeverEntersTheCache() throws Exception {
    final List<FalconSeal> genuine = List.of(genuineSeal(0), genuineSeal(1), genuineSeal(2));

    final Bytes32 anotherBlocksMessage =
        PqAnchor.commitMessage(CHAIN_ID, head.getNumber() - 1L, Bytes32.leftPad(Bytes.of(9)));
    final byte[] randomBytes = new byte[genuine.get(0).getSignature().size()];
    SecureRandomProvider.createSecureRandom().nextBytes(randomBytes);

    final List<FalconSeal> forged =
        List.of(
            new FalconSeal(3, Bytes.wrap(falconSign(privateKeys.get(3), anotherBlocksMessage))),
            new FalconSeal(4, Bytes.wrap(randomBytes)),
            new FalconSeal(5, genuine.get(0).getSignature()));

    final List<FalconSeal> all = new ArrayList<>(genuine);
    all.addAll(forged);
    final Path file = PqSealStore.fileIn(dataDirectory);
    PqSealStore.writeAtomically(
        file,
        PqSealStore.encode(CHAIN_ID, head.getNumber(), head.getHash().getBytes(), all));
    assertThat(file).exists();

    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    final int restored =
        PqSealCache.instance()
            .restoreFromDisk(
                head.getNumber(), head.getHash(), PqSignerRegistry.falconSealSupport());

    assertThat(restored)
        .describedAs(
            "THE LOAD-BEARING ASSERTION. Six seals were in the file and only the three genuine ones "
                + "may come out. Delete the verify() call in PqSealStore and this line goes red, "
                + "which is exactly what the build-time negative control proves.")
        .isEqualTo(3);

    final List<FalconSeal> inCache =
        PqSealCache.instance().sealsFor(head.getNumber(), head.getHash(), 0);
    assertThat(inCache).hasSize(3);
    assertThat(inCache.stream().map(FalconSeal::getValidatorIndex))
        .describedAs("no forged index may reach the cache at all")
        .containsExactly(0, 1, 2);
    assertThat(inCache).containsExactlyInAnyOrderElementsOf(genuine);

    // And the genuine ones are not merely present, they are usable: the producer, which verifies
    // again at selection, accepts exactly these three. Without this half the test would be
    // satisfied by a reader that rejected everything.
    final BftExtraData produced = PqAnchorProducer.apply(base, head, context);
    assertThat(produced.getFalconSeals()).hasSize(K).containsExactlyElementsOf(genuine);
  }

  // -------------------------------------------------------------------------------------------
  // 3. A corrupt file must never be able to stop a node.
  // -------------------------------------------------------------------------------------------

  @Test
  public void aCorruptFileDoesNotStopTheNode() throws Exception {
    final Path file = PqSealStore.fileIn(dataDirectory);
    final byte[] good =
        PqSealStore.encode(
            CHAIN_ID,
            head.getNumber(),
            head.getHash().getBytes(),
            List.of(genuineSeal(0), genuineSeal(1), genuineSeal(2)));
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);

    // (a) no file at all: the ordinary first start.
    Files.deleteIfExists(file);
    assertRestoresNothingWithoutThrowing("no file at all");

    // (b) truncated halfway: a write interrupted by a machine that lost power. The atomic rename
    //     is what stops this from happening, and this is what would happen if it did anyway.
    Files.write(file, Arrays.copyOf(good, good.length / 2));
    assertRestoresNothingWithoutThrowing("truncated file");

    // (c) random bytes: a wrong file copied over it, or a corrupt sector.
    final byte[] noise = new byte[good.length];
    SecureRandomProvider.createSecureRandom().nextBytes(noise);
    Files.write(file, noise);
    assertRestoresNothingWithoutThrowing("random bytes");

    // (d) empty file.
    Files.write(file, new byte[0]);
    assertRestoresNothingWithoutThrowing("empty file");

    // (e) valid RLP, wrong domain: a file written for something else entirely.
    Files.write(file, Bytes.fromHexString("0xc50102030405").toArrayUnsafe());
    assertRestoresNothingWithoutThrowing("valid RLP, wrong shape");

    // (f) a DIRECTORY where the file should be. Not exotic: a mount gone wrong does this.
    Files.deleteIfExists(file);
    Files.createDirectory(file);
    assertRestoresNothingWithoutThrowing("a directory in place of the file");
    Files.delete(file);

    // And after all of that the node is still a working node: a good file still restores.
    Files.write(file, good);
    assertThat(
            PqSealCache.instance()
                .restoreFromDisk(
                    head.getNumber(), head.getHash(), PqSignerRegistry.falconSealSupport()))
        .describedAs(
            "positive control: without this line every assertion above would be satisfied by a "
                + "reader that can never read anything")
        .isEqualTo(3);
  }

  private void assertRestoresNothingWithoutThrowing(final String what) {
    PqSealCache.instance().clear();
    assertThatCode(
            () ->
                assertThat(
                        PqSealCache.instance()
                            .restoreFromDisk(
                                head.getNumber(),
                                head.getHash(),
                                PqSignerRegistry.falconSealSupport()))
                    .describedAs("%s must restore nothing", what)
                    .isZero())
        .describedAs("%s must not throw: a node that cannot read the file is a node with none", what)
        .doesNotThrowAnyException();
    assertThat(PqSealCache.instance().sealCount(head.getHash())).isZero();
  }

  // -------------------------------------------------------------------------------------------
  // 4. The binding checks, made before any signature is verified.
  // -------------------------------------------------------------------------------------------

  @Test
  public void aFileFromAnotherHeightOrAnotherChainIsIgnored() throws Exception {
    final Path file = PqSealStore.fileIn(dataDirectory);
    final List<FalconSeal> seals = List.of(genuineSeal(0), genuineSeal(1), genuineSeal(2));
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);

    // Same seals, but the file claims another height. They cannot help the proposer of head+1.
    PqSealStore.writeAtomically(
        file,
        PqSealStore.encode(CHAIN_ID, head.getNumber() - 1L, head.getHash().getBytes(), seals));
    assertRestoresNothingWithoutThrowing("a file from another height");

    // Same seals, another block hash at the right height: a fork of the same number.
    PqSealStore.writeAtomically(
        file,
        PqSealStore.encode(
            CHAIN_ID, head.getNumber(), Bytes32.leftPad(Bytes.of(7)), seals));
    assertRestoresNothingWithoutThrowing("a file for another block at the same height");

    // Another chain running the same binaries and possibly the same Falcon keys.
    PqSealStore.writeAtomically(
        file,
        PqSealStore.encode(442_807L, head.getNumber(), head.getHash().getBytes(), seals));
    assertRestoresNothingWithoutThrowing("a file from another chain");

    // Positive control for this method: the same three seals, correctly bound, do restore.
    PqSealStore.writeAtomically(
        file, PqSealStore.encode(CHAIN_ID, head.getNumber(), head.getHash().getBytes(), seals));
    PqSealCache.instance().clear();
    assertThat(
            PqSealCache.instance()
                .restoreFromDisk(
                    head.getNumber(), head.getHash(), PqSignerRegistry.falconSealSupport()))
        .isEqualTo(3);
  }

  // -------------------------------------------------------------------------------------------
  // 5. Atomicity, measured against a reader rather than asserted from the API docs.
  // -------------------------------------------------------------------------------------------

  @Test
  public void theWriteIsAtomicUnderAConcurrentReader() throws Exception {
    final Path file = PqSealStore.fileIn(dataDirectory);
    final List<FalconSeal> seals = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      seals.add(genuineSeal(i));
    }
    PqSealStore.writeAtomically(
        file, PqSealStore.encode(CHAIN_ID, head.getNumber(), head.getHash().getBytes(), seals));

    final AtomicBoolean stop = new AtomicBoolean(false);
    final AtomicInteger reads = new AtomicInteger();
    final AtomicInteger partialReads = new AtomicInteger();
    final Thread reader =
        new Thread(
            () -> {
              while (!stop.get()) {
                final List<FalconSeal> got =
                    PqSealStore.readVerified(
                        file,
                        CHAIN_ID,
                        head.getNumber(),
                        head.getHash(),
                        PqSignerRegistry.falconSealSupport());
                reads.incrementAndGet();
                if (got.isEmpty()) {
                  partialReads.incrementAndGet();
                }
              }
            });
    reader.setDaemon(true);
    reader.start();

    for (int round = 0; round < 120; round++) {
      final List<FalconSeal> subset = seals.subList(0, 1 + (round % N));
      PqSealStore.writeAtomically(
          file,
          PqSealStore.encode(CHAIN_ID, head.getNumber(), head.getHash().getBytes(), subset));
    }
    stop.set(true);
    reader.join(30_000L);

    assertThat(reads)
        .describedAs("fixture control: the reader must actually have run")
        .hasValueGreaterThan(0);
    assertThat(partialReads)
        .describedAs(
            "%s reads across 120 writes and not one saw a half-written file. Temp plus rename is "
                + "the reason; writing in place would have produced partial reads here.",
            reads.get())
        .hasValue(0);
    assertThat(dataDirectory.resolve(PqSealStore.TEMP_FILE_NAME))
        .describedAs("the temporary file must not be left behind")
        .doesNotExist();
  }

  // -------------------------------------------------------------------------------------------
  // 6. The path is DERIVED from the data directory, never separately configured.
  // -------------------------------------------------------------------------------------------

  @Test
  public void thePathComesFromTheDataDirectory() {
    assertThat(PqSealStore.fileIn(dataDirectory))
        .isEqualTo(dataDirectory.resolve(PqSealStore.FILE_NAME));

    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    assertThat(PqSealCache.instance().persistenceFile())
        .isEqualTo(dataDirectory.resolve(PqSealStore.FILE_NAME));

    final Path other = tmp.resolve("another-node");
    PqSealCache.instance().enablePersistence(other, CHAIN_ID);
    assertThat(PqSealCache.instance().persistenceFile())
        .describedAs("two nodes on one machine never share the file")
        .isEqualTo(other.resolve(PqSealStore.FILE_NAME))
        .isNotEqualTo(dataDirectory.resolve(PqSealStore.FILE_NAME));

    // A null data directory leaves persistence off rather than inventing a path.
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().enablePersistence(null, CHAIN_ID);
    assertThat(PqSealCache.instance().persistenceFile()).isNull();
    PqSealCache.instance().record(head.getNumber(), head.getHash(), 0, List.of(genuineSeal(0)));
    assertThat(PqSealCache.instance().sealCount(head.getHash()))
        .describedAs("with persistence off the cache still works exactly as before")
        .isEqualTo(1);
  }

  // -------------------------------------------------------------------------------------------
  // 7. The price, as a number.
  // -------------------------------------------------------------------------------------------

  /**
   * The write happens on the consensus thread, once per Commit heard, so its cost is a real
   * property of this change and not a footnote. Seven seals is the whole fleet.
   */
  @Test
  public void whatOneWriteCostsAgainstTheBlockInterval() throws Exception {
    final Path file = PqSealStore.fileIn(dataDirectory);
    final List<FalconSeal> seals = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      seals.add(genuineSeal(i));
    }
    final byte[] payload =
        PqSealStore.encode(CHAIN_ID, head.getNumber(), head.getHash().getBytes(), seals);

    final int rounds = 100;
    final long[] micros = new long[rounds];
    for (int i = 0; i < rounds; i++) {
      final long t0 = System.nanoTime();
      PqSealStore.writeAtomically(file, payload);
      micros[i] = (System.nanoTime() - t0) / 1_000L;
    }
    Arrays.sort(micros);
    final long median = micros[rounds / 2];
    final long p95 = micros[(int) (rounds * 0.95)];
    final long worst = micros[rounds - 1];

    // Printed so the number lands in the test XML and can be quoted as a measurement rather than
    // remembered as an impression.
    System.out.println(
        "AERE PERSISTENTA-SIGILII MEASURED: payload="
            + payload.length
            + " bytes for "
            + N
            + " seals; write median="
            + median
            + " us, p95="
            + p95
            + " us, worst="
            + worst
            + " us over "
            + rounds
            + " writes; fsync="
            + !"false".equalsIgnoreCase(System.getProperty(PqSealStore.PROPERTY_FSYNC))
            + "; block interval="
            + BLOCK_INTERVAL_MS
            + " ms.");

    assertThat(payload.length)
        .describedAs("seven Falcon-512 seals plus the binding fields")
        .isLessThan(16 * 1024);
    assertThat(median)
        .describedAs(
            "one write must cost far less than one block interval, or persisting on the consensus "
                + "thread would be trading a restart deadlock for a liveness cost")
        .isLessThan(BLOCK_INTERVAL_MS * 1_000L / 10L);
  }

  // -------------------------------------------------------------------------------------------
  // Helpers.
  // -------------------------------------------------------------------------------------------

  private FalconSeal genuineSeal(final int index) {
    final Bytes32 m = PqAnchor.commitMessage(CHAIN_ID, head.getNumber(), head.getHash().getBytes());
    return new FalconSeal(index, Bytes.wrap(falconSign(privateKeys.get(index), m)));
  }

  private static byte[] falconSign(final FalconPrivateKeyParameters key, final Bytes32 m) {
    final FalconSigner signer = new FalconSigner();
    signer.init(true, key);
    return signer.generateSignature(m.toArray());
  }

  private static ProtocolContext contextWith(final Collection<Address> validatorSet) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validatorSet);
    when(validatorProvider.getValidatorsAfterBlock(any())).thenReturn(validatorSet);
    final BftContext bftContext =
        mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bftContext.getValidatorProvider()).thenReturn(validatorProvider);
    when(bftContext.as(any())).thenReturn(bftContext);
    return new ProtocolContext.Builder().withConsensusContext(bftContext).build();
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }

  /**
   * D-330 (2026-09-03, testnet 28001): the main file followed the highest height HEARD, which was a
   * proposal that never imported (168032), so after a fleet-wide restart no node held the seals of
   * the head (168031). The previous slot keeps them one height longer.
   */
  @Test
  public void theSealsOfTheHeadSurviveTheStoreMovingToALaterHeightThatNeverImported() {
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    for (int i = 0; i < K; i++) {
      PqSealCache.instance().record(head.getNumber(), head.getHash(), 0, List.of(genuineSeal(i)));
    }
    // the fleet now hears commits for a NEXT block that will never import
    final BlockHeader next = new BlockHeaderTestFixture().number(head.getNumber() + 1L).buildHeader();
    final Bytes32 mNext = PqAnchor.commitMessage(CHAIN_ID, next.getNumber(), next.getHash().getBytes());
    final FalconSigner signer = new FalconSigner();
    signer.init(true, privateKeys.get(0));
    PqSealCache.instance()
        .record(next.getNumber(), next.getHash(), 0,
            List.of(new FalconSeal(0, Bytes.wrap(signer.generateSignature(mNext.toArray())))));
    assertThat(PqSealStore.previousFileIn(dataDirectory)).describedAs("the previous slot exists after the rotation").exists();
    // restart: memory gone, the main file holds the never-imported height
    PqSealCache.instance().clear();
    final int restored =
        PqSealCache.instance()
            .restoreFromDisk(head.getNumber(), head.getHash(), PqSignerRegistry.falconSealSupport());
    assertThat(restored).describedAs("the head's seals come back from the previous slot").isEqualTo(K);
    assertThat(PqAnchorProducer.apply(base, head, context).getFalconSeals()).hasSize(K);
  }
}
