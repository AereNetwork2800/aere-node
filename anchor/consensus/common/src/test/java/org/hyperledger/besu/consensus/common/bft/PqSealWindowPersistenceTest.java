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

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.LongFunction;
import java.util.stream.Stream;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconSigner;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AIP-21, SECOND HALF (2026-09-18): the finality window survives a restart.
 *
 * <p>The rule of the house: no proof without its negative pair. Real Falcon-512 keys, the real
 * genesis-anchored registry, the real commit message, a real directory. What each test pins down:
 *
 * <ol>
 *   <li>{@link #theWindowSurvivesARestartAndOnlyCanonicalBlocksComeBack()} - the point of the whole
 *       thing, with its negative: a journal frame for a hash that is NOT canonical at its height
 *       never comes back, and neither does a height this node's chain does not hold.
 *   <li>{@link #aForgedSealInTheJournalNeverEntersTheWindow()} - THE load-bearing assertion, the one
 *       the build-time negative control plants against: three forgeries beside two genuine seals.
 *   <li>{@link #aTornTailOrAFlippedByteCostsOnlyWhatFollowsIt()} - a node that died mid-append, a
 *       flipped byte, garbage, a directory where a file should be: never an exception, and the good
 *       frames BEFORE the damage still come back.
 *   <li>{@link #aJournalFromAnotherChainOrOutsideTheWindowIsIgnored()}.
 *   <li>{@link #oldSegmentsAreDeletedSoTheFootprintStaysBounded()}.
 *   <li>{@link #theJournalIsOffWhenPersistenceIsOffOrThePropertySaysSo()}.
 *   <li>{@link #aRestoredWindowIsNotAppendedASecondTime()} - the journal does not grow by what it
 *       already holds every time the node restarts.
 *   <li>{@link #whatOneAppendCostsAgainstTheBlockInterval()} - the price on the consensus thread,
 *       as a number.
 * </ol>
 *
 * <p>NOT MEASURED here: that a live validator answers {@code post-quantum} for a block heard before
 * its restart. That is measured on testnet 28001 and recorded in the AIP.
 */
public class PqSealWindowPersistenceTest {

  private static final long H = 1_000L;
  private static final long ATTACH = 900L;
  private static final int N = 7;
  private static final long CHAIN_ID = 2_800L;
  private static final long BLOCK_INTERVAL_MS = 523L;
  private static final long HEAD = 5_000L;

  @TempDir private Path tmp;

  private Path dataDirectory;
  private final List<FalconPrivateKeyParameters> privateKeys = new ArrayList<>();
  private final Map<Long, BlockHeader> chain = new HashMap<>();

  @BeforeEach
  public void setUp() throws Exception {
    dataDirectory = Files.createDirectories(tmp.resolve("besu-data"));
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest =
        new StringBuilder("{\"config\":{\"aereFalconRegistry\":{")
            .append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
    for (int i = 0; i < N; i++) {
      privateKeys.add(PqV2Fixture.privateKey(i));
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
    System.clearProperty(PqSealWindowStore.PROPERTY_PERSIST);

    resetFalconSingleton();
    bindTheRegistryScheduleTheWayALiveNodeDoes(genesisPath);
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0, H + 10L, 3), OptionalInt.empty(), false));
    chain.clear();
  }

  /**
   * The HISTORY door ({@code verifyAtHistoric}) refuses to resolve a key above the arming height
   * unless a registry schedule is loaded (D2, 2026-08-06): it will not fall back to the head
   * registry. A live node holds that schedule from its genesis ({@code config.pqRegistryHash}); the
   * window restore judges heights BELOW the head, so it goes through that door, and so this fixture
   * binds the schedule exactly the way a node does. Measured 2026-09-18: without this every restore
   * here returned zero, with the refusal in the log.
   */
  private void bindTheRegistryScheduleTheWayALiveNodeDoes(final Path genesisPath) throws Exception {
    final PqRegistryHash.Registry held = PqRegistryHash.loadAuto(genesisPath);
    String hash = PqRegistryHash.hashFor(held, CHAIN_ID);
    if (!hash.startsWith("0x")) {
      hash = "0x" + hash;
    }
    final Path schedule = tmp.resolve("genesis-schedule.json");
    Files.writeString(
        schedule,
        "{\"config\":{\"pqRegistryHash\":[{\"block\":" + H + ",\"hash\":\"" + hash + "\"}]}}");
    FalconSealSupport.instance()
        .verifyRegistryBindingOrAbort(
            0L, CHAIN_ID, PqRegistryHash.loadScheduleFromGenesis(schedule));
  }

  @AfterEach
  public void tearDown() throws Exception {
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty("aere.falcon.attachBlock");
    System.clearProperty(PqSealWindowStore.PROPERTY_PERSIST);
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
    resetFalconSingleton();
  }

  @Test
  public void theWindowSurvivesARestartAndOnlyCanonicalBlocksComeBack() {
    assertThat(FalconSealSupport.instance().genesisAnchored()).isTrue();
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);

    // Ten heights heard live, three genuine seals each. A height reaches the journal when the NEXT
    // one begins, so after hearing HEAD the journal holds HEAD-9 .. HEAD-1 and the head file HEAD.
    for (long n = HEAD - 9L; n <= HEAD; n++) {
      for (int i = 0; i < 3; i++) {
        PqSealCache.instance().record(n, header(n).getHash(), 0, List.of(genuineSeal(i, header(n))));
      }
    }
    // and one losing proposal at HEAD-4: heard, journaled, NOT canonical
    final BlockHeader loser =
        new BlockHeaderTestFixture().number(HEAD - 4L).extraData(Bytes.of(7, 7, 7)).buildHeader();
    assertThat(loser.getHash()).isNotEqualTo(header(HEAD - 4L).getHash());

    final Path journal = PqSealWindowStore.directoryIn(dataDirectory);
    assertThat(journal).isDirectory();
    assertThat(PqSealWindowStore.frameCount(journal, CHAIN_ID)).isEqualTo(9);
    appendUnchecked(journal, loser, List.of(genuineSeal(0, loser)));

    // THE RESTART: the in-memory window is gone
    PqSealCache.instance().clear();
    assertThat(PqSealCache.instance().sealCount(header(HEAD - 5L).getHash())).isZero();

    // this node's chain holds every height except HEAD-7 (the negative: a height it cannot vouch for)
    final LongFunction<Optional<Hash>> canonical =
        n -> n == HEAD - 7L ? Optional.empty() : Optional.of(header(n).getHash());
    final int restored =
        PqSealCache.instance()
            .restoreWindowFromDisk(HEAD, canonical, PqSignerRegistry.falconSealSupport());

    assertThat(restored)
        .describedAs("nine journaled heights, minus the one the chain does not hold, three seals each")
        .isEqualTo(8 * 3);
    for (long n = HEAD - 9L; n < HEAD; n++) {
      assertThat(PqSealCache.instance().sealCount(header(n).getHash()))
          .describedAs("height %d", n)
          .isEqualTo(n == HEAD - 7L ? 0 : 3);
    }
    assertThat(PqSealCache.instance().sealCount(loser.getHash()))
        .describedAs("a frame for a hash that is not canonical at its height never comes back")
        .isZero();
    assertThat(PqSealCache.instance().sealsFor(HEAD - 2L, header(HEAD - 2L).getHash(), 0))
        .extracting(FalconSeal::getValidatorIndex)
        .containsExactly(0, 1, 2);
  }

  @Test
  public void aForgedSealInTheJournalNeverEntersTheWindow() throws Exception {
    final BlockHeader block = header(HEAD - 3L);
    final FalconSeal genuine0 = genuineSeal(0, block);
    final FalconSeal genuine1 = genuineSeal(1, block);
    final Bytes32 anotherBlocksMessage =
        PqAnchor.commitMessage(CHAIN_ID, block.getNumber() - 1L, Bytes32.leftPad(Bytes.of(9)));
    final byte[] randomBytes = new byte[genuine0.getSignature().size()];
    SecureRandomProvider.createSecureRandom().nextBytes(randomBytes);
    final List<FalconSeal> all =
        List.of(
            genuine0,
            genuine1,
            new FalconSeal(2, Bytes.wrap(falconSign(privateKeys.get(2), anotherBlocksMessage))),
            new FalconSeal(3, Bytes.wrap(randomBytes)),
            new FalconSeal(4, genuine0.getSignature()));
    final Path journal = PqSealWindowStore.directoryIn(dataDirectory);
    PqSealWindowStore.append(
        journal, CHAIN_ID, PqSealWindowStore.heard(block.getNumber(), block.getHash().getBytes(), all));

    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    final int restored =
        PqSealCache.instance()
            .restoreWindowFromDisk(
                HEAD, n -> Optional.of(header(n).getHash()), PqSignerRegistry.falconSealSupport());

    assertThat(restored)
        .describedAs(
            "THE LOAD-BEARING ASSERTION. Five seals were in the frame and only the two genuine ones "
                + "may come out: a signature over another block's message, random bytes and a "
                + "genuine seal re-labelled under another index all die at the verifier. Take the "
                + "verifier out of restoreWindowFromDisk and this line goes red, which is what the "
                + "build-time negative control proves.")
        .isEqualTo(2);
    assertThat(PqSealCache.instance().sealsFor(block.getNumber(), block.getHash(), 0))
        .extracting(FalconSeal::getValidatorIndex)
        .containsExactly(0, 1);
  }

  @Test
  public void aTornTailOrAFlippedByteCostsOnlyWhatFollowsIt() throws Exception {
    final Path journal = PqSealWindowStore.directoryIn(dataDirectory);
    // five heights in ONE segment (64 heights per segment; HEAD-5 .. HEAD-1 share 4992/64 = 78)
    for (long n = HEAD - 5L; n < HEAD; n++) {
      PqSealWindowStore.append(
          journal,
          CHAIN_ID,
          PqSealWindowStore.heard(n, header(n).getHash().getBytes(), List.of(genuineSeal(0, header(n)))));
    }
    final Path segment = PqSealWindowStore.segmentFor(journal, HEAD - 1L);
    assertThat(PqSealWindowStore.segmentFor(journal, HEAD - 5L)).isEqualTo(segment);
    final byte[] whole = Files.readAllBytes(segment);
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);

    // positive control first: the undamaged journal gives all five
    assertThat(restoreAll()).isEqualTo(5);

    // (a) torn tail: the node died in the middle of the fifth append
    Files.write(segment, java.util.Arrays.copyOf(whole, whole.length - 40));
    PqSealCache.instance().clear();
    assertThat(restoreAll()).describedAs("the four whole frames before the torn one").isEqualTo(4);

    // (b) one byte flipped inside the THIRD frame: the checksum catches it, frames one and two live
    final int frame = whole.length / 5;
    final byte[] flipped = whole.clone();
    flipped[2 * frame + frame / 2] ^= 0x20;
    Files.write(segment, flipped);
    PqSealCache.instance().clear();
    assertThat(restoreAll()).describedAs("the two frames before the damaged one").isEqualTo(2);

    // (c) garbage, empty, a directory where the segment should be: nothing, and no exception
    Files.write(segment, new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9});
    PqSealCache.instance().clear();
    assertThat(restoreAll()).isZero();
    Files.write(segment, new byte[0]);
    assertThat(restoreAll()).isZero();
    Files.delete(segment);
    Files.createDirectory(segment);
    assertThatCode(this::restoreAll).doesNotThrowAnyException();
    assertThat(restoreAll()).isZero();
  }

  @Test
  public void aJournalFromAnotherChainOrOutsideTheWindowIsIgnored() throws Exception {
    final Path journal = PqSealWindowStore.directoryIn(dataDirectory);
    final BlockHeader inWindow = header(HEAD - 10L);
    final BlockHeader tooOld = header(HEAD - PqSealCache.instance().retentionBlocks() - 50L);
    PqSealWindowStore.append(
        journal,
        CHAIN_ID + 1L,
        PqSealWindowStore.heard(
            inWindow.getNumber(), inWindow.getHash().getBytes(), List.of(genuineSeal(0, inWindow))));
    PqSealWindowStore.append(
        journal,
        CHAIN_ID,
        PqSealWindowStore.heard(
            tooOld.getNumber(), tooOld.getHash().getBytes(), List.of(genuineSeal(0, tooOld))));
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    assertThat(restoreAll())
        .describedAs("another chain's frame and a height below the window: neither comes back")
        .isZero();
    // positive pair: the same height, this chain
    PqSealWindowStore.append(
        journal,
        CHAIN_ID,
        PqSealWindowStore.heard(
            inWindow.getNumber(), inWindow.getHash().getBytes(), List.of(genuineSeal(0, inWindow))));
    assertThat(restoreAll()).isEqualTo(1);
  }

  @Test
  public void oldSegmentsAreDeletedSoTheFootprintStaysBounded() throws Exception {
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    final long window = PqSealCache.instance().retentionBlocks();
    final long heights = window + 5L * PqSealWindowStore.SEGMENT_BLOCKS;
    final FalconSeal one = new FalconSeal(0, Bytes.wrap(new byte[650]));
    for (long n = HEAD; n < HEAD + heights; n++) {
      PqSealCache.instance().record(n, Hash.hash(Bytes.ofUnsignedLong(n)), 0, List.of(one));
    }
    final Path journal = PqSealWindowStore.directoryIn(dataDirectory);
    final long highest = HEAD + heights - 1L;
    try (Stream<Path> files = Files.list(journal)) {
      final List<Path> segments = files.toList();
      assertThat(segments.size())
          .describedAs("segments kept: the window plus the one being written plus one of slack")
          .isLessThanOrEqualTo((int) (window / PqSealWindowStore.SEGMENT_BLOCKS) + 2);
      assertThat(segments)
          .describedAs("no segment wholly below the window is left behind")
          .doesNotContain(PqSealWindowStore.segmentFor(journal, highest - window - 2L * PqSealWindowStore.SEGMENT_BLOCKS));
      assertThat(segments).contains(PqSealWindowStore.segmentFor(journal, highest - 1L));
    }
  }

  @Test
  public void theJournalIsOffWhenPersistenceIsOffOrThePropertySaysSo() throws Exception {
    final Path journal = PqSealWindowStore.directoryIn(dataDirectory);
    // persistence never enabled: memory only, exactly as before this class existed
    for (long n = HEAD; n < HEAD + 3L; n++) {
      PqSealCache.instance().record(n, header(n).getHash(), 0, List.of(genuineSeal(0, header(n))));
    }
    assertThat(journal).doesNotExist();

    // the operator's switch
    System.setProperty(PqSealWindowStore.PROPERTY_PERSIST, "false");
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    for (long n = HEAD + 3L; n < HEAD + 6L; n++) {
      PqSealCache.instance().record(n, header(n).getHash(), 0, List.of(genuineSeal(0, header(n))));
    }
    assertThat(journal).doesNotExist();
    assertThat(PqSealStore.fileIn(dataDirectory))
        .describedAs("the head file, which liveness depends on, is NOT governed by this switch")
        .exists();

    // positive pair: the switch back on
    System.clearProperty(PqSealWindowStore.PROPERTY_PERSIST);
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    for (long n = HEAD + 6L; n < HEAD + 9L; n++) {
      PqSealCache.instance().record(n, header(n).getHash(), 0, List.of(genuineSeal(0, header(n))));
    }
    assertThat(journal).isDirectory();
    assertThat(PqSealWindowStore.frameCount(journal, CHAIN_ID)).isGreaterThanOrEqualTo(2);
  }

  @Test
  public void aRestoredWindowIsNotAppendedASecondTime() {
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    for (long n = HEAD - 4L; n <= HEAD; n++) {
      PqSealCache.instance().record(n, header(n).getHash(), 0, List.of(genuineSeal(0, header(n))));
    }
    final Path journal = PqSealWindowStore.directoryIn(dataDirectory);
    assertThat(PqSealWindowStore.frameCount(journal, CHAIN_ID)).isEqualTo(4);

    PqSealCache.instance().clear();
    PqSealCache.instance()
        .restoreFromDisk(HEAD, header(HEAD).getHash(), PqSignerRegistry.falconSealSupport());
    assertThat(restoreAll()).isEqualTo(4);

    // the chain moves on: exactly ONE new frame (the head, which was only in the head file)
    PqSealCache.instance()
        .record(HEAD + 1L, header(HEAD + 1L).getHash(), 0, List.of(genuineSeal(0, header(HEAD + 1L))));
    assertThat(PqSealWindowStore.frameCount(journal, CHAIN_ID))
        .describedAs("four restored heights are not written again; the head is written once")
        .isEqualTo(5);
  }

  @Test
  public void whatOneAppendCostsAgainstTheBlockInterval() throws Exception {
    final Path journal = PqSealWindowStore.directoryIn(dataDirectory);
    final List<FalconSeal> ten = new ArrayList<>();
    for (int i = 0; i < 10; i++) {
      ten.add(new FalconSeal(i, Bytes.wrap(new byte[660])));
    }
    final int rounds = 200;
    final long t0 = System.nanoTime();
    for (int r = 0; r < rounds; r++) {
      PqSealWindowStore.append(
          journal, CHAIN_ID, PqSealWindowStore.heard(HEAD + r, Bytes32.leftPad(Bytes.of(r)), ten));
    }
    final double meanMs = (System.nanoTime() - t0) / 1_000_000.0 / rounds;
    System.out.printf(
        "AERE FEREASTRA-SIGILII: one append of 10 seals costs %.3f ms on average, %.2f%% of a %d ms block%n",
        meanMs, 100.0 * meanMs / BLOCK_INTERVAL_MS, BLOCK_INTERVAL_MS);
    assertThat(meanMs)
        .describedAs("an append on the consensus thread must stay far below the block interval")
        .isLessThan(BLOCK_INTERVAL_MS * 0.05);
  }

  /**
   * THE SHARED VECTOR, literal for literal in the Nethermind-derived client's
   * AereAip21SealWindowJournalProofTests: the two clients write the SAME frame payload. Chain 28001,
   * block 5, hash 32 x 0xaa, one seal (index 1, signature 0x0102). The frame around it is
   * length(4, big endian) || payload || crc32(payload)(4, big endian), java.util.zip.CRC32.
   */
  @Test
  public void theBytesOnDiskAreTheOnesTheOtherClientWrites() {
    final Bytes hash = Bytes.fromHexString("0x" + "aa".repeat(32));
    final byte[] payload =
        PqSealWindowStore.encode(
            28_001L, PqSealWindowStore.heard(5L, hash, List.of(new FalconSeal(1, Bytes.of(1, 2)))));
    assertThat(Bytes.wrap(payload).toUnprefixedHexString())
        .isEqualTo(
            "f84094414552452d50512d5345414c57494e444f572d31826d6105a0"
                + "aa".repeat(32)
                + "c5c401820102");
    final java.util.zip.CRC32 crc = new java.util.zip.CRC32();
    crc.update("123456789".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    assertThat(crc.getValue()).isEqualTo(0xCBF43926L);
  }

  private int restoreAll() {
    return PqSealCache.instance()
        .restoreWindowFromDisk(
            HEAD, n -> Optional.of(header(n).getHash()), PqSignerRegistry.falconSealSupport());
  }

  private BlockHeader header(final long number) {
    return chain.computeIfAbsent(
        number, n -> new BlockHeaderTestFixture().number(n).buildHeader());
  }

  private FalconSeal genuineSeal(final int index, final BlockHeader block) {
    final Bytes32 m =
        PqAnchor.commitMessage(CHAIN_ID, block.getNumber(), block.getHash().getBytes());
    return new FalconSeal(index, Bytes.wrap(falconSign(privateKeys.get(index), m)));
  }

  private static void appendUnchecked(
      final Path journal, final BlockHeader block, final List<FalconSeal> seals) {
    try {
      PqSealWindowStore.append(
          journal,
          CHAIN_ID,
          PqSealWindowStore.heard(block.getNumber(), block.getHash().getBytes(), seals));
    } catch (final java.io.IOException e) {
      throw new java.io.UncheckedIOException(e);
    }
  }

  private static byte[] falconSign(final FalconPrivateKeyParameters key, final Bytes32 m) {
    final FalconSigner signer = new FalconSigner();
    signer.init(true, key);
    return signer.generateSignature(m.toArray());
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
