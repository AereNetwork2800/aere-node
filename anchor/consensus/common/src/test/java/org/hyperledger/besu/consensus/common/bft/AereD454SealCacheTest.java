/*
 * Copyright contributors to Aere Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in
 * compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is
 * distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing permissions and limitations under the
 * License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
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
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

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
 * AERE D-454 FAMILY (adversarial review of 2026-09-30): the store of HEARD seals no longer lets an
 * unverified seal hold an index against the genuine one.
 *
 * <p>The defect, measured by this class on the code before the repair: {@code PqSealCache.record} kept
 * the FIRST seal heard for an index, verifying nothing, and it is fed by paths that judge nothing (the
 * D-339 path keeps the seal of any Commit heard before the proposal; the late-seal salvage keeps any
 * validator's late Commit; below the commit enforcement no Commit's post-quantum seal is judged). So a
 * garbage seal naming A's index, heard before A's own (below H_fin any validator can send it; from
 * H_fin a copy of A's public commit seal in anyone's envelope is "A's"), kept A's genuine seal out of
 * the certificate this node builds, and at the parent of an anchor enough of them leave no proposer
 * able to reach K. Same for the extra scheme seals (SLH-DSA) of a v2 certificate.
 *
 * <p>The fixture is the REAL one of {@code PqAnchorV2ProducerTest}: the genesis-anchored Falcon registry
 * loaded by {@code FalconSealSupport}, a hybrid-1 registry with SLH-DSA-SHA2-128s probe keys loaded
 * through the system configuration, and the PRODUCER itself ({@code PqAnchorProducer.apply}) as the
 * judge of the outcome: the question is not what the store holds, it is whether this node can still
 * build the certificate. The judge of heard seals is armed by {@code enablePersistence}, the one
 * production entry point reached with the anchor armed.
 *
 * <p>Six proofs, each red under a named planting (consensus-pqc/d412-reparatie/cap-decis-besu/
 * planteaza-d454.py, harness d454-roundstate.sh): three are the defect (red on the code before), two
 * say that nothing else moved (a verified seal is never displaced; without the judge the first seal
 * still wins), one that two unverified seals do not trade places.
 *
 * <p>BOUND TO H_FIN (second review of D-454, 2026-10-01): the judge governs a height only from H_fin
 * ({@code AerePqFinality.PROPERTY}, AIP-22 stage 4). The six proofs above run from H_fin (H_fin is set
 * to the registry's height, so every parent here is governed); three more say that BELOW H_fin the
 * store is the one of today, with the judge armed by the production entry point: the first Falcon
 * seal stays, the first SLH-DSA seal stays, and a restore displaces nothing. They are green on the
 * code before the repair (that is today's behaviour) and red under the planting
 * "judecator-armat-sub-hfin". H_fin is set directly on AerePqFinality: the store reads only {@code
 * AerePqFinality.active}; the startup coherence of identity and keys (AERE-PQC-FIN-01) is not this
 * class's question.
 */
public class AereD454SealCacheTest {

  private static final long CHAIN_ID = 220_879L;
  private static final long H = 1_000L;
  /** H_fin for the six proofs from H_fin: every parent of this class is at or above it. */
  private static final long H_FIN = H;
  /** H_fin for the three proofs below H_fin: above every parent of this class. */
  private static final long H_FIN_ABOVE = 5_000L;
  private static final long V2 = 1_005L;
  private static final int N = 7;
  private static final int K = 3;
  private static final String SLH = "slh-dsa-sha2-128s";

  @TempDir private Path tmp;

  private final List<FalconPrivateKeyParameters> falconKeys = new ArrayList<>();
  private final List<SealScheme.GeneratedPair> slhKeys = new ArrayList<>();
  private final List<Address> validators = new ArrayList<>();
  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private Path dataDirectory;

  @BeforeEach
  public void setUp() throws Exception {
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest = new StringBuilder();
    manifest
        .append("{\"config\":{\"aereFalconRegistry\":{")
        .append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
    for (int i = 0; i < N; i++) {
      falconKeys.add(PqV2Fixture.privateKey(i));
      validators.add(PqV2Fixture.address(i));
      final byte[] row = PqV2Fixture.anchorPreimageRow(i);
      kd.update(row, 0, row.length);
      manifest.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, H));
    }
    manifest
        .append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x");
    final byte[] anchoredHash = new byte[32];
    kd.doFinal(anchoredHash, 0);
    manifest.append(Bytes.wrap(anchoredHash).toUnprefixedHexString()).append("\"}}}}");
    final Path genesis = tmp.resolve("genesis-registry.json");
    Files.writeString(genesis, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesis.toAbsolutePath().toString());
    resetFalconSingleton();
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
    armHybrid("0:falcon-512+" + SLH);
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(
            CHAIN_ID, H, Map.of(H, K), OptionalInt.empty(), false, OptionalInt.of(K),
            OptionalInt.empty(), V2));
    dataDirectory = Files.createDirectories(tmp.resolve("besu-data"));
    // the anchor armed on this node: the production entry point, which also arms the judge
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    // and H_fin reached: the judge governs every parent of the six proofs from H_fin
    setFinalityBlock(H_FIN);
  }

  @AfterEach
  public void tearDown() throws Exception {
    AerePqFinality.uninstall();
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty(HybridSealSupport.PROPERTY_SCHEDULE);
    System.clearProperty(HybridSealSupport.PROPERTY_REGISTRY);
    HybridSealSupport.resetForTesting();
    resetFalconSingleton();
    PqAnchorProducer.useConfigForTesting(null);
  }

  // ------------------------------------------------------------------------------------ the defect

  /** The certificate this node can build still carries A (index 0), whose genuine seal came second. */
  @Test
  public void aGarbageFalconSealHeardFirstNoLongerKeepsTheGenuineOneOut() {
    final BlockHeader parent = parentOf(V2 - 2L); // a v1 anchor parent: Falcon only
    hearGarbageFalcon(parent, (byte) 0x31);
    hearFalcon(parent, 0, K);
    assertThat(heldFalcon(parent, 0))
        .describedAs("index 0 holds A's genuine seal, not the garbage heard before it")
        .isEqualTo(genuine.get(0));
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getFalconSeals())
        .describedAs("K verified seals, A's among them: the proposer is not short of A")
        .hasSize(K)
        .anyMatch(s -> s.getValidatorIndex() == 0);
  }

  /** The replacement reaches the file: a node restarted onto this head restores A's genuine seal. */
  @Test
  public void theFileHoldsTheGenuineSealThatDisplacedAGarbageOne() {
    final BlockHeader head = parentOf(V2 - 2L);
    hearFalcon(head, 1, K); // the others first
    hearGarbageFalcon(head, (byte) 0x32);
    hearFalcon(head, 0, 1); // A's genuine seal is the LAST change: same count, other bytes
    PqSealCache.instance().clear(); // the restart: memory gone, the file stays
    final int restored =
        PqSealCache.instance()
            .restoreFromDisk(head.getNumber(), head.getHash(), PqSignerRegistry.falconSealSupport());
    assertThat(restored).describedAs("the K genuine seals come back from the file, A's included").isEqualTo(K);
    assertThat(PqAnchorProducer.apply(base(), head, contextWith(validators)).getFalconSeals())
        .hasSize(K)
        .anyMatch(s -> s.getValidatorIndex() == 0);
  }

  /** The same rule for the extra scheme of a v2 certificate. */
  @Test
  public void aGarbageSlhDsaSealHeardFirstNoLongerKeepsTheGenuineOneOut() {
    final BlockHeader parent = parentOf(V2 + 9L); // a v2 anchor parent: Falcon and SLH-DSA
    hearFalcon(parent, 0, K);
    PqSealCache.instance()
        .recordExtras(
            parent.getNumber(),
            parent.getHash(), 0,
            List.of(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 0, garbage(7856, (byte) 0x33))));
    hearSlh(parent, 0, K);
    final List<SchemeSeal> tagged =
        PqAnchorProducer.apply(base(), parent, contextWith(validators)).getHybridSeals();
    assertThat(PqAnchorV2.distinctValidatorsWith(tagged, SealSchemes.SLH_DSA_128S.wireId()))
        .describedAs("K SLH-DSA seals, A's genuine one among them")
        .isEqualTo(K);
    assertThat(tagged)
        .anyMatch(
            s -> s.getSchemeWireId() == SealSchemes.SLH_DSA_128S.wireId() && s.getValidatorIndex() == 0);
  }

  // ------------------------------------------------------------------------------------ nothing else moved

  /** A verified seal is never displaced, by anything heard after it. */
  @Test
  public void aGarbageFalconSealAfterTheGenuineOneDisplacesNothing() {
    final BlockHeader parent = parentOf(V2 - 2L);
    hearFalcon(parent, 0, K);
    hearGarbageFalcon(parent, (byte) 0x34);
    assertThat(heldFalcon(parent, 0)).isEqualTo(genuine.get(0));
    assertThat(PqAnchorProducer.apply(base(), parent, contextWith(validators)).getFalconSeals())
        .hasSize(K)
        .anyMatch(s -> s.getValidatorIndex() == 0);
  }

  /** Without the judge (a node without the anchor armed) the store is the one of before: first wins. */
  @Test
  public void withoutTheJudgeTheFirstSealStaysAsBefore() {
    PqSealCache.instance().disablePersistence();
    final BlockHeader parent = parentOf(V2 - 2L);
    hearGarbageFalcon(parent, (byte) 0x35);
    hearFalcon(parent, 0, K);
    assertThat(heldFalcon(parent, 0))
        .describedAs("unjudged, the first seal of index 0 stays")
        .isEqualTo(garbage(666, (byte) 0x35));
  }

  /** Two seals neither of which verifies do not trade places. */
  @Test
  public void anUnverifiedSealNeverDisplacesAnother() {
    final BlockHeader parent = parentOf(V2 - 2L);
    hearGarbageFalcon(parent, (byte) 0x36);
    hearGarbageFalcon(parent, (byte) 0x37);
    assertThat(heldFalcon(parent, 0)).isEqualTo(garbage(666, (byte) 0x36));
  }

  // ------------------------------------------------------------------------------------ below H_fin: today

  /** Below H_fin, with the judge armed, the first Falcon seal of an index stays: judged by nobody. */
  @Test
  public void belowHFinAGarbageFalconSealHeardFirstStaysAsToday() throws Exception {
    setFinalityBlock(H_FIN_ABOVE);
    final BlockHeader parent = parentOf(V2 - 2L);
    hearGarbageFalcon(parent, (byte) 0x38);
    hearFalcon(parent, 0, K);
    assertThat(heldFalcon(parent, 0))
        .describedAs("below H_fin the first seal of index 0 stays, as in today's binary")
        .isEqualTo(garbage(666, (byte) 0x38));
    assertThat(heldFalcon(parent, 1)).isEqualTo(genuine.get(1));
  }

  /** Below H_fin the first SLH-DSA seal of an index stays too. */
  @Test
  public void belowHFinAGarbageSlhDsaSealHeardFirstStaysAsToday() throws Exception {
    setFinalityBlock(H_FIN_ABOVE);
    final BlockHeader parent = parentOf(V2 + 9L);
    PqSealCache.instance()
        .recordExtras(
            parent.getNumber(),
            parent.getHash(), 0,
            List.of(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 0, garbage(7856, (byte) 0x39))));
    hearSlh(parent, 0, K);
    final List<SchemeSeal> held = PqSealCache.instance().extrasFor(parent.getNumber(), parent.getHash(), 0);
    assertThat(held).describedAs("one SLH-DSA slot per index, K indices").hasSize(K);
    assertThat(held)
        .filteredOn(s -> s.getValidatorIndex() == 0)
        .extracting(SchemeSeal::getSignature)
        .describedAs("below H_fin the first SLH-DSA seal of index 0 stays, as in today's binary")
        .containsExactly(garbage(7856, (byte) 0x39));
  }

  /** Below H_fin a restore from the head file displaces nothing held (putIfAbsent, as today). */
  @Test
  public void belowHFinTheRestoreDisplacesNothingAsToday() throws Exception {
    setFinalityBlock(H_FIN_ABOVE);
    final BlockHeader head = parentOf(V2 - 2L);
    hearGarbageFalcon(head, (byte) 0x3a); // index 0 holds garbage in memory
    final List<FalconSeal> onFile = new ArrayList<>();
    for (int i = 0; i < K; i++) {
      onFile.add(new FalconSeal(i, genuineFalcon(head, i)));
    }
    // the head file holds the K genuine seals (as after a restart onto a head whose seals were written)
    PqSealStore.writeAtomically(
        PqSealCache.instance().persistenceFile(),
        PqSealStore.encode(CHAIN_ID, head.getNumber(), head.getHash().getBytes(), onFile));
    final int restored =
        PqSealCache.instance()
            .restoreFromDisk(head.getNumber(), head.getHash(), PqSignerRegistry.falconSealSupport());
    assertThat(restored).describedAs("the K seals on file verify, as today").isEqualTo(K);
    assertThat(heldFalcon(head, 0))
        .describedAs("below H_fin the restored seal does not displace the one held, as in today's binary")
        .isEqualTo(garbage(666, (byte) 0x3a));
    assertThat(heldFalcon(head, 1)).isEqualTo(onFile.get(1).getSignature());
  }

  // ------------------------------------------------------------------------------------ helpers

  /** Sets H_fin directly: the store reads only AerePqFinality.active (see the class comment). */
  private static void setFinalityBlock(final long hFin) throws Exception {
    final Field f = AerePqFinality.class.getDeclaredField("finalityBlock");
    f.setAccessible(true);
    f.setLong(null, hFin);
    assertThat(AerePqFinality.finalityBlock()).isEqualTo(hFin);
  }

  private void armHybrid(final String schedule) throws Exception {
    if (slhKeys.isEmpty()) {
      for (int i = 0; i < N; i++) {
        slhKeys.add(SealSchemes.SLH_DSA_128S.generate(random));
      }
    }
    final StringBuilder p = new StringBuilder();
    p.append("formatVersion=hybrid-1\nchainId=").append(CHAIN_ID).append("\ncount=").append(N).append('\n');
    for (int i = 0; i < N; i++) {
      p.append(i).append(".addr=").append(validators.get(i).toHexString()).append('\n');
      p.append(i)
          .append(".key.")
          .append(SLH)
          .append('=')
          .append(Bytes.wrap(slhKeys.get(i).publicRegistryForm()).toHexString())
          .append('\n');
    }
    final Path reg = tmp.resolve("hybrid-registry.properties");
    Files.writeString(reg, p.toString());
    System.setProperty(HybridSealSupport.PROPERTY_SCHEDULE, schedule);
    System.setProperty(HybridSealSupport.PROPERTY_REGISTRY, reg.toAbsolutePath().toString());
    HybridSealSupport.resetForTesting();
    assertThat(HybridSealSupport.instance().registry()).describedAs("hybrid registry loaded").isPresent();
  }

  private static BlockHeader parentOf(final long number) {
    return new BlockHeaderTestFixture().number(number).buildHeader();
  }

  private BftExtraData base() {
    return new BftExtraData(
        Bytes32.ZERO, Collections.emptyList(), Optional.empty(), 0, validators, Collections.emptyList(), java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND);
  }

  private static Bytes32 message(final BlockHeader parent) {
    return PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
  }

  private final Map<Integer, Bytes> genuine = new HashMap<>();

  private Bytes genuineFalcon(final BlockHeader parent, final int i) {
    final FalconSigner signer = new FalconSigner();
    signer.init(true, falconKeys.get(i));
    return Bytes.wrap(signer.generateSignature(message(parent).toArray()));
  }

  /** Records the genuine Falcon seals of indices [from, to); a Falcon signature is randomised, so the
   * seal of an index is the one recorded here ({@link #genuine}, one parent per test). */
  private void hearFalcon(final BlockHeader parent, final int from, final int to) {
    final List<FalconSeal> heard = new ArrayList<>();
    for (int i = from; i < to; i++) {
      final Bytes sig = genuineFalcon(parent, i);
      genuine.put(i, sig);
      heard.add(new FalconSeal(i, sig));
    }
    PqSealCache.instance().record(parent.getNumber(), parent.getHash(), 0, heard);
  }

  private void hearGarbageFalcon(final BlockHeader parent, final byte fill) {
    PqSealCache.instance()
        .record(parent.getNumber(), parent.getHash(), 0, List.of(new FalconSeal(0, garbage(666, fill))));
  }

  private void hearSlh(final BlockHeader parent, final int from, final int to) {
    final List<SchemeSeal> extras = new ArrayList<>();
    for (int i = from; i < to; i++) {
      extras.add(
          new SchemeSeal(
              SealSchemes.SLH_DSA_128S.wireId(),
              i,
              Bytes.wrap(
                  SealSchemes.SLH_DSA_128S
                      .sign(slhKeys.get(i).privateKey(), message(parent).toArray())
                      .orElseThrow())));
    }
    PqSealCache.instance().recordExtras(parent.getNumber(), parent.getHash(), 0, extras);
  }

  private static Bytes heldFalcon(final BlockHeader parent, final int index) {
    return PqSealCache.instance().sealsFor(parent.getNumber(), parent.getHash(), 0).stream()
        .filter(s -> s.getValidatorIndex() == index)
        .map(FalconSeal::getSignature)
        .findFirst()
        .orElse(Bytes.EMPTY);
  }

  private static Bytes garbage(final int length, final byte fill) {
    final byte[] b = new byte[length];
    Arrays.fill(b, fill);
    return Bytes.wrap(b);
  }

  private static ProtocolContext contextWith(final Collection<Address> vs) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(vs);
    when(validatorProvider.getValidatorsAfterBlock(any())).thenReturn(vs);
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
}
