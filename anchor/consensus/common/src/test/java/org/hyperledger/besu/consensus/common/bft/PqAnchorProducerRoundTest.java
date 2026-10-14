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
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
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
 * AERE 1(b), D-470, pasul 4 (2026-10-01): the PRODUCER of the v3 certificate (project section 3.1 C, marker
 * AERE-R1B-PRODUCATOR), on the harness of {@link PqAnchorV2ProducerTest}: ten Falcon probe keys anchored in a genesis registry
 * (Q(10) = 7), the store loaded by hand per round, a mocked validator provider. Each case has its pair:
 *
 * <ul>
 *   <li>r0 holds 4 verified seals and r3 holds 7, K = 7: the certificate is v3 of round 3, never a mix; with r3 at 5 nobody
 *       reaches K and the proposer refuses, naming the count of EVERY round (seals of different rounds are never added up);
 *   <li>a round with MORE seals heard but fewer that VERIFY over its own M_r loses to a smaller round that verifies;
 *   <li>the cap: maxSeals = 9 never cuts below K, and maxSeals below Q is raised to Q (cap' = max(maxSeals, Q));
 *   <li>an extra (SLH-DSA) seal of the right index signed over ANOTHER round's message does not count for this round;
 *   <li>K_eff = 0 and nothing held: the empty v3 certificate [3, 0, []] (decision H5), with D3 over it;
 *   <li>below H_r nothing changes: a v2 certificate, no round (L1).
 * </ul>
 */
class PqAnchorProducerRoundTest {

  private static final long CHAIN_ID = 220_879L;
  private static final long H = 1_000L;
  private static final long V2 = 1_005L;
  private static final long HR = 1_100L;
  private static final int N = 10;
  private static final int Q = 7;
  private static final String SLH = "slh-dsa-sha2-128s";

  @TempDir private Path tmp;

  private final List<FalconPrivateKeyParameters> falconKeys = new ArrayList<>();
  private final List<SealScheme.GeneratedPair> slhKeys = new ArrayList<>();
  private final List<Address> validators = new ArrayList<>();
  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  @BeforeEach
  void setUp() throws Exception {
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest = new StringBuilder();
    manifest.append("{\"config\":{\"aereFalconRegistry\":{").append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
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
    System.setProperty("aere.falcon.attachBlock", Long.toString(H - 100L));
    resetFalconSingleton();
    // the producer's self-check judges on R2's HISTORY doors (review of step 4), which refuse above the arming height
    // without the registry schedule; bound here the way a live node binds it from its genesis (PqSealWindowPersistenceTest)
    final PqRegistryHash.Registry held = PqRegistryHash.loadAuto(genesis);
    String hash = PqRegistryHash.hashFor(held, CHAIN_ID);
    if (!hash.startsWith("0x")) {
      hash = "0x" + hash;
    }
    final Path schedule = tmp.resolve("genesis-schedule.json");
    Files.writeString(schedule, "{\"config\":{\"pqRegistryHash\":[{\"block\":" + H + ",\"hash\":\"" + hash + "\"}]}}");
    FalconSealSupport.instance()
        .verifyRegistryBindingOrAbort(0L, CHAIN_ID, PqRegistryHash.loadScheduleFromGenesis(schedule));
    PqSealCache.instance().clear();
    HybridSealSupport.resetForTesting();
  }

  @AfterEach
  void tearDown() throws Exception {
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty("aere.falcon.attachBlock");
    System.clearProperty(HybridSealSupport.PROPERTY_SCHEDULE);
    System.clearProperty(HybridSealSupport.PROPERTY_REGISTRY);
    HybridSealSupport.resetForTesting();
    resetFalconSingleton();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
  }

  @Test
  void theCertificateIsTheRoundThatReachesTheQuorumNeverAMix() {
    PqAnchorProducer.useConfigForTesting(config(Map.of(H, Q), OptionalInt.empty()));
    final BlockHeader parent = parentOf(HR + 49L);
    hear(parent, 0, 0, 4); // r0: indices 0..3
    hear(parent, 3, 3, 10); // r3: indices 3..9, seven
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getCertificateRound()).hasValue(3);
    assertThat(produced.getFalconSeals()).describedAs("no v1 list on a v3 header").isEmpty();
    assertThat(produced.getHybridSeals()).extracting(SchemeSeal::getValidatorIndex).containsExactly(3, 4, 5, 6, 7, 8, 9);
    assertThat(produced.getVanityData())
        .describedAs("vanityData is D3 over exactly the carried rows and their round")
        .isEqualTo(
            PqAnchorV3.anchorDigestV3(
                CHAIN_ID,
                parent.getNumber(),
                parent.getHash().getBytes(),
                new PqAnchorV3.Certificate(3, produced.getHybridSeals())));
    final PqAnchorV3.Verdict r2 =
        PqAnchorV3.judgeSeals(
            config(Map.of(H, Q), OptionalInt.empty()),
            parent.getNumber() + 1L,
            parent.getHash().getBytes(),
            new PqAnchorV3.Certificate(3, produced.getHybridSeals()),
            Q,
            java.util.Set.of(),
            java.util.Set.of(),
            signers());
    assertThat(r2.accepted()).describedAs("R2 accepts what the producer wrote: %s", r2.describe()).isTrue();
    assertThat(r2.falconMembers()).isEqualTo(Q);
  }

  @Test
  void whenNoSingleRoundReachesKTheProposerRefusesAndNamesEveryRound() {
    PqAnchorProducer.useConfigForTesting(config(Map.of(H, Q), OptionalInt.empty()));
    final BlockHeader parent = parentOf(HR + 49L);
    hear(parent, 0, 0, 4); // r0: 0..3
    hear(parent, 3, 4, 9); // r3: 4..8, five; 4 + 5 = 9 >= 7 if pooled, which must never happen
    assertThatThrownBy(() -> PqAnchorProducer.apply(base(), parent, contextWith(validators)))
        .isInstanceOf(PqAnchorNotReadyException.class)
        .hasMessageContaining("no single round of parent " + parent.getNumber())
        .hasMessageContaining("r3:5")
        .hasMessageContaining("r0:4");
  }

  @Test
  void aRoundWithMoreSealsHeardButFewerVerifiedLosesToOneThatVerifies() {
    PqAnchorProducer.useConfigForTesting(config(Map.of(H, Q), OptionalInt.empty()));
    final BlockHeader parent = parentOf(HR + 49L);
    // r1: nine seals heard, all signed over M_0 (copied from round 0): none verifies over M_1
    final Bytes32 m0 = PqAnchor.commitMessageRound(CHAIN_ID, parent.getNumber(), 0, parent.getHash().getBytes());
    final List<FalconSeal> copied = new ArrayList<>();
    for (int i = 0; i < 9; i++) {
      copied.add(new FalconSeal(i, Bytes.wrap(falconSign(falconKeys.get(i), m0))));
    }
    PqSealCache.instance().record(parent.getNumber(), parent.getHash(), 1, copied);
    hear(parent, 2, 0, 7); // r2: seven genuine
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getCertificateRound())
        .describedAs("the round is chosen on VERIFIED seals of its own message, not on what was heard")
        .hasValue(2);
    assertThat(produced.getHybridSeals()).hasSize(Q);
  }

  @Test
  void theCapNeverCutsBelowKAndIsRaisedToTheQuorum() {
    // maxSeals 9 with K = 7: ten verified, nine carried
    PqAnchorProducer.useConfigForTesting(config(Map.of(H, Q), OptionalInt.of(9)));
    final BlockHeader parent = parentOf(HR + 49L);
    hear(parent, 0, 0, 10);
    assertThat(PqAnchorProducer.apply(base(), parent, contextWith(validators)).getHybridSeals()).hasSize(9);
    // maxSeals 5 (below Q = 7) with K = 5: cap' = max(5, 7) = 7, so a deciding round is never cut short
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(config(Map.of(H, 5), OptionalInt.of(5)));
    hear(parent, 0, 0, 10);
    assertThat(PqAnchorProducer.apply(base(), parent, contextWith(validators)).getHybridSeals())
        .describedAs("cap' = max(maxSeals, Q)")
        .hasSize(Q);
  }

  @Test
  void anExtraSealSignedOverAnotherRoundDoesNotCountForThisRound() throws Exception {
    armHybrid("0:falcon-512+" + SLH);
    PqAnchorProducer.useConfigForTesting(config(Map.of(H, 2), OptionalInt.empty()));
    final BlockHeader parent = parentOf(HR + 49L);
    hear(parent, 1, 0, Q); // r1: seven Falcon
    final Bytes32 m0 = PqAnchor.commitMessageRound(CHAIN_ID, parent.getNumber(), 0, parent.getHash().getBytes());
    final Bytes32 m1 = PqAnchor.commitMessageRound(CHAIN_ID, parent.getNumber(), 1, parent.getHash().getBytes());
    PqSealCache.instance()
        .recordExtras(parent.getNumber(), parent.getHash(), 1, List.of(slh(0, m0), slh(1, m0)));
    assertThatThrownBy(() -> PqAnchorProducer.apply(base(), parent, contextWith(validators)))
        .describedAs("two SLH-DSA seals of indices 0 and 1, but over M_0: round 1 has none")
        .isInstanceOf(PqAnchorNotReadyException.class);
    PqSealCache.instance().clear();
    hear(parent, 1, 0, Q);
    PqSealCache.instance()
        .recordExtras(parent.getNumber(), parent.getHash(), 1, List.of(slh(0, m1), slh(1, m1)));
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getCertificateRound()).hasValue(1);
    assertThat(PqAnchorV2.distinctValidatorsWith(produced.getHybridSeals(), SealSchemes.SLH_DSA_128S.wireId()))
        .describedAs("control: the same indices over M_1 are carried")
        .isEqualTo(2);
  }

  @Test
  void atKZeroWithNothingHeldTheCertificateIsTheEmptyV3() {
    // H:0 alone is refused (D-147); a warm-up window at 0 followed by a step is legal
    PqAnchorProducer.useConfigForTesting(config(Map.of(H, 0, HR + 500L, 3), OptionalInt.empty()));
    final BlockHeader parent = parentOf(HR + 49L);
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getCertificateRound()).hasValue(0);
    assertThat(produced.getHybridSeals()).isEmpty();
    assertThat(produced.getVanityData())
        .isEqualTo(
            PqAnchorV3.anchorDigestV3(
                CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(), new PqAnchorV3.Certificate(0, List.of())));
  }

  @Test
  void atKZeroARoundHeldWithNothingThatVerifiesStillGivesTheEmptyV3OfRoundZero() {
    // review of step 4 (HIGH): garbage held under round 3 at K_eff = 0 made the "best" round 3 with no rows, and the
    // empty certificate of round 3 threw out of encode() into the QBFT state machine
    PqAnchorProducer.useConfigForTesting(config(Map.of(H, 0, HR + 500L, 3), OptionalInt.empty()));
    final BlockHeader parent = parentOf(HR + 49L);
    final List<FalconSeal> garbage = new ArrayList<>();
    for (int i = 0; i < 3; i++) {
      garbage.add(new FalconSeal(i, Bytes.of(0x29, i, 3, 3, 3)));
    }
    PqSealCache.instance().record(parent.getNumber(), parent.getHash(), 3, garbage);
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getCertificateRound()).hasValue(0);
    assertThat(produced.getHybridSeals()).isEmpty();
  }

  @Test
  void belowHrTheProducerWritesTheV2CertificateWithoutARound() {
    PqAnchorProducer.useConfigForTesting(config(Map.of(H, 3), OptionalInt.of(3)));
    final BlockHeader parent = parentOf(HR - 51L);
    final Bytes32 m = PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<FalconSeal> heard = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      heard.add(new FalconSeal(i, Bytes.wrap(falconSign(falconKeys.get(i), m))));
    }
    PqSealCache.instance().record(parent.getNumber(), parent.getHash(), 0, heard);
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getCertificateRound()).describedAs("L1: no round below H_r").isEmpty();
    assertThat(produced.getHybridSeals()).hasSize(3);
    assertThat(produced.getVanityData())
        .isEqualTo(
            PqAnchorV2.anchorDigestV2(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(), produced.getHybridSeals()));
  }

  // ------------------------------------------------------------------------------------ helpers

  private static PqAnchorConfig config(final Map<Long, Integer> schedule, final OptionalInt cap) {
    return new PqAnchorConfig(CHAIN_ID, H, schedule, OptionalInt.empty(), false, cap, OptionalInt.empty(), V2)
        .withCommitRoundBlock(HR);
  }

  private static BlockHeader parentOf(final long number) {
    return new BlockHeaderTestFixture().number(number).buildHeader();
  }

  private BftExtraData base() {
    return new BftExtraData(
        Bytes32.ZERO,
        Collections.emptyList(),
        Optional.empty(),
        0,
        validators,
        Collections.emptyList(),
        List.of(),
        BftExtraData.NO_CERTIFICATE_ROUND);
  }

  /** Genuine Falcon seals of indices [from, to) over M_r(parent), recorded under round r. */
  private void hear(final BlockHeader parent, final int round, final int from, final int to) {
    final Bytes32 m = PqAnchor.commitMessageRound(CHAIN_ID, parent.getNumber(), round, parent.getHash().getBytes());
    final List<FalconSeal> heard = new ArrayList<>();
    for (int i = from; i < to; i++) {
      heard.add(new FalconSeal(i, Bytes.wrap(falconSign(falconKeys.get(i), m))));
    }
    PqSealCache.instance().record(parent.getNumber(), parent.getHash(), round, heard);
  }

  private SchemeSeal slh(final int index, final Bytes32 m) {
    return new SchemeSeal(
        SealSchemes.SLH_DSA_128S.wireId(),
        index,
        Bytes.wrap(SealSchemes.SLH_DSA_128S.sign(slhKeys.get(index).privateKey(), m.toArray()).orElseThrow()));
  }

  private PqAnchorV3.Signers signers() {
    final PqSignerRegistry registry = PqSignerRegistry.falconSealSupport();
    return new PqAnchorV3.Signers() {
      @Override
      public Collection<Address> parentSet() {
        return validators;
      }

      @Override
      public Address memberAt(final int index) {
        return registry.addressForIndexAtOwnHead(HR + 49L, index);
      }

      @Override
      public boolean verifyFalcon(final int index, final Bytes32 message, final Bytes signature) {
        return registry.verifyAtOwnHead(HR + 49L, index, message, signature);
      }

      @Override
      public Optional<byte[]> extraKey(final int index, final SealScheme scheme) {
        return Optional.empty();
      }
    };
  }

  /** A hybrid-1 registry with the ten Falcon addresses and ten SLH-DSA keys, loaded with this schedule. */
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
      p.append(i).append(".key.").append(SLH).append('=')
          .append(Bytes.wrap(slhKeys.get(i).publicRegistryForm()).toHexString()).append('\n');
    }
    final Path reg = tmp.resolve("hybrid-registry-" + schedule.hashCode() + ".properties");
    Files.writeString(reg, p.toString());
    System.setProperty(HybridSealSupport.PROPERTY_SCHEDULE, schedule);
    System.setProperty(HybridSealSupport.PROPERTY_REGISTRY, reg.toAbsolutePath().toString());
    HybridSealSupport.resetForTesting();
    assertThat(HybridSealSupport.instance().registry()).describedAs("hybrid registry loaded").isPresent();
  }

  private static byte[] falconSign(final FalconPrivateKeyParameters key, final Bytes32 m) {
    final FalconSigner signer = new FalconSigner();
    signer.init(true, key);
    return signer.generateSignature(m.toArray());
  }

  private static ProtocolContext contextWith(final Collection<Address> vs) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(vs);
    when(validatorProvider.getValidatorsAfterBlock(any())).thenReturn(vs);
    final BftContext bftContext = mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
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
