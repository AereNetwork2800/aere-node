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
 * AERE ANCHOR V2 (2026-09-03): the PROPOSER writes the SCHEME-TAGGED certificate from the v2 height.
 *
 * <p>Same harness as {@link PqAnchorProducerCostTest} (seven Falcon probe keys anchored in a genesis
 * registry, the seal cache loaded by hand, a mocked validator provider), plus a hybrid registry with
 * seven SLH-DSA-SHA2-128s probe keys and the scheme schedule, loaded through the REAL system
 * configuration path so the producer finds them exactly where a node would.
 *
 * <p>Proven, each with its pair: at a v2 height the certificate is [Falcon x K + SLH-DSA x K] under the
 * v2 digest and the v1 list is EMPTY; below the v2 height nothing changes (v1 list, v1 digest); with
 * no SLH-DSA seal heard the proposer REFUSES rather than writing a certificate short of a scheme; an
 * SLH-DSA seal from an index without a Falcon seal is not counted; a Falcon-only schedule yields a v2
 * certificate that is Falcon-only.
 */
class PqAnchorV2ProducerTest {

  private static final long CHAIN_ID = 220_879L;
  private static final long H = 1_000L;
  private static final long V2 = 1_005L;
  private static final int N = 7;
  private static final int K = 3;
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
    PqSealCache.instance().clear();
    armHybrid("0:falcon-512+" + SLH);
  }

  @AfterEach
  void tearDown() throws Exception {
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty(HybridSealSupport.PROPERTY_SCHEDULE);
    System.clearProperty(HybridSealSupport.PROPERTY_REGISTRY);
    HybridSealSupport.resetForTesting();
    resetFalconSingleton();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
  }

  /** Writes a hybrid-1 registry with the seven Falcon addresses and seven SLH-DSA keys, and loads it. */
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

  // ------------------------------------------------------------------------------------ proofs

  @Test
  void atTheV2HeightTheProposerWritesASchemeTaggedCertificateUnderTheV2Digest() {
    PqAnchorProducer.useConfigForTesting(config(V2, OptionalInt.of(K)));
    final BlockHeader parent = parentOf(V2 + 9L);
    hearFalcon(parent, N);
    hearExtras(parent, N);
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getFalconSeals()).describedAs("the v1 list is EMPTY on a v2 header").isEmpty();
    final List<SchemeSeal> tagged = produced.getHybridSeals();
    assertThat(PqAnchorV2.distinctValidatorsWith(tagged, SealSchemes.FALCON_512.wireId()))
        .describedAs("K Falcon seals, capped exactly as the v1 producer caps them")
        .isEqualTo(K);
    assertThat(PqAnchorV2.distinctValidatorsWith(tagged, SealSchemes.SLH_DSA_128S.wireId()))
        .describedAs("K SLH-DSA seals, each bound to a Falcon-certified index")
        .isEqualTo(K);
    for (final SchemeSeal s : tagged) {
      if (s.getSchemeWireId() == SealSchemes.SLH_DSA_128S.wireId()) {
        assertThat(tagged.stream().anyMatch(f -> f.getSchemeWireId() == SealSchemes.FALCON_512.wireId()
                && f.getValidatorIndex() == s.getValidatorIndex()))
            .describedAs("SLH-DSA seal of index %s rides with a Falcon seal of the same index", s.getValidatorIndex())
            .isTrue();
      }
    }
    assertThat(produced.getVanityData())
        .describedAs("vanityData is the v2 digest over exactly the carried certificate")
        .isEqualTo(PqAnchorV2.anchorDigestV2(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(), tagged));
    // and NOT the v1 digest over the Falcon half, which is what a v1 rule would recompute
    final List<FalconSeal> falconHalf = new ArrayList<>();
    for (final SchemeSeal s : tagged) {
      if (s.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
        falconHalf.add(new FalconSeal(s.getValidatorIndex(), s.getSignature()));
      }
    }
    assertThat(produced.getVanityData())
        .isNotEqualTo(PqAnchor.anchorDigest(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(), falconHalf));
  }

  @Test
  void belowTheV2HeightNothingChangesEvenWithExtrasHeard() {
    PqAnchorProducer.useConfigForTesting(config(V2, OptionalInt.of(K)));
    final BlockHeader parent = parentOf(V2 - 2L); // block V2-1 is an anchor height below V2
    hearFalcon(parent, N);
    hearExtras(parent, N);
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getHybridSeals()).describedAs("no scheme-tagged certificate below V2").isEmpty();
    assertThat(produced.getFalconSeals()).hasSize(K);
    assertThat(produced.getVanityData())
        .isEqualTo(PqAnchor.anchorDigest(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(),
            PqAnchor.sortedByIndex(new ArrayList<>(produced.getFalconSeals()))));
  }

  @Test
  void withNoSlhDsaSealHeardTheProposerRefusesInsteadOfWritingAShortCertificate() {
    PqAnchorProducer.useConfigForTesting(config(V2, OptionalInt.of(K)));
    final BlockHeader parent = parentOf(V2 + 9L);
    hearFalcon(parent, N);
    // nothing recorded in the extras slot
    assertThatThrownBy(() -> PqAnchorProducer.apply(base(), parent, contextWith(validators)))
        .isInstanceOf(PqAnchorNotReadyException.class)
        .hasMessageContaining(SLH);
    // and with only K-1 SLH-DSA seals it still refuses: K per scheme, not "some"
    hearExtras(parent, K - 1);
    assertThatThrownBy(() -> PqAnchorProducer.apply(base(), parent, contextWith(validators)))
        .isInstanceOf(PqAnchorNotReadyException.class)
        .hasMessageContaining(SLH);
  }

  @Test
  void anSlhDsaSealFromAnIndexWithoutAFalconSealIsNotCounted() {
    PqAnchorProducer.useConfigForTesting(config(V2, OptionalInt.of(K)));
    final BlockHeader parent = parentOf(V2 + 9L);
    hearFalcon(parent, K); // Falcon from indices 0..K-1 only
    // SLH-DSA from indices K..N-1 only: none of them is Falcon-certified
    final Bytes32 m = PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<SchemeSeal> extras = new ArrayList<>();
    for (int i = K; i < N; i++) {
      extras.add(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), i, Bytes.wrap(slhSign(i, m))));
    }
    PqSealCache.instance().recordExtras(parent.getNumber(), parent.getHash(), 0, extras);
    assertThatThrownBy(() -> PqAnchorProducer.apply(base(), parent, contextWith(validators)))
        .isInstanceOf(PqAnchorNotReadyException.class)
        .hasMessageContaining("bound to a Falcon-certified index");
  }

  @Test
  void aFalconOnlyScheduleYieldsAFalconOnlyV2Certificate() throws Exception {
    armHybrid("0:falcon-512");
    PqAnchorProducer.useConfigForTesting(config(V2, OptionalInt.of(K)));
    final BlockHeader parent = parentOf(V2 + 9L);
    hearFalcon(parent, N);
    hearExtras(parent, N); // heard, but the schedule does not ask for them
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getHybridSeals()).hasSize(K);
    assertThat(PqAnchorV2.distinctValidatorsWith(produced.getHybridSeals(), SealSchemes.SLH_DSA_128S.wireId()))
        .describedAs("a scheme the schedule does not name is never written, heard or not")
        .isZero();
  }

  @Test
  void theSealCacheKeepsExtrasBesideTheFalconSealsUnderTheSameKey() {
    final BlockHeader parent = parentOf(V2 + 9L);
    hearFalcon(parent, N);
    hearExtras(parent, N);
    assertThat(PqSealCache.instance().sealsFor(parent.getNumber(), parent.getHash(), 0)).hasSize(N);
    final List<SchemeSeal> extras = PqSealCache.instance().extrasFor(parent.getNumber(), parent.getHash(), 0);
    assertThat(extras).hasSize(N);
    assertThat(extras).isSortedAccordingTo(PqAnchorV2.CANONICAL);
    // a Falcon-tagged seal offered to the extras slot is dropped: Falcon has its own slot
    PqSealCache.instance().recordExtras(parent.getNumber(), parent.getHash(), 0,
        List.of(new SchemeSeal(SealSchemes.FALCON_512.wireId(), 0, Bytes.of(1, 2, 3))));
    assertThat(PqSealCache.instance().extrasFor(parent.getNumber(), parent.getHash(), 0)).hasSize(N);
    // and a different hash under the same height is a different entry
    assertThat(PqSealCache.instance().extrasFor(parent.getNumber(), parentOf(V2 + 8L).getHash(), 0)).isEmpty();
  }

  // ------------------------------------------------------------------------------------ helpers

  private static PqAnchorConfig config(final long v2Block, final OptionalInt cap) {
    return new PqAnchorConfig(
        CHAIN_ID, H, Map.of(H, K), OptionalInt.empty(), false, cap, OptionalInt.empty(), v2Block);
  }

  private static BlockHeader parentOf(final long number) {
    return new BlockHeaderTestFixture().number(number).buildHeader();
  }

  private BftExtraData base() {
    return new BftExtraData(
        Bytes32.ZERO, Collections.emptyList(), Optional.empty(), 0, validators, Collections.emptyList(), java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND);
  }

  private void hearFalcon(final BlockHeader parent, final int howMany) {
    final Bytes32 m = PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<FalconSeal> heard = new ArrayList<>();
    for (int i = 0; i < howMany; i++) {
      heard.add(new FalconSeal(i, Bytes.wrap(falconSign(falconKeys.get(i), m))));
    }
    PqSealCache.instance().record(parent.getNumber(), parent.getHash(), 0, heard);
  }

  private void hearExtras(final BlockHeader parent, final int howMany) {
    final Bytes32 m = PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<SchemeSeal> extras = new ArrayList<>();
    for (int i = 0; i < howMany; i++) {
      extras.add(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), i, Bytes.wrap(slhSign(i, m))));
    }
    PqSealCache.instance().recordExtras(parent.getNumber(), parent.getHash(), 0, extras);
  }

  private byte[] slhSign(final int index, final Bytes32 m) {
    return SealSchemes.SLH_DSA_128S.sign(slhKeys.get(index).privateKey(), m.toArray()).orElseThrow();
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
