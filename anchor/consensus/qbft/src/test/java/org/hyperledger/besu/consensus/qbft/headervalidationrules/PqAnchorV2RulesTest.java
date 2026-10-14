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
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.CHAIN_ID;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.H;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.VALIDATORS;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.header;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.parentHeader;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.HybridSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV2;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.rlp.RLPException;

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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.quality.Strictness;

/**
 * AERE ANCHOR V2 (2026-09-03): the two header rules judge the SCHEME-TAGGED certificate, and the codec
 * carries it in the sixth extraData element beside the v1 form.
 *
 * <p>Falcon seals come from a fake registry (a seal is valid iff it is exactly what the fake signs for
 * that index over M(parent)); SLH-DSA seals are REAL, from probe keys generated here and published in
 * a hybrid-1 registry loaded through the real system-configuration path.
 *
 * <p>Proven, each with its pair: R1 accepts the honest v2 header and refuses a stripped certificate
 * (digest mismatch), a v2 certificate below the v2 height, and a v1 certificate at the v2 height; R2
 * accepts the honest v2 header and refuses an SLH-DSA seal from an index without a Falcon seal, a
 * certificate short of one scheme, a tampered SLH-DSA signature, and a scheme the schedule does not
 * name; the codec round-trips both forms and refuses a non-canonical v2 certificate.
 */
public class PqAnchorV2RulesTest {

  private static final long V2 = H + 100L;
  private static final int K = 3;
  private static final String SLH = "slh-dsa-sha2-128s";
  private static final QbftExtraDataCodec CODEC = new QbftExtraDataCodec();

  @TempDir Path tmp;

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private final List<SealScheme.GeneratedPair> slhKeys = new ArrayList<>();
  private final FakeFalconRegistry falcon = new FakeFalconRegistry();

  private PqAnchorConfig armedV2;
  private PqAnchorDigestRule r1;
  private PqAnchorSealsRule r2;

  @BeforeEach
  void setUp() throws Exception {
    for (int i = 0; i < VALIDATORS.size(); i++) {
      slhKeys.add(SealSchemes.SLH_DSA_128S.generate(random));
    }
    armHybrid("0:falcon-512+" + SLH);
    armedV2 = new PqAnchorConfig(
        CHAIN_ID, H, Map.of(H, 0, V2, K), OptionalInt.empty(), false, OptionalInt.empty(),
        OptionalInt.empty(), V2);
    r1 = new PqAnchorDigestRule(armedV2);
    r2 = new PqAnchorSealsRule(armedV2, falcon);
  }

  @AfterEach
  void tearDown() {
    System.clearProperty(HybridSealSupport.PROPERTY_SCHEDULE);
    System.clearProperty(HybridSealSupport.PROPERTY_REGISTRY);
    HybridSealSupport.resetForTesting();
  }

  private void armHybrid(final String schedule) throws Exception {
    final StringBuilder p = new StringBuilder();
    p.append("formatVersion=hybrid-1\nchainId=").append(CHAIN_ID).append("\ncount=")
        .append(VALIDATORS.size()).append('\n');
    for (int i = 0; i < VALIDATORS.size(); i++) {
      p.append(i).append(".addr=").append(VALIDATORS.get(i).toHexString()).append('\n');
      p.append(i).append(".key.").append(SLH).append('=')
          .append(Bytes.wrap(slhKeys.get(i).publicRegistryForm()).toHexString()).append('\n');
    }
    final Path reg = tmp.resolve("hybrid-" + schedule.replaceAll("[^a-z0-9]", "-") + ".properties");
    Files.writeString(reg, p.toString());
    System.setProperty(HybridSealSupport.PROPERTY_SCHEDULE, schedule);
    System.setProperty(HybridSealSupport.PROPERTY_REGISTRY, reg.toAbsolutePath().toString());
    HybridSealSupport.resetForTesting();
    assertThat(HybridSealSupport.instance().registry()).isPresent();
  }

  // ------------------------------------------------------------------------------ certificates

  /** Falcon seals for indices 0..falconCount-1 and SLH-DSA seals for 0..slhCount-1, canonical. */
  private List<SchemeSeal> certificate(final BlockHeader parent, final int falconCount, final int slhCount) {
    final Bytes32 m = PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<SchemeSeal> out = new ArrayList<>();
    for (int i = 0; i < falconCount; i++) {
      out.add(new SchemeSeal(SealSchemes.FALCON_512.wireId(), i, FakeFalconRegistry.sign(i, m)));
    }
    for (int i = 0; i < slhCount; i++) {
      out.add(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), i,
          Bytes.wrap(SealSchemes.SLH_DSA_128S.sign(slhKeys.get(i).privateKey(), m.toArray()).orElseThrow())));
    }
    out.sort(PqAnchorV2.CANONICAL);
    return out;
  }

  private static Bytes extraDataV2(final Bytes vanity, final List<SchemeSeal> tagged) {
    return CODEC.encode(new BftExtraData(
        vanity, Collections.emptyList(), Optional.empty(), 0, VALIDATORS, Collections.emptyList(), tagged, BftExtraData.NO_CERTIFICATE_ROUND));
  }

  private static BlockHeader honestV2(final long number, final BlockHeader parent, final List<SchemeSeal> tagged) {
    final Bytes32 d = PqAnchorV2.anchorDigestV2(CHAIN_ID, number - 1L, parent.getHash().getBytes(), tagged);
    return header(number, parent.getHash(), extraDataV2(d, tagged));
  }

  // --------------------------------------------------------------------------------------- R1

  @Test
  public void r1AcceptsTheHonestV2HeaderAndRefusesAStrippedCertificate() {
    final BlockHeader parent = parentHeader(V2 + 4L);
    final List<SchemeSeal> tagged = certificate(parent, 5, 5);
    final BlockHeader honest = honestV2(V2 + 5L, parent, tagged);
    assertThat(r1.validate(honest, parent)).isTrue();
    // one SLH-DSA seal stripped under the ORIGINAL digest
    final List<SchemeSeal> stripped = new ArrayList<>(tagged);
    stripped.removeIf(s -> s.getSchemeWireId() == SealSchemes.SLH_DSA_128S.wireId() && s.getValidatorIndex() == 4);
    final BftExtraData decoded = CODEC.decodeRaw(honest.getExtraData());
    final BlockHeader strippedHeader =
        header(V2 + 5L, parent.getHash(), extraDataV2(decoded.getVanityData(), stripped));
    assertThat(r1.validate(strippedHeader, parent)).isFalse();
  }

  @Test
  public void r1RefusesAV2CertificateBelowTheV2HeightAndAV1CertificateAtIt() {
    // v2 below V2: the anchor height V2-1 (interval absent => every height from H is an anchor height)
    final BlockHeader parentBelow = parentHeader(V2 - 2L);
    final BlockHeader v2Early = honestV2(V2 - 1L, parentBelow, certificate(parentBelow, 5, 5));
    assertThat(r1.validate(v2Early, parentBelow)).isFalse();
    // v1 at V2: an honest v1 header (correct v1 digest) is still refused, the form is wrong
    final BlockHeader parent = parentHeader(V2 + 4L);
    final BlockHeader v1Late = PqAnchorTestSupport.honestHeader(V2 + 5L, parent.getHash(),
        List.of(PqAnchorTestSupport.seal(0), PqAnchorTestSupport.seal(1), PqAnchorTestSupport.seal(2)));
    assertThat(r1.validate(v1Late, parent)).isFalse();
    // control: the same v1 header is accepted by a rule whose V2 lies in the future
    final PqAnchorConfig v1World = new PqAnchorConfig(
        CHAIN_ID, H, Map.of(H, 0, V2, K), OptionalInt.empty(), false, OptionalInt.empty(),
        OptionalInt.empty(), V2 + 1_000L);
    assertThat(new PqAnchorDigestRule(v1World).validate(v1Late, parent)).isTrue();
  }

  // --------------------------------------------------------------------------------------- R2

  /**
   * AIP-22 stage 2, per-scheme intervals: Falcon on the 32 grid and SLH-DSA on the 128 grid, both
   * counted from H. At an anchor on the 128 grid the certificate must reach K SLH-DSA seals; at an
   * anchor on the 32 grid only, K Falcon seals suffice, and SLH-DSA seals carried there anyway are a
   * surplus that is VERIFIED (a tampered one still refuses), not ignored and not refused.
   */
  @Test
  public void r2WithPerSchemeIntervalsDemandsSlhDsaOnlyOnItsGridAndVerifiesSurplus() throws Exception {
    armHybrid("0:falcon-512/32+" + SLH + "/128");
    long hybridAnchor = H;
    while (hybridAnchor <= V2) {
      hybridAnchor += 128L;
    }
    final long falconOnlyAnchor = hybridAnchor + 32L;
    final BlockHeader p1 = parentHeader(hybridAnchor - 1L);
    assertThat(r2.validate(honestV2(hybridAnchor, p1, certificate(p1, K, 0)), p1, context())).isFalse();
    assertThat(r2.validate(honestV2(hybridAnchor, p1, certificate(p1, K, K)), p1, context())).isTrue();
    final BlockHeader p2 = parentHeader(falconOnlyAnchor - 1L);
    assertThat(r2.validate(honestV2(falconOnlyAnchor, p2, certificate(p2, K, 0)), p2, context())).isTrue();
    assertThat(r2.validate(honestV2(falconOnlyAnchor, p2, certificate(p2, K, K)), p2, context())).isTrue();
    final List<SchemeSeal> surplus = new ArrayList<>(certificate(p2, K, K));
    for (int i = 0; i < surplus.size(); i++) {
      final SchemeSeal s = surplus.get(i);
      if (s.getSchemeWireId() == SealSchemes.SLH_DSA_128S.wireId()) {
        final byte[] b = s.getSignature().toArray();
        b[b.length / 2] ^= 1;
        surplus.set(i, new SchemeSeal(s.getSchemeWireId(), s.getValidatorIndex(), Bytes.wrap(b)));
        break;
      }
    }
    surplus.sort(PqAnchorV2.CANONICAL);
    assertThat(r2.validate(honestV2(falconOnlyAnchor, p2, surplus), p2, context())).isFalse();
  }

  @Test
  public void r2AcceptsTheHonestV2HeaderWithKSealsPerScheme() {
    final BlockHeader parent = parentHeader(V2 + 4L);
    assertThat(r2.validate(honestV2(V2 + 5L, parent, certificate(parent, K, K)), parent, context())).isTrue();
    // more than K of each is fine too: K is a floor
    assertThat(r2.validate(honestV2(V2 + 5L, parent, certificate(parent, 5, 5)), parent, context())).isTrue();
  }

  @Test
  public void r2RefusesAnSlhDsaSealFromAnIndexWithoutAFalconSeal() {
    final BlockHeader parent = parentHeader(V2 + 4L);
    final List<SchemeSeal> tagged = certificate(parent, K, K + 1); // SLH-DSA from index K has no Falcon
    assertThat(r2.validate(honestV2(V2 + 5L, parent, tagged), parent, context())).isFalse();
  }

  @Test
  public void r2RefusesACertificateShortOfOneScheme() {
    final BlockHeader parent = parentHeader(V2 + 4L);
    assertThat(r2.validate(honestV2(V2 + 5L, parent, certificate(parent, 5, K - 1)), parent, context()))
        .describedAs("K Falcon seals and only K-1 SLH-DSA: the schedule demands K of EVERY scheme")
        .isFalse();
    assertThat(r2.validate(honestV2(V2 + 5L, parent, certificate(parent, K - 1, K - 1)), parent, context()))
        .describedAs("short of Falcon as well")
        .isFalse();
  }

  @Test
  public void r2RefusesATamperedSlhDsaSignature() {
    final BlockHeader parent = parentHeader(V2 + 4L);
    final List<SchemeSeal> tagged = new ArrayList<>(certificate(parent, K, K));
    for (int i = 0; i < tagged.size(); i++) {
      final SchemeSeal s = tagged.get(i);
      if (s.getSchemeWireId() == SealSchemes.SLH_DSA_128S.wireId() && s.getValidatorIndex() == 1) {
        final byte[] sig = s.getSignature().toArray();
        sig[sig.length / 2] ^= 0x01;
        tagged.set(i, new SchemeSeal(s.getSchemeWireId(), s.getValidatorIndex(), Bytes.wrap(sig)));
      }
    }
    assertThat(r2.validate(honestV2(V2 + 5L, parent, tagged), parent, context())).isFalse();
  }

  @Test
  public void r2RefusesASchemeTheScheduleDoesNotName() throws Exception {
    armHybrid("0:falcon-512");
    final BlockHeader parent = parentHeader(V2 + 4L);
    assertThat(r2.validate(honestV2(V2 + 5L, parent, certificate(parent, K, K)), parent, context()))
        .describedAs("SLH-DSA seals carried while the schedule names Falcon only")
        .isFalse();
    assertThat(r2.validate(honestV2(V2 + 5L, parent, certificate(parent, K, 0)), parent, context()))
        .describedAs("control: a Falcon-only v2 certificate under a Falcon-only schedule")
        .isTrue();
  }

  // ------------------------------------------------------------------------------------ codec

  @Test
  public void theCodecRoundTripsBothFormsAndRefusesANonCanonicalV2Certificate() {
    final BlockHeader parent = parentHeader(V2 + 4L);
    final List<SchemeSeal> tagged = certificate(parent, 2, 2);
    final Bytes v2 = extraDataV2(Bytes32.ZERO, tagged);
    final BftExtraData back = CODEC.decodeRaw(v2);
    assertThat(back.getHybridSeals()).isEqualTo(tagged);
    assertThat(back.getFalconSeals()).isEmpty();
    // the v1 form still round-trips through the same slot
    final List<FalconSeal> v1 = List.of(PqAnchorTestSupport.seal(0), PqAnchorTestSupport.seal(1));
    final BftExtraData backV1 = CODEC.decodeRaw(PqAnchorTestSupport.extraData(Bytes32.ZERO, v1));
    assertThat(backV1.getFalconSeals()).containsExactlyElementsOf(v1);
    assertThat(backV1.getHybridSeals()).isEmpty();
    // a v2 certificate written out of canonical order is refused at decode, not silently reordered
    final List<SchemeSeal> unsorted = new ArrayList<>(tagged);
    Collections.reverse(unsorted);
    // the holder accepts any list; it is the ENCODER that refuses, so no header can carry it
    assertThatThrownBy(() -> CODEC.encode(new BftExtraData(
            Bytes32.ZERO, Collections.emptyList(), Optional.empty(), 0, VALIDATORS,
            Collections.emptyList(), unsorted, BftExtraData.NO_CERTIFICATE_ROUND)))
        .isInstanceOf(RuntimeException.class);
    // hand-built non-canonical bytes: the same seals, encoded by hand out of order, do not decode
    final Bytes canonical = PqAnchorV2.encode(tagged);
    final BftExtraData holder = new BftExtraData(
        Bytes32.ZERO, Collections.emptyList(), Optional.empty(), 0, VALIDATORS, Collections.emptyList(), tagged, BftExtraData.NO_CERTIFICATE_ROUND);
    final Bytes good = CODEC.encode(holder);
    assertThat(good.toHexString()).contains(canonical.toUnprefixedHexString());
    final Bytes swapped = Bytes.fromHexString(good.toHexString().replace(
        canonical.toUnprefixedHexString(), PqAnchorV2.encode(List.of(tagged.get(0))).toUnprefixedHexString()));
    assertThatThrownBy(() -> CODEC.decodeRaw(swapped)).isInstanceOf(RLPException.class);
  }

  // ------------------------------------------------------------------- D-328: the round substitution

  @Test
  public void replacingTheRoundInABlockKeepsTheV2Certificate() {
    // 2026-09-03, testnet 28001: every sealed v2 header lost its certificate at replaceRoundInBlock,
    // because that copy went through the v1 constructor; R1 then refused block 168032 for 3 hours.
    final BlockHeader parent = parentHeader(V2 + 4L);
    final List<SchemeSeal> tagged = certificate(parent, K, K);
    final BlockHeader honest = honestV2(V2 + 5L, parent, tagged);
    final org.hyperledger.besu.ethereum.core.Block block =
        new org.hyperledger.besu.ethereum.core.Block(honest, org.hyperledger.besu.ethereum.core.BlockBody.empty());
    final org.hyperledger.besu.ethereum.core.Block substituted =
        new org.hyperledger.besu.consensus.common.bft.BftBlockInterface(CODEC)
            .replaceRoundInBlock(block, 7, org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions.forCommittedSeal(CODEC));
    final BftExtraData after = CODEC.decodeRaw(substituted.getHeader().getExtraData());
    assertThat(after.getRound()).isEqualTo(7);
    assertThat(after.getHybridSeals()).describedAs("the v2 certificate survives the round substitution").isEqualTo(tagged);
    assertThat(after.getFalconSeals()).isEmpty();
    assertThat(r1.validate(substituted.getHeader(), parent)).describedAs("R1 still binds it").isTrue();
  }

  // ---------------------------------------------------------------------------------- helpers

  private static ProtocolContext context() {
    return contextWith(VALIDATORS);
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

  /** Index i is VALIDATORS.get(i); a seal is valid iff it is exactly what {@link #sign} produces. */
  private static final class FakeFalconRegistry implements PqSignerRegistry {
    static Bytes sign(final int index, final Bytes32 message) {
      final byte[] out = new byte[655];
      out[0] = (byte) index;
      for (int i = 0; i < 32; i++) {
        out[1 + i] = message.get(i);
      }
      for (int i = 33; i < out.length; i++) {
        out[i] = (byte) ((i * (index + 3) + 7) & 0xFF);
      }
      return Bytes.wrap(out);
    }

    @Override
    public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
      return validatorIndex >= 0 && validatorIndex < VALIDATORS.size() ? VALIDATORS.get(validatorIndex) : null;
    }

    @Override
    public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
      return addressForIndexAtHistoric(blockNumber, validatorIndex);
    }

    @Override
    public boolean verifyAtHistoric(
        final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
      return message.size() == 32 && sign(validatorIndex, Bytes32.wrap(message)).equals(signature);
    }

    @Override
    public boolean verifyAtOwnHead(
        final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
      return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
    }
  }
}
