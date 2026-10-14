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
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV2;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV3;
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

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;

/**
 * AERE 1(b), step 3 (2026-10-01): R2 on a v3 certificate through the REAL rule, with a real protocol context (the
 * parent's set from the validator provider) and a registry of real Falcon-512 keys, generated per run. Every negative
 * differs from the accepted header in one field and is refused for the reason named; the R2-only refusal of a v3 below
 * H_r is built so that, without its own check, the v2 judgement WOULD accept it (its rows are valid COMMIT-1 seals over
 * the parent), so the probe cannot pass on a refusal that comes from somewhere else. Added after the adversarial review
 * of step 3, which found the null-context version vacuous.
 */
public class PqAnchorV3SealsRuleTest {

  private static final long CHAIN = PqAnchorTestSupport.CHAIN_ID;
  private static final long H = PqAnchorTestSupport.H;
  private static final long HR = 1_100L;
  private static final QbftExtraDataCodec CODEC = new QbftExtraDataCodec();
  private static final byte FALCON = SealSchemes.FALCON_512.wireId();
  private static final Address OUTSIDER = Address.fromHexString("0x00000000000000000000000000000000000000ff");

  private final Map<Integer, SealScheme.PrivateHandle> secret = new HashMap<>();
  private final Map<Integer, byte[]> publicKeys = new HashMap<>();
  private final Map<Integer, Address> bindings = new HashMap<>();

  private final PqSignerRegistry registry =
      new PqSignerRegistry() {
        @Override
        public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
          return bindings.get(validatorIndex);
        }

        @Override
        public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
          return bindings.get(validatorIndex);
        }

        @Override
        public boolean verifyAtHistoric(
            final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
          final byte[] pk = publicKeys.get(validatorIndex);
          return pk != null && SealSchemes.FALCON_512.verifyRaw(pk, message.toArray(), signature.toArray());
        }

        @Override
        public boolean verifyAtOwnHead(
            final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
          return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
        }
      };

  public PqAnchorV3SealsRuleTest() {
    final SecureRandom random = SecureRandomProvider.createSecureRandom();
    for (int i = 0; i < 4; i++) {
      final SealScheme.GeneratedPair pair = SealSchemes.FALCON_512.generate(random);
      secret.put(i, pair.privateKey());
      publicKeys.put(i, pair.publicRegistryForm());
      bindings.put(i, PqAnchorTestSupport.VALIDATORS.get(i));
    }
  }

  private static ProtocolContext context(final Collection<Address> set) {
    final ValidatorProvider vp = mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(vp.getValidatorsForBlock(any())).thenReturn(set);
    when(vp.getValidatorsAfterBlock(any())).thenReturn(set);
    final BftContext bft = mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bft.getValidatorProvider()).thenReturn(vp);
    when(bft.as(any())).thenReturn(bft);
    return new ProtocolContext.Builder().withConsensusContext(bft).build();
  }

  private static PqAnchorConfig cfg(final int k) {
    return new PqAnchorConfig(CHAIN, H, Map.of(H, k), OptionalInt.empty(), false)
        .withAnchorV2Block(H)
        .withCommitRoundBlock(HR);
  }

  private SchemeSeal seal(final int i, final Bytes32 message) {
    return new SchemeSeal(FALCON, i, Bytes.wrap(SealSchemes.FALCON_512.sign(secret.get(i), message.toArray()).orElseThrow()));
  }

  private List<SchemeSeal> seals(final Bytes32 message, final int... idx) {
    final List<SchemeSeal> out = new ArrayList<>();
    for (final int i : idx) {
      out.add(seal(i, message));
    }
    out.sort(PqAnchorV2.CANONICAL);
    return out;
  }

  private static Bytes32 mR(final BlockHeader parent, final int r) {
    return PqAnchor.commitMessageRound(CHAIN, parent.getNumber(), r, parent.getHash().getBytes());
  }

  /** A v3 header over the parent: certificate round r, its rows, D3 in the vanity, element 3 = headerRound. */
  private static BlockHeader v3(final BlockHeader parent, final int r, final List<SchemeSeal> rows, final int headerRound) {
    final Bytes32 d3 =
        PqAnchorV3.anchorDigestV3(CHAIN, parent.getNumber(), parent.getHash().getBytes(), new PqAnchorV3.Certificate(r, rows));
    final Bytes extra =
        CODEC.encode(new BftExtraData(d3, List.of(), Optional.empty(), headerRound, PqAnchorTestSupport.VALIDATORS, List.of(), rows, r));
    return PqAnchorTestSupport.header(parent.getNumber() + 1L, parent.getHash(), extra);
  }

  private static BlockHeader v2(final BlockHeader parent, final List<SchemeSeal> rows) {
    final Bytes32 d2 = PqAnchorV2.anchorDigestV2(CHAIN, parent.getNumber(), parent.getHash().getBytes(), rows);
    final Bytes extra =
        CODEC.encode(new BftExtraData(d2, List.of(), Optional.empty(), 0, PqAnchorTestSupport.VALIDATORS, List.of(), rows, BftExtraData.NO_CERTIFICATE_ROUND));
    return PqAnchorTestSupport.header(parent.getNumber() + 1L, parent.getHash(), extra);
  }

  private boolean r2(final int k, final BlockHeader h, final BlockHeader parent) {
    return new PqAnchorSealsRule(cfg(k), registry).validate(h, parent, context(PqAnchorTestSupport.VALIDATORS));
  }

  @Test
  public void anHonestV3OfRoundThreeIsAcceptedByBothRules() {
    final BlockHeader p = PqAnchorTestSupport.parentHeader(HR - 1L);
    final BlockHeader h = v3(p, 3, seals(mR(p, 3), 0, 1, 2), 0);
    assertThat(new PqAnchorDigestRule(cfg(3)).validate(h, p)).isTrue();
    assertThat(r2(3, h, p)).as("three seals of round 3 over M_3, K = 3").isTrue();
  }

  @Test
  public void theSealsOfRoundZeroUnderARoundThreeCertificateAreRefused() {
    final BlockHeader p = PqAnchorTestSupport.parentHeader(HR - 1L);
    final List<SchemeSeal> r0 = seals(mR(p, 0), 0, 1, 2);
    assertThat(r2(3, v3(p, 0, r0, 0), p)).as("control: the same seals under round 0").isTrue();
    assertThat(r2(3, v3(p, 3, r0, 0), p)).as("the round-0 seals named as round 3").isFalse();
  }

  @Test
  public void belowTheThresholdIsRefused() {
    final BlockHeader p = PqAnchorTestSupport.parentHeader(HR - 1L);
    final BlockHeader h = v3(p, 3, seals(mR(p, 3), 0, 1, 2), 0);
    assertThat(r2(3, h, p)).isTrue();
    assertThat(r2(4, h, p)).as("three seals, K = 4").isFalse();
  }

  @Test
  public void anIndexBoundOutsideTheParentsSetIsRefused() {
    final BlockHeader p = PqAnchorTestSupport.parentHeader(HR - 1L);
    final BlockHeader h = v3(p, 3, seals(mR(p, 3), 0, 1, 2), 0);
    assertThat(r2(3, h, p)).isTrue();
    bindings.put(2, OUTSIDER);
    assertThat(r2(3, h, p)).as("index 2 bound to an address outside set(p)").isFalse();
  }

  @Test
  public void theRoundOfElementThreeIsNotComparedWithTheCertificate() {
    final BlockHeader p = PqAnchorTestSupport.parentHeader(HR - 1L);
    assertThat(r2(3, v3(p, 3, seals(mR(p, 3), 0, 1, 2), 5), p))
        .as("the header was decided in round 5, the parent's certificate is of round 3")
        .isTrue();
  }

  @Test
  public void anEmptyV3IsValidOnlyAtKZero() {
    final BlockHeader p = PqAnchorTestSupport.parentHeader(HR - 1L);
    final BlockHeader empty = v3(p, 0, List.of(), 0);
    assertThat(r2(0, empty, p)).isTrue();
    assertThat(r2(1, empty, p)).isFalse();
  }

  @Test
  public void aV3BelowHrIsRefusedByR2ItselfEvenWhenItsRowsWouldPassAsV2() {
    final BlockHeader p = PqAnchorTestSupport.parentHeader(HR - 51L);
    final Bytes32 commitOne = PqAnchor.commitMessage(CHAIN, p.getNumber(), p.getHash().getBytes());
    final List<SchemeSeal> rows = seals(commitOne, 0, 1, 2);
    assertThat(r2(3, v2(p, rows), p)).as("control: the rows are a valid v2 certificate at this height").isTrue();
    assertThat(r2(3, v3(p, 0, rows, 0), p)).as("the same rows as a v3 below H_r").isFalse();
  }

  @Test
  public void r1RefusesAV3WhereverTheFormIsNotV3AndOnlyTheBrakeLetsItThrough() {
    // a grid of 32 from H, so a NON-anchor height exists above H_r: H_r = H + 32 * 5
    final long hr = H + 32L * 5;
    final PqAnchorConfig grid =
        new PqAnchorConfig(CHAIN, H, Map.of(H, 0), OptionalInt.empty(), false)
            .withAnchorInterval(OptionalInt.of(32))
            .withAnchorV2Block(H + 32L * 2)
            .withCommitRoundBlock(hr);
    final PqAnchorDigestRule r1 = new PqAnchorDigestRule(grid);
    final BlockHeader atHr = PqAnchorTestSupport.parentHeader(hr - 1L);
    assertThat(r1.validate(v3(atHr, 0, seals(mR(atHr, 0), 0), 0), atHr)).as("control: a v3 at H_r").isTrue();
    final BlockHeader off = PqAnchorTestSupport.parentHeader(hr + 9L);
    assertThat(grid.certificateFormAt(hr + 10L)).isEqualTo(PqAnchorConfig.CertificateForm.NONE);
    assertThat(r1.validate(v3(off, 0, seals(mR(off, 0), 0), 0), off)).as("a v3 at a non-anchor height above H_r").isFalse();
    final BlockHeader belowH = PqAnchorTestSupport.parentHeader(H - 11L);
    assertThat(r1.validate(v3(belowH, 0, seals(mR(belowH, 0), 0), 0), belowH)).as("a v3 below H").isFalse();
    final PqAnchorDigestRule noHr =
        new PqAnchorDigestRule(new PqAnchorConfig(CHAIN, H, Map.of(H, 0), OptionalInt.empty(), false).withAnchorV2Block(H));
    assertThat(noHr.validate(v3(off, 0, seals(mR(off, 0), 0), 0), off)).as("H_r unset: refused at every height (L1)").isFalse();
    final PqAnchorDigestRule braked =
        new PqAnchorDigestRule(new PqAnchorConfig(CHAIN, H, Map.of(H, 0), OptionalInt.empty(), true));
    assertThat(braked.validate(v3(off, 0, seals(mR(off, 0), 0), 0), off)).as("under the brake every anchor rule is inert").isTrue();
    assertThat(QbftExtraDataCodec.carriesV3Certificate(v3(off, 0, List.of(), 0).getExtraData())).isTrue();
    assertThat(QbftExtraDataCodec.carriesV3Certificate(v2(off, seals(mR(off, 0), 0)).getExtraData())).isFalse();
  }
}
