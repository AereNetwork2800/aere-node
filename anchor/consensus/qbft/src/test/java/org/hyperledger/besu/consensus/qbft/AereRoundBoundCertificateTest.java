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
package org.hyperledger.besu.consensus.qbft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqFinalityTags;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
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
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockInterfaceAdaptor;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorDigestRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorSealsRule;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.function.LongPredicate;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;

/**
 * AERE 1(b), D-470, pasul 5 (2026-10-02): RF1 REDONE ON THE NEW FORM (project 5.4, marker AERE-Q3-RF1-V3). The execution
 * of {@link AereRoundFreeCertificateTest}, at N = 10 (Q = 7, f = 3), validators 0..8 honest, X = 9 the single bad key,
 * height 3: round 0, validators 0, 1, 2 (and X) commit p; round 2, validators 4, 5, 6 (and X) commit p; round 3, 0..6
 * commit p', which is DECIDED. Here every seal is produced on the EMITTER's path (PqAnchorProducer.commitSealMessage, the
 * one place, under the configuration in force), so below H_r the seals are COMMIT-1 (one message for every round) and
 * from H_r - 1 they are M_r (one message per round). The anchor of X is at 4 = H_r.
 *
 * <ul>
 *   <li>below H_r (the control that the fixture can express the attack; if it fails the verdict is STRICAT, never green):
 *       X's v2 anchor over p with the seven seals of rounds 0 and 2 passes R1 and R2;
 *   <li>from H_r: X's best one-round v3 (r = 0 or r = 2, four seals) is refused with V3-05; the v3 that carries all seven
 *       under r = 2 is refused with V3-07, naming a round-0 index; decidedBy and B1 never name p; the honest v3 of round 3
 *       over p' is accepted and decides p', the PARENT; K lowered to 4 by the ceiling lets R2 accept four round-0 seals,
 *       and still nothing decides p.
 * </ul>
 *
 * <p>The restart half (SEALSTORE-2 and the finalized tag) is the app module's AereRoundBoundRestartTest.
 */
public class AereRoundBoundCertificateTest {

  private static final long CHAIN = 220_891L;
  private static final long ANCHOR_BLOCK = 2L;
  private static final long V2 = 3L;
  private static final long HR = 4L;
  private static final long H_EV = 3L;
  private static final int VALIDATORS = 10;
  private static final int X = 9;
  private static final int K = 7;
  private static final byte FALCON = SealSchemes.FALCON_512.wireId();

  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();
  private final QbftBlockInterface blockInterface =
      new QbftBlockInterfaceAdaptor(new BftBlockInterface(codec));
  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private final List<Address> validators = new ArrayList<>();
  private final List<byte[]> falconPublic = new ArrayList<>();
  private final List<SealScheme.PrivateHandle> falconPrivate = new ArrayList<>();
  private long tag;

  private Block genesis;
  private Block b1;
  private Block b2;
  private Block p;
  private Block pPrime;

  // round-free (COMMIT-1) seals, made under the configuration without H_r
  private final List<SchemeSeal> freeRoundZeroOnP = new ArrayList<>();
  private final List<SchemeSeal> freeRoundTwoOnP = new ArrayList<>();
  // round-bound (M_r) seals, made under the configuration with H_r
  private final List<SchemeSeal> boundRoundZeroOnP = new ArrayList<>();
  private final List<SchemeSeal> boundRoundTwoOnP = new ArrayList<>();
  private final List<SchemeSeal> boundRoundThreeOnPPrime = new ArrayList<>();

  private static PqAnchorConfig config(final boolean armHr, final OptionalInt ceiling) {
    final PqAnchorConfig c =
        new PqAnchorConfig(
                CHAIN,
                ANCHOR_BLOCK,
                Map.of(ANCHOR_BLOCK, K),
                ceiling,
                false,
                OptionalInt.empty(),
                OptionalInt.empty())
            .withAnchorV2Block(V2);
    return armHr ? c.withCommitRoundBlock(HR) : c;
  }

  private static final PqAnchorConfig WITHOUT_HR = config(false, OptionalInt.empty());
  private static final PqAnchorConfig WITH_HR = config(true, OptionalInt.empty());
  private static final PqAnchorConfig WITH_HR_CEILING_4 = config(true, OptionalInt.of(4));

  @BeforeEach
  public void setUp() {
    for (int i = 0; i < VALIDATORS; i++) {
      validators.add(Address.fromHexString("0x" + "0".repeat(38) + "c" + i));
      final SealScheme.GeneratedPair pair = SealSchemes.FALCON_512.generate(random);
      falconPublic.add(pair.publicRegistryForm());
      falconPrivate.add(pair.privateKey());
    }
    genesis = block(null);
    b1 = block(genesis);
    b2 = block(b1);
    p = block(b2);
    pPrime = block(b2);
    PqAnchorProducer.useConfigForTesting(WITHOUT_HR);
    for (final int i : new int[] {0, 1, 2, X}) {
      freeRoundZeroOnP.add(seal(i, p, 0));
    }
    for (final int i : new int[] {4, 5, 6, X}) {
      freeRoundTwoOnP.add(seal(i, p, 2));
    }
    PqAnchorProducer.useConfigForTesting(WITH_HR);
    for (final int i : new int[] {0, 1, 2, X}) {
      boundRoundZeroOnP.add(seal(i, p, 0));
    }
    for (final int i : new int[] {4, 5, 6, X}) {
      boundRoundTwoOnP.add(seal(i, p, 2));
    }
    for (int i = 0; i <= 6; i++) {
      boundRoundThreeOnPPrime.add(seal(i, pPrime, 3));
    }
  }

  @AfterEach
  public void tearDown() {
    PqAnchorProducer.useConfigForTesting(null);
  }

  // ------------------------------------------------------------------------------------------
  // the fixture
  // ------------------------------------------------------------------------------------------

  @Test
  public void controlTheEmitterSignsCommitOneBelowHrAndMrFromHrMinusOne() {
    PqAnchorProducer.useConfigForTesting(WITHOUT_HR);
    final Bytes32 free = message(p, 2);
    assertThat(free)
        .as("control: below H_r the emitter's message is COMMIT-1, the same for every round")
        .isEqualTo(PqAnchor.commitMessage(CHAIN, 3L, p.getHash().getBytes()))
        .isEqualTo(message(p, 0));
    PqAnchorProducer.useConfigForTesting(WITH_HR);
    assertThat(message(p, 2))
        .as("control: from H_r - 1 it is M_2 over the on-chain hash of p (the primitive of 1.1)")
        .isEqualTo(PqAnchor.commitMessageRound(CHAIN, 3L, 2, p.getHash().getBytes()))
        .isNotEqualTo(message(p, 0))
        .isNotEqualTo(free);
  }

  @Test
  public void belowHrTheMixedAnchorOverTheUndecidedSiblingPassesR1AndR2() {
    PqAnchorProducer.useConfigForTesting(WITHOUT_HR);
    final List<SchemeSeal> seven = new ArrayList<>(freeRoundZeroOnP);
    seven.addAll(withoutX(freeRoundTwoOnP));
    final Block anchor = v2AnchorOver(p, seven);
    assertThat(indexes(anchor)).as("control: the seals of rounds 0 and 2 and X's").containsExactly(0, 1, 2, 4, 5, 6, X);
    assertThat(new PqAnchorDigestRule(WITHOUT_HR).validate(anchor.getHeader(), p.getHeader()))
        .as("control (sub H_r): R1 accepts X's anchor over p")
        .isTrue();
    assertThat(new PqAnchorSealsRule(WITHOUT_HR, registry()).validate(anchor.getHeader(), p.getHeader(), context()))
        .as("control (sub H_r): R2 accepts X's anchor over p, seven seals of rounds 0 and 2 over COMMIT-1(p): the gap")
        .isTrue();
  }

  // ------------------------------------------------------------------------------------------
  // from H_r: the rules
  // ------------------------------------------------------------------------------------------

  @Test
  public void fromHrXsBestOneRoundCertificateIsRefusedWithV305() {
    PqAnchorProducer.useConfigForTesting(WITH_HR);
    for (final int round : new int[] {0, 2}) {
      final List<SchemeSeal> rows = round == 0 ? boundRoundZeroOnP : boundRoundTwoOnP;
      final Block anchor = v3AnchorOver(p, round, rows);
      assertThat(new PqAnchorDigestRule(WITH_HR).validate(anchor.getHeader(), p.getHeader()))
          .as("control: R1 accepts the form and the digest of X's v3 of round %s (so the refusal is R2's)", round)
          .isTrue();
      assertThat(new PqAnchorSealsRule(WITH_HR, registry()).validate(anchor.getHeader(), p.getHeader(), context()))
          .as("AERE-Q3-RF1-V3: R2 refuses X's best v3 of round %s, four seals of one round", round)
          .isFalse();
      assertThat(judge(WITH_HR, anchor).code())
          .as("the code: 4 < K = 7 (V3-05), round %s", round)
          .isEqualTo(PqAnchorV3.V3_05);
    }
  }

  @Test
  public void fromHrTheSevenSealsOfTwoRoundsUnderOneRoundAreRefusedWithV307NamingTheOtherRound() {
    PqAnchorProducer.useConfigForTesting(WITH_HR);
    final List<SchemeSeal> underTwo = new ArrayList<>(withoutX(boundRoundZeroOnP));
    underTwo.addAll(boundRoundTwoOnP);
    final Block anchorTwo = v3AnchorOver(p, 2, underTwo);
    assertThat(indexes(anchorTwo)).as("control: seven distinct members").containsExactly(0, 1, 2, 4, 5, 6, X);
    assertThat(new PqAnchorSealsRule(WITH_HR, registry()).validate(anchorTwo.getHeader(), p.getHeader(), context()))
        .as("AERE-Q3-RF1-V3: R2 refuses the seven seals of rounds 0 and 2 under one round")
        .isFalse();
    final PqAnchorV3.Verdict two = judge(WITH_HR, anchorTwo);
    assertThat(two.code()).isEqualTo(PqAnchorV3.V3_07);
    assertThat(two.reason())
        .as("project 5.4: the refusal names the first index whose seal is of round 0 (index 0)")
        .contains("seal of index 0 does not verify");
    final List<SchemeSeal> underZero = new ArrayList<>(boundRoundZeroOnP);
    underZero.addAll(withoutX(boundRoundTwoOnP));
    final PqAnchorV3.Verdict zero = judge(WITH_HR, v3AnchorOver(p, 0, underZero));
    assertThat(zero.code()).as("the same seven under round 0").isEqualTo(PqAnchorV3.V3_07);
    assertThat(zero.reason()).as("names the first round-2 index (4)").contains("seal of index 4 does not verify");
  }

  @Test
  public void fromHrTheHonestRoundThreeCertificateOverTheDecidedSiblingIsAcceptedAndDecidesTheParent() {
    PqAnchorProducer.useConfigForTesting(WITH_HR);
    final Block honest = v3AnchorOver(pPrime, 3, boundRoundThreeOnPPrime);
    assertThat(new PqAnchorDigestRule(WITH_HR).validate(honest.getHeader(), pPrime.getHeader())).isTrue();
    assertThat(new PqAnchorSealsRule(WITH_HR, registry()).validate(honest.getHeader(), pPrime.getHeader(), context()))
        .as("the honest v3 of round 3 with Q = 7 over p' is accepted by R2")
        .isTrue();
    final MutableBlockchain chain = chain(List.of(b1, b2, pPrime, honest));
    final AereDecidedHead.Decided parent = new AereDecidedHead.Decided(3L, pPrime.getHash());
    assertThat(decision(WITH_HR, h -> false).decidedBy(chain, honest.getHeader()))
        .as("Q of round 3 over M_3(p'): the PARENT p', below H_hdr")
        .contains(parent);
    assertThat(decision(WITH_HR, h -> h >= HR).decidedBy(chain, honest.getHeader()))
        .as("and from H_hdr")
        .contains(parent);
    final MutableBlockchain reader = chain(List.of(b1, b2, pPrime));
    AerePqFinalityTags.installDecided(WITH_HR, reader, decision(WITH_HR, h -> false).over(reader));
    reader.appendBlock(honest, List.of());
    assertThat(reader.getFinalized()).as("B1 names p'").contains(pPrime.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // from H_r: decidedBy and B1 never name p
  // ------------------------------------------------------------------------------------------

  @Test
  public void fromHrDecidedByNeverNamesTheUndecidedSibling() {
    PqAnchorProducer.useConfigForTesting(WITH_HR);
    // every certificate X can write over p: one round alone (four rows), or all seven members under round 2 or 0 (X's
    // own seal taken from the named round, so four rows of that round verify in each)
    final List<SchemeSeal> sevenUnderTwo = new ArrayList<>(withoutX(boundRoundZeroOnP));
    sevenUnderTwo.addAll(boundRoundTwoOnP);
    final List<SchemeSeal> sevenUnderZero = new ArrayList<>(boundRoundZeroOnP);
    sevenUnderZero.addAll(withoutX(boundRoundTwoOnP));
    final List<Block> anchors =
        List.of(
            v3AnchorOver(p, 0, boundRoundZeroOnP),
            v3AnchorOver(p, 2, boundRoundTwoOnP),
            v3AnchorOver(p, 2, sevenUnderTwo),
            v3AnchorOver(p, 0, sevenUnderZero));
    for (final Block anchor : anchors) {
      final MutableBlockchain chain = chain(List.of(b1, b2, pPrime, p, anchor));
      final int round = codec.decodeRaw(anchor.getHeader().getExtraData()).getCertificateRound().getAsInt();
      assertThat(decision(WITH_HR, h -> false).decidedBy(chain, anchor.getHeader()))
          .as("AERE-Q3-RF1-V3: below H_hdr nothing (4 of a round < Q, no ECDSA branch), round %s", round)
          .isEmpty();
      assertThat(decision(WITH_HR, h -> h >= HR).decidedBy(chain, anchor.getHeader()))
          .as(
              "AERE-Q3-RF1-V3: from H_hdr never p; four members of round %s (f + 1) give the grandparent, block 2",
              round)
          .contains(new AereDecidedHead.Decided(2L, b2.getHash()));
    }
  }

  @Test
  public void fromHrTheFinalizedTagNeverNamesTheUndecidedSibling() {
    PqAnchorProducer.useConfigForTesting(WITH_HR);
    final List<SchemeSeal> seven = new ArrayList<>(withoutX(boundRoundZeroOnP));
    seven.addAll(boundRoundTwoOnP);
    final Block anchor = v3AnchorOver(p, 2, seven);
    for (final boolean fromHhdr : new boolean[] {false, true}) {
      final MutableBlockchain reader = chain(List.of(b1, b2, pPrime));
      final LongPredicate hhdr = fromHhdr ? h -> h >= HR : h -> false;
      AerePqFinalityTags.installDecided(WITH_HR, reader, decision(WITH_HR, hhdr).over(reader));
      reader.appendBlock(p, List.of());
      reader.appendBlock(anchor, List.of());
      assertThat(reader.getChainHeadHeader().getHash())
          .as("control: the reader follows the heavier branch p <- A")
          .isEqualTo(anchor.getHash());
      assertThat(reader.getFinalized())
          .as("AERE-Q3-RF1-V3: B1 never names p (from H_hdr: %s)", fromHhdr)
          .isNotEqualTo(Optional.of(p.getHash()));
      if (fromHhdr) {
        assertThat(reader.getFinalized())
            .as("control: the tag did move, onto block 2, the grandparent the four seals of round 2 decide")
            .contains(b2.getHash());
      } else {
        assertThat(reader.getFinalized()).as("below H_hdr nothing moves it").isEmpty();
      }
    }
  }

  @Test
  public void fromHrACeilingOfFourLetsR2AcceptFourSealsOfOneRoundButNothingDecidesP() {
    PqAnchorProducer.useConfigForTesting(WITH_HR_CEILING_4);
    assertThat(WITH_HR_CEILING_4.minSealsAt(HR)).as("control: the ceiling lowers K to 4").isEqualTo(4);
    final Block anchor = v3AnchorOver(p, 0, boundRoundZeroOnP);
    assertThat(
            new PqAnchorSealsRule(WITH_HR_CEILING_4, registry())
                .validate(anchor.getHeader(), p.getHeader(), context()))
        .as("control: at K = 4 R2 accepts X's four seals of round 0 over p (K is the rule's floor, H6)")
        .isTrue();
    final MutableBlockchain chain = chain(List.of(b1, b2, pPrime, p, anchor));
    assertThat(decision(WITH_HR_CEILING_4, h -> false).decidedBy(chain, anchor.getHeader()))
        .as("AERE-Q3-RF1-V3: what R2 accepts at K = 4 does not decide p: the parent needs Q = 7")
        .isEmpty();
    assertThat(decision(WITH_HR_CEILING_4, h -> h >= HR).decidedBy(chain, anchor.getHeader()))
        .as("and from H_hdr only the grandparent")
        .contains(new AereDecidedHead.Decided(2L, b2.getHash()));
  }

  // ------------------------------------------------------------------------------------------
  // fixture
  // ------------------------------------------------------------------------------------------

  private AereCertifiedDecision decision(final PqAnchorConfig cfg, final LongPredicate headerSealActive) {
    return new AereCertifiedDecision(cfg, codec, registry(), h -> validators, headerSealActive, H_EV);
  }

  private PqAnchorV3.Verdict judge(final PqAnchorConfig cfg, final Block anchor) {
    final BftExtraData extra = codec.decodeRaw(anchor.getHeader().getExtraData());
    return PqAnchorV3.judgeSeals(
        cfg,
        anchor.getHeader().getNumber(),
        anchor.getHeader().getParentHash().getBytes(),
        new PqAnchorV3.Certificate(extra.getCertificateRound().getAsInt(), extra.getHybridSeals()),
        cfg.minSealsAt(anchor.getHeader().getNumber()),
        Set.of(),
        Set.of(),
        PqAnchorV3.historicSigners(registry(), anchor.getHeader().getNumber() - 1L, () -> validators));
  }

  /** The emitter's post-quantum message for {@code b} at {@code round}, under the configuration in force. */
  private Bytes32 message(final Block b, final int round) {
    final QbftBlock qb = new QbftBlockAdaptor(b);
    final Hash commitHash = blockInterface.replaceRoundForCommitBlock(qb, round).getHash();
    return PqAnchorProducer.commitSealMessage(
            b.getHeader().getNumber(),
            () -> blockInterface.replaceRoundForCommitBlock(qb, 0).getHash().getBytes(),
            commitHash,
            round)
        .orElseThrow();
  }

  /** Validator {@code who}'s Falcon seal on {@code b} at {@code round}, over the emitter's message. */
  private SchemeSeal seal(final int who, final Block b, final int round) {
    final byte[] signature =
        SealSchemes.FALCON_512.sign(falconPrivate.get(who), message(b, round).toArray()).orElseThrow();
    return new SchemeSeal(FALCON, who, Bytes.wrap(signature));
  }

  private List<SchemeSeal> withoutX(final List<SchemeSeal> rows) {
    return rows.stream().filter(s -> s.getValidatorIndex() != X).toList();
  }

  private Set<Integer> indexes(final Block anchor) {
    final Set<Integer> out = new java.util.TreeSet<>();
    for (final SchemeSeal s : codec.decodeRaw(anchor.getHeader().getExtraData()).getHybridSeals()) {
      out.add(s.getValidatorIndex());
    }
    return out;
  }

  private PqSignerRegistry registry() {
    return new PqSignerRegistry() {
      @Override
      public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
        return validatorIndex >= 0 && validatorIndex < VALIDATORS ? validators.get(validatorIndex) : null;
      }

      @Override
      public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
        return addressForIndexAtHistoric(blockNumber, validatorIndex);
      }

      @Override
      public boolean verifyAtHistoric(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        return validatorIndex >= 0
            && validatorIndex < VALIDATORS
            && SealSchemes.FALCON_512.verifyRaw(falconPublic.get(validatorIndex), message.toArray(), signature.toArray());
      }

      @Override
      public boolean verifyAtOwnHead(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
      }
    };
  }

  private ProtocolContext context() {
    final ValidatorProvider vp = mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(vp.getValidatorsForBlock(any())).thenReturn(validators);
    when(vp.getValidatorsAfterBlock(any())).thenReturn(validators);
    final BftContext bft = mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bft.getValidatorProvider()).thenReturn(vp);
    when(bft.as(any())).thenReturn(bft);
    return new ProtocolContext.Builder().withConsensusContext(bft).build();
  }

  private MutableBlockchain chain(final List<Block> blocks) {
    final MutableBlockchain chain =
        InMemoryKeyValueStorageProvider.createInMemoryBlockchain(genesis, BftBlockHeaderFunctions.forOnchainBlock(codec));
    for (final Block b : blocks) {
      chain.appendBlock(b, List.of());
    }
    return chain;
  }

  private Block block(final Block parent) {
    tag++;
    final BftExtraData extra =
        new BftExtraData(Bytes32.leftPad(Bytes.ofUnsignedLong(tag)), List.of(), Optional.empty(), 0, validators);
    return new Block(header(parent, extra, validators.get(0)), BlockBody.empty());
  }

  private static List<SchemeSeal> canonical(final List<SchemeSeal> rows) {
    final List<SchemeSeal> sorted = new ArrayList<>(rows);
    sorted.sort(PqAnchorV2.CANONICAL);
    return sorted;
  }

  /** X's v2 anchor (the form below H_r): the rows canonical, their D2 in vanityData. */
  private Block v2AnchorOver(final Block parent, final List<SchemeSeal> rows) {
    final List<SchemeSeal> sorted = canonical(rows);
    final BftExtraData extra =
        new BftExtraData(
            PqAnchorV2.anchorDigestV2(CHAIN, parent.getHeader().getNumber(), parent.getHash().getBytes(), sorted),
            List.of(),
            Optional.empty(),
            X,
            validators,
            List.of(),
            sorted,
            BftExtraData.NO_CERTIFICATE_ROUND);
    return new Block(header(parent, extra, validators.get(X)), BlockBody.empty());
  }

  /** A v3 anchor of round {@code round} over {@code parent}: the rows canonical, D3 in vanityData. */
  private Block v3AnchorOver(final Block parent, final int round, final List<SchemeSeal> rows) {
    final List<SchemeSeal> sorted = canonical(rows);
    final BftExtraData extra =
        new BftExtraData(
            PqAnchorV3.anchorDigestV3(
                CHAIN,
                parent.getHeader().getNumber(),
                parent.getHash().getBytes(),
                new PqAnchorV3.Certificate(round, sorted)),
            List.of(),
            Optional.empty(),
            X,
            validators,
            List.of(),
            sorted,
            round);
    return new Block(header(parent, extra, validators.get(X)), BlockBody.empty());
  }

  private BlockHeader header(final Block parent, final BftExtraData extra, final Address coinbase) {
    final long number = parent == null ? 0L : parent.getHeader().getNumber() + 1;
    return new BlockHeaderTestFixture()
        .number(number)
        .parentHash(parent == null ? Hash.ZERO : parent.getHash())
        .difficulty(Difficulty.ONE)
        .extraData(codec.encode(extra))
        .timestamp(number)
        .coinbase(coinbase)
        .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(codec))
        .buildHeader();
  }
}
