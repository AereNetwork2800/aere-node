/*
 * Copyright contributors to Besu / Aere Network.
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
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.CHAIN_ID;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.VALIDATORS;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.extraData;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.header;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.parentHeader;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorLapse;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;

/**
 * The two historical ranges in which the anchor rules were not fully in force, as the two rules see
 * them.
 *
 * <p>The configuration here is the one the live chain runs, not the small synthetic one the other
 * rule tests use, because the whole subject is a set of REAL heights: the activation height, the
 * 32-block anchor spacing and the threshold schedule all have to be the production ones, or the
 * heights under test are not anchor heights at all and every assertion below would pass on a rule
 * that does nothing. {@link #everyHeightUnderTestIsAnAnchorHeightOfTheLiveConfiguration()} is the
 * positive control for exactly that.
 *
 * <p>Every acceptance in this file is paired with the same header shape at a height where it must
 * still be refused, and every refusal is paired with an honest header at that same height, which
 * must still be accepted. Without the first pairing the tests would pass on a rule that accepts
 * everything; without the second they would pass on a rule that refuses everything.
 */
public class PqAnchorDisarmedWindowTest {

  /** The live activation height H. */
  private static final long H_LIVE = 13_014_000L;

  /** The live anchor spacing. */
  private static final int INTERVAL = 32;

  /** The last anchor height fully under the rules before the interruption. */
  private static final long BEFORE = 13_267_792L;

  /** First height of the range in which nothing was in force. */
  private static final long OFF_FIRST = 13_267_824L;

  /** A height in the middle of that range. */
  private static final long OFF_MIDDLE = 13_268_016L;

  /** Last height of that range. */
  private static final long OFF_LAST = 13_268_944L;

  /** First height of the range in which only the threshold was lowered. */
  private static final long LOW_FIRST = 13_268_976L;

  /** A height in the middle of that range. */
  private static final long LOW_MIDDLE = 13_500_016L;

  /** Last height of that range. */
  private static final long LOW_LAST = 13_890_544L;

  /** The first anchor height fully under the rules again. */
  private static final long AFTER = 13_890_576L;

  /**
   * The vanityData the headers of the first range actually carry: the client's version string,
   * which is what a node writes when the anchor is switched off. Read off a live header of the
   * range.
   */
  private static final Bytes CLIENT_VANITY =
      Bytes.fromHexString("0x00000000000000626573752032362e372d646576656c6f702d64323033323031");

  /** Signer indices exactly as one header of the first range carries them: distinct, not sorted. */
  private static final List<Integer> ARRIVAL_ORDER = List.of(2, 6, 1);

  /** A second measured arrival order, from another header of the same range. */
  private static final List<Integer> ARRIVAL_ORDER_2 = List.of(1, 3, 6, 0);

  private final PqAnchorConfig live =
      new PqAnchorConfig(
          CHAIN_ID,
          H_LIVE,
          Map.of(H_LIVE, 0, 13_034_000L, 3),
          OptionalInt.empty(),
          false,
          OptionalInt.empty(),
          OptionalInt.of(INTERVAL));

  private final LocalRegistry registry = new LocalRegistry();
  private final PqAnchorDigestRule r1 = new PqAnchorDigestRule(live);
  private final PqAnchorSealsRule r2 = new PqAnchorSealsRule(live, registry);

  // -----------------------------------------------------------------------------------------------
  // The heights under test really are anchor heights. Without this the file measures nothing.
  // -----------------------------------------------------------------------------------------------

  @Test
  public void everyHeightUnderTestIsAnAnchorHeightOfTheLiveConfiguration() {
    for (final long height :
        List.of(BEFORE, OFF_FIRST, OFF_MIDDLE, OFF_LAST, LOW_FIRST, LOW_MIDDLE, LOW_LAST, AFTER)) {
      assertThat(live.anchorAppliesAt(height))
          .describedAs("height %d must be one the rules judge, or this file proves nothing", height)
          .isTrue();
      assertThat(live.minSealsAt(height))
          .describedAs("the schedule asks for three seals at height %d", height)
          .isEqualTo(3);
    }
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, OFF_FIRST)).isTrue();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, OFF_LAST)).isTrue();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, BEFORE)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, LOW_FIRST)).isFalse();
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, LOW_FIRST)).hasValue(1);
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, AFTER)).isEmpty();
  }

  // -----------------------------------------------------------------------------------------------
  // RANGE 1, nothing in force: a header of the shape the chain holds is accepted by both rules.
  // -----------------------------------------------------------------------------------------------

  @Test
  public void r1AcceptsAHeaderOfTheFirstRangeAsWritten() {
    for (final long height : List.of(OFF_FIRST, OFF_MIDDLE, OFF_LAST)) {
      final BlockHeader parent = parentHeader(height - 1L);
      final BlockHeader block = unenforcedHeader(height, parent, ARRIVAL_ORDER);
      assertThat(r1.validate(block, parent))
          .describedAs(
              "height %d carries the client version string in vanityData and a certificate in "
                  + "arrival order; that is what the chain holds, and a node syncing from genesis "
                  + "must be able to pass it",
              height)
          .isTrue();
    }
  }

  @Test
  public void r2AcceptsAHeaderOfTheFirstRangeAsWritten() {
    for (final long height : List.of(OFF_FIRST, OFF_MIDDLE, OFF_LAST)) {
      final BlockHeader parent = parentHeader(height - 1L);
      final BlockHeader block = unenforcedHeader(height, parent, ARRIVAL_ORDER);
      assertThat(r2.validate(block, parent, contextWith(VALIDATORS)))
          .describedAs("height %d must pass the seals rule too, or the node stops 32 blocks on", height)
          .isTrue();
    }
  }

  @Test
  public void bothRulesAcceptTheSecondMeasuredArrivalOrder() {
    final BlockHeader parent = parentHeader(OFF_MIDDLE - 1L);
    final BlockHeader block = unenforcedHeader(OFF_MIDDLE, parent, ARRIVAL_ORDER_2);
    assertThat(r1.validate(block, parent)).isTrue();
    assertThat(r2.validate(block, parent, contextWith(VALIDATORS))).isTrue();
  }

  @Test
  public void insideTheFirstRangeTheThresholdIsNotAppliedEither() {
    // The threshold is one of the things that was switched off, so a header of this range may carry
    // fewer seals than K. The schedule asks three; this certificate carries one.
    final BlockHeader parent = parentHeader(OFF_FIRST - 1L);
    final BlockHeader block = unenforcedHeader(OFF_FIRST, parent, List.of(4));
    assertThat(r2.validate(block, parent, contextWith(VALIDATORS))).isTrue();
  }

  @Test
  public void insideTheFirstRangeAnHonestHeaderIsStillAccepted() {
    // The exception must not break the ordinary case: a correctly written header that happens to
    // fall inside the range is accepted too, so nothing has to be re-produced.
    final BlockHeader parent = parentHeader(OFF_FIRST - 1L);
    final BlockHeader block = honestBlock(OFF_FIRST, parent, List.of(0, 1, 2));
    assertThat(r1.validate(block, parent)).isTrue();
    assertThat(r2.validate(block, parent, contextWith(VALIDATORS))).isTrue();
  }

  // -----------------------------------------------------------------------------------------------
  // RANGE 2, only the threshold lowered: the digest and the ordering are STILL required, and the
  // short certificate is accepted down to the floor that was really in force, and no further.
  // -----------------------------------------------------------------------------------------------

  @Test
  public void insideTheSecondRangeTheDigestIsStillRequired() {
    // This is the assertion that stops the first range's relaxation from leaking into the second.
    // If it ever passes, the binding has been thrown away on 19,425 anchor heights.
    for (final long height : List.of(LOW_FIRST, LOW_MIDDLE, LOW_LAST)) {
      final BlockHeader parent = parentHeader(height - 1L);
      final BlockHeader noDigest = unenforcedHeader(height, parent, List.of(0, 1, 2));
      assertThat(r1.validate(noDigest, parent))
          .describedAs("height %d is inside the lowered-threshold range, where the digest DID hold", height)
          .isFalse();

      // Positive control at the same height.
      assertThat(r1.validate(honestBlock(height, parent, List.of(0, 1, 2)), parent)).isTrue();
    }
  }

  @Test
  public void insideTheSecondRangeTheOrderingIsStillRequired() {
    final BlockHeader parent = parentHeader(LOW_MIDDLE - 1L);
    final ProtocolContext context = contextWith(VALIDATORS);
    final BlockHeader unsorted = digestBoundButUnsorted(LOW_MIDDLE, parent, ARRIVAL_ORDER);
    assertThat(r2.validate(unsorted, parent, context)).isFalse();
    assertThat(r2.validate(honestBlock(LOW_MIDDLE, parent, List.of(1, 2, 6)), parent, context))
        .isTrue();
  }

  @Test
  public void insideTheSecondRangeAShortCertificateIsAccepted() {
    // Measured: 2,926 of the 19,425 anchor heights of this range carry one or two seals where the
    // schedule asks three, because the fleet was running with the emergency ceiling lowered.
    for (final long height : List.of(LOW_FIRST, LOW_MIDDLE, LOW_LAST)) {
      final BlockHeader parent = parentHeader(height - 1L);
      final ProtocolContext context = contextWith(VALIDATORS);
      assertThat(live.minSealsAt(height)).isEqualTo(3);

      assertThat(r2.validate(honestBlock(height, parent, List.of(0, 1)), parent, context))
          .describedAs("two seals at height %d, the count actually written there", height)
          .isTrue();
      assertThat(r2.validate(honestBlock(height, parent, List.of(5)), parent, context))
          .describedAs("one seal at height %d, the lowest count measured anywhere in the range", height)
          .isTrue();
    }
  }

  @Test
  public void insideTheSecondRangeAnEmptyCertificateIsStillRefused() {
    // The floor is ONE, not zero, because one is the ceiling that was actually in force and no
    // header of the range carries zero. A floor of zero would accept an empty certificate where a
    // certificate was in fact required, which is weaker than the history needs.
    final BlockHeader parent = parentHeader(LOW_MIDDLE - 1L);
    final ProtocolContext context = contextWith(VALIDATORS);
    assertThat(r2.validate(honestBlock(LOW_MIDDLE, parent, List.of()), parent, context)).isFalse();
    assertThat(r2.validate(honestBlock(LOW_MIDDLE, parent, List.of(0)), parent, context)).isTrue();
  }

  @Test
  public void insideTheSecondRangeAnInvalidSignatureIsStillRefused() {
    // Only the COUNT moves. Every seal still has to verify, and still has to belong to a validator
    // of the parent.
    final BlockHeader parent = parentHeader(LOW_MIDDLE - 1L);
    final ProtocolContext context = contextWith(VALIDATORS);
    final List<FalconSeal> bad = List.of(new FalconSeal(0, Bytes.repeat((byte) 0x5a, 655)));
    final Bytes32 digest =
        PqAnchor.anchorDigest(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(), bad);
    final BlockHeader block = header(LOW_MIDDLE, parent.getHash(), extraData(digest, bad));
    assertThat(r2.validate(block, parent, context)).isFalse();
    assertThat(r2.validate(honestBlock(LOW_MIDDLE, parent, List.of(0)), parent, context)).isTrue();
  }

  // -----------------------------------------------------------------------------------------------
  // OUTSIDE both ranges: nothing changed at all.
  // -----------------------------------------------------------------------------------------------

  @Test
  public void outsideBothRangesAHeaderWithNoDigestIsStillRefusedByR1() {
    for (final long height : List.of(BEFORE, LOW_FIRST, AFTER)) {
      final BlockHeader parent = parentHeader(height - 1L);
      final BlockHeader block = unenforcedHeader(height, parent, ARRIVAL_ORDER);
      assertThat(r1.validate(block, parent))
          .describedAs(
              "height %d is outside the range where nothing was in force, so a header with no "
                  + "digest must still stop this node; that is what a NEW lapse looks like",
              height)
          .isFalse();

      final BlockHeader honest = honestBlock(height, parent, List.of(0, 1, 2));
      assertThat(r1.validate(honest, parent))
          .describedAs("an honest header at height %d is still accepted", height)
          .isTrue();
    }
  }

  @Test
  public void outsideBothRangesTheSameShapeIsStillRefusedByR2() {
    for (final long height : List.of(BEFORE, LOW_FIRST, AFTER)) {
      final BlockHeader parent = parentHeader(height - 1L);
      final ProtocolContext context = contextWith(VALIDATORS);
      final BlockHeader block = unenforcedHeader(height, parent, ARRIVAL_ORDER);
      assertThat(r2.validate(block, parent, context))
          .describedAs("height %d is outside the disarmed range, so unsorted indices are refused", height)
          .isFalse();

      final BlockHeader honest = honestBlock(height, parent, List.of(0, 1, 2));
      assertThat(r2.validate(honest, parent, context))
          .describedAs("an honest header at height %d is still accepted", height)
          .isTrue();
    }
  }

  @Test
  public void afterBothRangesTheFullThresholdIsBack() {
    // One anchor step past the end of the lowered range the schedule applies again, unchanged.
    // This is the assertion that stops the lowered threshold from becoming permanent.
    final BlockHeader parent = parentHeader(AFTER - 1L);
    final ProtocolContext context = contextWith(VALIDATORS);
    assertThat(live.minSealsAt(AFTER)).isEqualTo(3);
    assertThat(r2.validate(honestBlock(AFTER, parent, List.of(0, 1)), parent, context)).isFalse();
    assertThat(r2.validate(honestBlock(AFTER, parent, List.of(0, 1, 2)), parent, context)).isTrue();
  }

  @Test
  public void wellBeyondTheRangesNothingIsRelaxed() {
    final long far = 14_077_008L;
    assertThat(live.anchorAppliesAt(far)).isTrue();
    final BlockHeader parent = parentHeader(far - 1L);
    final ProtocolContext context = contextWith(VALIDATORS);
    assertThat(r1.validate(unenforcedHeader(far, parent, ARRIVAL_ORDER), parent)).isFalse();
    assertThat(r2.validate(honestBlock(far, parent, List.of(0, 1)), parent, context)).isFalse();
    assertThat(r2.validate(honestBlock(far, parent, List.of(0, 1, 2)), parent, context)).isTrue();
  }

  // -----------------------------------------------------------------------------------------------
  // The bounds are exact, to one anchor step and to one block.
  // -----------------------------------------------------------------------------------------------

  @Test
  public void theBoundsAreExactToOneAnchorStep() {
    assertThat(BEFORE + INTERVAL).isEqualTo(OFF_FIRST);
    assertThat(OFF_LAST + INTERVAL).isEqualTo(LOW_FIRST);
    assertThat(LOW_LAST + INTERVAL).isEqualTo(AFTER);

    final BlockHeader beforeParent = parentHeader(BEFORE - 1L);
    assertThat(r1.validate(unenforcedHeader(BEFORE, beforeParent, ARRIVAL_ORDER), beforeParent))
        .isFalse();

    final BlockHeader firstParent = parentHeader(OFF_FIRST - 1L);
    assertThat(r1.validate(unenforcedHeader(OFF_FIRST, firstParent, ARRIVAL_ORDER), firstParent))
        .isTrue();

    final BlockHeader lastParent = parentHeader(OFF_LAST - 1L);
    assertThat(r1.validate(unenforcedHeader(OFF_LAST, lastParent, ARRIVAL_ORDER), lastParent))
        .isTrue();

    final BlockHeader lowParent = parentHeader(LOW_FIRST - 1L);
    assertThat(r1.validate(unenforcedHeader(LOW_FIRST, lowParent, ARRIVAL_ORDER), lowParent))
        .isFalse();

    // And the far end of the lowered range, to one anchor step, on the threshold.
    final BlockHeader lowLastParent = parentHeader(LOW_LAST - 1L);
    final ProtocolContext context = contextWith(VALIDATORS);
    assertThat(r2.validate(honestBlock(LOW_LAST, lowLastParent, List.of(0)), lowLastParent, context))
        .isTrue();
    final BlockHeader afterParent = parentHeader(AFTER - 1L);
    assertThat(r2.validate(honestBlock(AFTER, afterParent, List.of(0)), afterParent, context))
        .isFalse();
  }

  @Test
  public void theBoundsAreExactToOneBlockOnBothRules() {
    // The heights either side of the bounds are not anchor heights, so both rules stand down there
    // for the ordinary reason. Asserted so that "accepted" at OFF_FIRST - 1 is not mistaken for the
    // exception having leaked one block down.
    assertThat(live.anchorAppliesAt(OFF_FIRST - 1L)).isFalse();
    assertThat(live.anchorAppliesAt(OFF_LAST + 1L)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, OFF_FIRST - 1L)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, OFF_LAST + 1L)).isFalse();
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, LOW_LAST + 1L)).isEmpty();
  }

  // -----------------------------------------------------------------------------------------------
  // What the exception deliberately does NOT relax, at any height.
  // -----------------------------------------------------------------------------------------------

  @Test
  public void insideTheFirstRangeARepeatedIndexIsStillRefusedByBothRules() {
    // Sortedness fixes one accepted order for a given set; distinctness is what makes "repeat one
    // seal to inflate the count" unrepresentable. Measured on every header of the range: distinct
    // in all of them. So this refusal costs nothing and keeps the attack unrepresentable.
    final BlockHeader parent = parentHeader(OFF_FIRST - 1L);
    final BlockHeader repeated = unenforcedHeader(OFF_FIRST, parent, List.of(2, 6, 2));
    assertThat(r1.validate(repeated, parent)).isFalse();
    assertThat(r2.validate(repeated, parent, contextWith(VALIDATORS))).isFalse();

    // Positive control: the same rule at the same height accepts the distinct version.
    final BlockHeader distinct = unenforcedHeader(OFF_FIRST, parent, ARRIVAL_ORDER);
    assertThat(r1.validate(distinct, parent)).isTrue();
    assertThat(r2.validate(distinct, parent, contextWith(VALIDATORS))).isTrue();
  }

  @Test
  public void insideTheFirstRangeAnUndecodableHeaderIsStillRefused() {
    final BlockHeader parent = parentHeader(OFF_FIRST - 1L);
    final BlockHeader garbage =
        header(OFF_FIRST, parent.getHash(), Bytes.fromHexString("0xdeadbeef"));
    assertThat(r1.validate(garbage, parent)).isFalse();
    assertThat(r2.validate(garbage, parent, contextWith(VALIDATORS))).isFalse();
  }

  @Test
  public void belowTheActivationHeightNothingIsJudgedAtAll() {
    // The ranges sit far above H, so this only restates the height gate; it is here because a
    // future edit that moved the range gates ABOVE the height gate would make the rules decode
    // headers on the whole existing chain, which is the property that lets this binary be warmed.
    final BlockHeader parent = parentHeader(H_LIVE - 2L);
    final BlockHeader block = unenforcedHeader(H_LIVE - 1L, parent, ARRIVAL_ORDER);
    assertThat(r1.validate(block, parent)).isTrue();
    assertThat(r2.validate(block, parent, contextWith(VALIDATORS))).isTrue();
  }

  // -----------------------------------------------------------------------------------------------
  // D-428 (2026-09-28): the ranges are facts about chain 2800. The same heights on ANY other chain are
  // judged by the plain rules, as the second client does. Each case carries its positive control, so a
  // refusal here cannot come from a signature made for the wrong chain.
  // -----------------------------------------------------------------------------------------------

  private static final long OTHER_CHAIN = 28001L;

  private final PqAnchorConfig otherChain =
      new PqAnchorConfig(
          OTHER_CHAIN,
          H_LIVE,
          Map.of(H_LIVE, 0, 13_034_000L, 3),
          OptionalInt.empty(),
          false,
          OptionalInt.empty(),
          OptionalInt.of(INTERVAL));

  private final PqAnchorDigestRule r1Other = new PqAnchorDigestRule(otherChain);
  private final PqAnchorSealsRule r2Other = new PqAnchorSealsRule(otherChain, registry);

  @Test
  public void onAnotherChainTheFirstRangeIsJudgedByThePlainRules() {
    for (final long height : List.of(OFF_FIRST, OFF_MIDDLE, OFF_LAST)) {
      final BlockHeader parent = parentHeader(height - 1L);
      final ProtocolContext context = contextWith(VALIDATORS);
      final BlockHeader unenforced = unenforcedHeader(height, parent, ARRIVAL_ORDER);
      assertThat(r1.validate(unenforced, parent))
          .describedAs("positive control: on chain 2800 height %d is inside the first range", height)
          .isTrue();
      assertThat(r1Other.validate(unenforced, parent))
          .describedAs("on chain %d there was no lapse: no digest must be refused at %d", OTHER_CHAIN, height)
          .isFalse();
      assertThat(r2Other.validate(unenforced, parent, context))
          .describedAs("on chain %d the arrival order and the missing digest are refused at %d", OTHER_CHAIN, height)
          .isFalse();
      final BlockHeader honest = honestBlockOn(OTHER_CHAIN, height, parent, List.of(0, 1, 2));
      assertThat(r1Other.validate(honest, parent))
          .describedAs("positive control: an honest header OF chain %d is accepted at %d", OTHER_CHAIN, height)
          .isTrue();
      assertThat(r2Other.validate(honest, parent, context)).isTrue();
    }
  }

  @Test
  public void onAnotherChainTheSecondRangeKeepsTheScheduledThreshold() {
    for (final long height : List.of(LOW_FIRST, LOW_MIDDLE, LOW_LAST)) {
      final BlockHeader parent = parentHeader(height - 1L);
      final ProtocolContext context = contextWith(VALIDATORS);
      assertThat(r2.validate(honestBlock(height, parent, List.of(5)), parent, context))
          .describedAs("positive control: on chain 2800 one seal passes at %d, the threshold in force then", height)
          .isTrue();
      assertThat(r2Other.validate(honestBlockOn(OTHER_CHAIN, height, parent, List.of(5)), parent, context))
          .describedAs("on chain %d the threshold at %d is the scheduled three, not the 2800 lapse", OTHER_CHAIN, height)
          .isFalse();
      assertThat(r2Other.validate(honestBlockOn(OTHER_CHAIN, height, parent, List.of(0, 1, 5)), parent, context))
          .describedAs("positive control: three seals OF chain %d pass at %d", OTHER_CHAIN, height)
          .isTrue();
    }
  }

  // -----------------------------------------------------------------------------------------------
  // Helpers.
  // -----------------------------------------------------------------------------------------------

  /**
   * A header of the shape the first range holds: the client version string in vanityData instead of
   * a digest, and the certificate written in the order the commits arrived.
   */
  private BlockHeader unenforcedHeader(
      final long number, final BlockHeader parent, final List<Integer> indicesInArrivalOrder) {
    return header(
        number, parent.getHash(), extraData(CLIENT_VANITY, sealsFor(parent, indicesInArrivalOrder)));
  }

  /** A header whose digest is correctly bound but whose indices are left in arrival order. */
  private BlockHeader digestBoundButUnsorted(
      final long number, final BlockHeader parent, final List<Integer> indicesInArrivalOrder) {
    final List<FalconSeal> seals = sealsFor(parent, indicesInArrivalOrder);
    final Bytes32 digest =
        PqAnchor.anchorDigest(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(), seals);
    return header(number, parent.getHash(), extraData(digest, seals));
  }

  /** A header an honest proposer under the armed rules writes: digest bound, indices sorted. */
  private BlockHeader honestBlock(
      final long number, final BlockHeader parent, final List<Integer> indices) {
    final List<FalconSeal> sorted = PqAnchor.sortedByIndex(sealsFor(parent, indices));
    final Bytes32 digest =
        PqAnchor.anchorDigest(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(), sorted);
    return header(number, parent.getHash(), extraData(digest, sorted));
  }

  /** An honest header for ANY chain: the digest and the seals are computed for that chain (D-428). */
  private BlockHeader honestBlockOn(
      final long chain, final long number, final BlockHeader parent, final List<Integer> indices) {
    final Bytes32 message =
        org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.roundFreeMessage(
            chain, parent.getNumber(), parent.getHash().getBytes());
    final List<FalconSeal> seals = new ArrayList<>();
    for (final int index : indices) {
      seals.add(new FalconSeal(index, LocalRegistry.sign(index, message)));
    }
    final List<FalconSeal> sorted = PqAnchor.sortedByIndex(seals);
    final Bytes32 digest = PqAnchor.anchorDigest(chain, parent.getNumber(), parent.getHash().getBytes(), sorted);
    return header(number, parent.getHash(), extraData(digest, sorted));
  }

  private List<FalconSeal> sealsFor(final BlockHeader parent, final List<Integer> indices) {
    // One return, one mutability. An early return of an immutable empty list here is what
    // errorprone's MixedMutabilityReturnType refuses, and it is refusing something real: the empty
    // case is not special, it is the case where the loop runs zero times.
    final Bytes32 message =
        PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<FalconSeal> seals = new ArrayList<>();
    for (final int index : indices) {
      seals.add(new FalconSeal(index, LocalRegistry.sign(index, message)));
    }
    return seals;
  }

  private ProtocolContext contextWith(final Collection<Address> parentValidators) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(parentValidators);
    final BftContext bftContext =
        mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bftContext.getValidatorProvider()).thenReturn(validatorProvider);
    when(bftContext.as(any())).thenReturn(bftContext);
    return new ProtocolContext.Builder().withConsensusContext(bftContext).build();
  }

  /**
   * A registry of the same shape as the Falcon one, with a signature that is a deterministic
   * function of the index AND the message, so a seal replayed at another height fails exactly as a
   * real verification would. It exists so that the positive controls are real acceptances rather
   * than acceptances bought by a registry that agrees to everything.
   */
  private static final class LocalRegistry implements PqSignerRegistry {

    private final Map<Integer, Address> binding = new HashMap<>();

    private LocalRegistry() {
      for (int i = 0; i < VALIDATORS.size(); i++) {
        binding.put(i, VALIDATORS.get(i));
      }
    }

    static Bytes sign(final int index, final Bytes message) {
      final byte[] out = new byte[655];
      out[0] = (byte) index;
      for (int i = 0; i < message.size() && i < 32; i++) {
        out[1 + i] = message.get(i);
      }
      for (int i = 33; i < out.length; i++) {
        out[i] = (byte) ((i * (index + 3) + 7) & 0xFF);
      }
      return Bytes.wrap(out);
    }

    @Override
    public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
      return binding.get(validatorIndex);
    }

    @Override
    public boolean verifyAtHistoric(
        final long blockNumber,
        final int validatorIndex,
        final Bytes message,
        final Bytes signature) {
      return signature != null && signature.equals(sign(validatorIndex, message));
    }

    @Override
    public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
      return addressForIndexAtHistoric(blockNumber, validatorIndex);
    }

    @Override
    public boolean verifyAtOwnHead(
        final long blockNumber,
        final int validatorIndex,
        final Bytes message,
        final Bytes signature) {
      return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
    }

    @Override
    public String toString() {
      return "LocalRegistry";
    }
  }
}
