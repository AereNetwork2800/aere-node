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
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * The named historical ranges in which the anchor rules were not fully in force.
 *
 * <p>The bounds are the whole content of the class under test, so they are asserted as LITERALS
 * rather than through the constants they define. An assertion written as {@code
 * assertThat(FIRST).isEqualTo(FIRST)} would follow any future edit of the constant and would
 * therefore never fail, which is the exact shape of a gate that cannot go red.
 */
public class PqAnchorLapseTest {

  private static final long LAST_ENFORCED_BEFORE = 13_267_792L;

  private static final long DISARMED_FIRST = 13_267_824L;
  private static final long DISARMED_LAST = 13_268_944L;

  private static final long LOWERED_FIRST = 13_268_976L;
  private static final long LOWERED_LAST = 13_890_544L;

  private static final long FIRST_FULLY_ENFORCED_AFTER = 13_890_576L;

  @Test
  public void theListNamesExactlyTheTwoMeasuredRanges() {
    // Measured by reading vanityData and the certificate at every anchor height from the activation
    // height 13,014,000 to the head at the time of measurement, 14,077,000, one height at a time.
    // The list is a LIST so a third could be added without touching a rule; it has two because the
    // chain has two.
    assertThat(PqAnchorLapse.windows()).hasSize(2);

    final PqAnchorLapse.Window disarmed = PqAnchorLapse.windows().get(0);
    assertThat(disarmed.firstBlock()).isEqualTo(13_267_824L);
    assertThat(disarmed.lastBlock()).isEqualTo(13_268_944L);
    assertThat(disarmed.anchorHeights()).isEqualTo(36L);
    assertThat(disarmed.relaxation()).isEqualTo(PqAnchorLapse.Relaxation.EVERYTHING);
    assertThat(disarmed.effectiveMinSeals()).isZero();
    assertThat(disarmed.reason()).contains("2026-08-10");

    final PqAnchorLapse.Window lowered = PqAnchorLapse.windows().get(1);
    assertThat(lowered.firstBlock()).isEqualTo(13_268_976L);
    assertThat(lowered.lastBlock()).isEqualTo(13_890_544L);
    assertThat(lowered.anchorHeights()).isEqualTo(19_425L);
    assertThat(lowered.relaxation()).isEqualTo(PqAnchorLapse.Relaxation.THRESHOLD_ONLY);
    assertThat(lowered.effectiveMinSeals()).isEqualTo(1);
  }

  @Test
  public void theTwoRangesAreAdjacentButDisjoint() {
    // The second begins at the next anchor height after the first ends. They must not overlap, and
    // there must be no unnamed anchor height between them, because a height in neither range is
    // judged strictly and there is no such height here.
    assertThat(DISARMED_LAST + PqAnchorLapse.ANCHOR_SPACING).isEqualTo(LOWERED_FIRST);
    assertThat(PqAnchorLapse.windows().get(0).lastBlock())
        .isLessThan(PqAnchorLapse.windows().get(1).firstBlock());
  }

  @Test
  public void theStatedSpansAgreeWithTheBounds() {
    // 36, not 37: (13,268,944 - 13,267,824) / 32 + 1 = 36. And 19,425 for the second range. The
    // span is carried in each entry so the two cannot drift apart in silence; this asserts the
    // arithmetic from the outside as well.
    for (final PqAnchorLapse.Window window : PqAnchorLapse.windows()) {
      assertThat((window.lastBlock() - window.firstBlock()) % PqAnchorLapse.ANCHOR_SPACING).isZero();
      assertThat((window.lastBlock() - window.firstBlock()) / PqAnchorLapse.ANCHOR_SPACING + 1L)
          .isEqualTo(window.anchorHeights());
    }
  }

  // -----------------------------------------------------------------------------------------------
  // isDisarmed: TRUE only in the first range, and deliberately FALSE in the second.
  // -----------------------------------------------------------------------------------------------

  @Test
  public void isDisarmedIsTrueOnlyWhereNothingWasInForce() {
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, DISARMED_FIRST)).isTrue();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, DISARMED_LAST)).isTrue();

    // The neighbouring anchor heights, both measured to carry a digest, stay under the strict rules.
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, LAST_ENFORCED_BEFORE)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, DISARMED_FIRST - 1L)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, DISARMED_LAST + 1L)).isFalse();

    // And FALSE across the whole second range: there the digest and the ordering did hold, and a
    // relaxation that leaked into it would throw away the binding on 19,425 anchor heights.
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, LOWERED_FIRST)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, 13_500_016L)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, LOWERED_LAST)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, FIRST_FULLY_ENFORCED_AFTER)).isFalse();
  }

  @Test
  public void everyAnchorHeightOfTheDisarmedRangeIsCovered() {
    long covered = 0L;
    for (long height = DISARMED_FIRST;
        height <= DISARMED_LAST;
        height += PqAnchorLapse.ANCHOR_SPACING) {
      assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, height))
          .describedAs("anchor height %d of the disarmed range", height)
          .isTrue();
      covered++;
    }
    assertThat(covered).isEqualTo(36L);

    // The rest of the chain is untouched.
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, 0L)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, 13_014_000L)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, 13_000_000L)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, 14_077_000L)).isFalse();
    assertThat(PqAnchorLapse.isDisarmed(PqAnchorLapse.CHAIN_ID, Long.MAX_VALUE)).isFalse();
  }

  // -----------------------------------------------------------------------------------------------
  // historicMinSeals: the threshold that was really in force, and only where it was lower.
  // -----------------------------------------------------------------------------------------------

  @Test
  public void historicMinSealsAnswersOnlyInsideTheLoweredRange() {
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, LOWERED_FIRST)).hasValue(1);
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, 13_500_016L)).hasValue(1);
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, LOWERED_LAST)).hasValue(1);

    // One anchor step past the end and the configured schedule applies again, unchanged. This is
    // the assertion that stops the lowered threshold from becoming permanent.
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, FIRST_FULLY_ENFORCED_AFTER)).isEmpty();
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, LOWERED_LAST + 1L)).isEmpty();
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, LOWERED_FIRST - 1L)).isEmpty();
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, LAST_ENFORCED_BEFORE)).isEmpty();
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, 14_077_000L)).isEmpty();
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, Long.MAX_VALUE)).isEmpty();

    // And it does NOT answer inside the disarmed range: there the rules are skipped whole, so a
    // threshold would be a second, contradictory way of saying the same thing.
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, DISARMED_FIRST)).isEmpty();
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, DISARMED_LAST)).isEmpty();
  }

  @Test
  public void theFloorInsideTheLoweredRangeIsOneAndNotZero() {
    // Measured: 2,926 of the 19,425 anchor heights in that range carry fewer seals than the
    // schedule asks, the counts seen are 1 and 2, and NOT ONE carries zero. A floor of zero would
    // therefore accept an empty certificate at a height where a certificate was in fact required,
    // which is weaker than the history needs.
    assertThat(PqAnchorLapse.historicMinSeals(PqAnchorLapse.CHAIN_ID, LOWERED_FIRST)).hasValue(1);
    assertThat(PqAnchorLapse.windows().get(1).effectiveMinSeals()).isPositive();
  }

  @Test
  public void windowCoveringNamesTheRangeOrNothing() {
    assertThat(PqAnchorLapse.windowCovering(PqAnchorLapse.CHAIN_ID, DISARMED_FIRST)).isPresent();
    assertThat(PqAnchorLapse.windowCovering(PqAnchorLapse.CHAIN_ID, DISARMED_FIRST).get().lastBlock())
        .isEqualTo(DISARMED_LAST);
    assertThat(PqAnchorLapse.windowCovering(PqAnchorLapse.CHAIN_ID, LOWERED_FIRST)).isPresent();
    assertThat(PqAnchorLapse.windowCovering(PqAnchorLapse.CHAIN_ID, LOWERED_FIRST).get().relaxation())
        .isEqualTo(PqAnchorLapse.Relaxation.THRESHOLD_ONLY);
    assertThat(PqAnchorLapse.windowCovering(PqAnchorLapse.CHAIN_ID, FIRST_FULLY_ENFORCED_AFTER)).isEmpty();
    assertThat(PqAnchorLapse.earliestAffectedBlock()).contains(DISARMED_FIRST);
  }

  @Test
  public void theDisarmedRangeIsTheSameOBJECTTheOrderingExceptionUses() {
    // A second copy of these bounds anywhere else is a value that diverges. PqAnchor used to carry
    // them as its own literals; it now derives them, and this is the assertion that says so.
    assertThat(PqAnchor.UNORDERED_WINDOW_FIRST).isEqualTo(DISARMED_FIRST);
    assertThat(PqAnchor.UNORDERED_WINDOW_LAST).isEqualTo(DISARMED_LAST);
  }

  // -----------------------------------------------------------------------------------------------
  // The self-checks can say no. A guard that has never refused anything cannot be believed.
  // -----------------------------------------------------------------------------------------------

  @Test
  public void aRangeThatContradictsItselfIsRefusedRatherThanAccepted() {
    assertThatThrownBy(
            () ->
                new PqAnchorLapse.Window(
                    100L, 99L, 1L, PqAnchorLapse.Relaxation.EVERYTHING, 0, "backwards"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("non-empty range");
    assertThatThrownBy(
            () ->
                new PqAnchorLapse.Window(
                    -1L, 100L, 1L, PqAnchorLapse.Relaxation.EVERYTHING, 0, "negative"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () ->
                new PqAnchorLapse.Window(
                    100L, 200L, 0L, PqAnchorLapse.Relaxation.EVERYTHING, 0, "no heights"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("at least one anchor height");
    assertThatThrownBy(
            () ->
                new PqAnchorLapse.Window(
                    100L, 200L, 4L, PqAnchorLapse.Relaxation.THRESHOLD_ONLY, -1, "negative floor"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("cannot be negative");
  }

  @Test
  public void aRangeCoversItsOwnBoundsAndNothingOutsideThem() {
    final PqAnchorLapse.Window window =
        new PqAnchorLapse.Window(
            1_000L, 1_032L, 2L, PqAnchorLapse.Relaxation.THRESHOLD_ONLY, 1, "probe");
    assertThat(window.covers(1_000L)).isTrue();
    assertThat(window.covers(1_016L)).isTrue();
    assertThat(window.covers(1_032L)).isTrue();
    assertThat(window.covers(999L)).isFalse();
    assertThat(window.covers(1_033L)).isFalse();
    assertThat(window.toString()).contains("1000").contains("1032").contains("THRESHOLD_ONLY");
  }

  @Test
  public void theListIsUnmodifiable() {
    // A range a node could widen at runtime would let a future lapse pass unnoticed.
    final List<PqAnchorLapse.Window> windows = PqAnchorLapse.windows();
    assertThatThrownBy(
            () ->
                windows.add(
                    new PqAnchorLapse.Window(
                        1L, 2L, 1L, PqAnchorLapse.Relaxation.EVERYTHING, 0, "injected")))
        .isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  public void theRangesBelongToThisChainAndAreDeclaredSo() {
    assertThat(PqAnchorLapse.CHAIN_ID).isEqualTo(2800L);
    assertThat(PqAnchorLapse.ANCHOR_SPACING).isEqualTo(32L);
  }
}
