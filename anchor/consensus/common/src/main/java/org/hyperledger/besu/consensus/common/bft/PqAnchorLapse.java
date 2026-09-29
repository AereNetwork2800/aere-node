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

import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

/**
 * The historical ranges on chain 2800 in which the anchor rules were not fully in force.
 *
 * <p><b>WHAT HAPPENED.</b> On 2026-08-10 all nine validators were restarted inside a few minutes. A
 * node that has just restarted holds no Falcon seals until it takes part in one commit, so for a
 * moment every node held none; the very next height was an anchor height, its threshold asked for
 * three seals, nobody could propose, and the chain stopped for nine minutes. The measure that
 * restarted it was to switch the anchor rules off on all nine nodes at once, and then to restore
 * them with the emergency seal ceiling lowered rather than at the scheduled threshold. That leaves
 * TWO ranges of canonical headers, not one, and they fail a strict validator for different reasons:
 *
 * <ol>
 *   <li><b>The rules off entirely.</b> vanityData carries the client's usual version string instead
 *       of the anchor digest, although the certificate is attached, so the digest binding does not
 *       hold; and the certificate's validator indices are in the order the commit messages ARRIVED
 *       rather than sorted, so they are distinct but not increasing.
 *   <li><b>The rules on, the threshold lowered.</b> vanityData carries a correct digest and the
 *       indices are sorted, so both of those bind exactly as they should. What differs is the COUNT:
 *       a proposer running under the lowered ceiling legitimately wrote fewer seals than the
 *       configured schedule asks for, so the header is short of the threshold and nothing else.
 * </ol>
 *
 * <p><b>WHY THE EXCEPTION BELONGS AT VALIDATION AND NOWHERE ELSE.</b> Nodes that already hold these
 * blocks never revalidate them, which is why the damage was invisible. A node built from this source
 * and synced from genesis does validate them, and under the plain rules it stops at the first header
 * of each range and never passes it. The history is what it is: no recomputation can turn these
 * headers into headers that satisfy a rule they were written without. What a correct client can do
 * is name the ranges and judge those headers by the rule that was actually in force when they were
 * written, which is what every node holding the chain does today. A patch anywhere else moves the
 * error instead of ending it.
 *
 * <p><b>THE BOUNDS, MEASURED, NOT SEARCHED.</b> Neither property is monotone: inside the second
 * range only about one anchor header in seven is short of the threshold and the rest are not, so a
 * binary search would return a height that looks exactly like an answer and is not one. Every anchor
 * height from the activation height 13,014,000 to the head at the time of measurement, 14,077,000,
 * was therefore read one by one and its vanityData and certificate decoded: 25,252 heights,
 * zero transport errors, and exactly the two contiguous ranges named below. Outside them there is
 * not one header without a digest, not one with unsorted indices, and not one below the threshold.
 *
 * <p><b>WHAT THE RANGES DO NOT RELAX, AT ANY HEIGHT.</b> Over the first range a certificate must
 * still decode and must still carry non-negative, pairwise DISTINCT indices: sortedness fixes one
 * accepted order for a given set, while distinctness is the part that is load bearing against an
 * attacker, because it is what makes "repeat one seal to inflate the count" unrepresentable in the
 * grammar of the format. Over the second range NOTHING is relaxed except the count, and even the
 * count keeps a floor: the lowest number of seals measured anywhere in that range is
 * 1, which is the ceiling that was actually in force, so that is the floor applied,
 * not zero. Both ranges therefore admit exactly the history that exists and nothing weaker.
 *
 * <p><b>THE BOUNDS ARE FIXED IN CODE ON PURPOSE.</b> A range a node could widen at runtime would let
 * a future lapse pass unnoticed. Outside these ranges nothing changes at all, so a NEW unenforced
 * header still stops this client, which is what should happen. Producers never consult this class:
 * new headers are always written with the digest, with sorted indices and at the scheduled
 * threshold, so the ranges are closed by construction and cannot grow.
 *
 * <p><b>THE TYPE IS A LIST BECAUSE A THIRD RANGE MUST NOT REQUIRE TOUCHING A RULE.</b> The two
 * entries below are the two the chain has. Adding another is an edit to this file alone.
 */
public final class PqAnchorLapse {

  /** The chain these ranges belong to. They describe no other chain. */
  public static final long CHAIN_ID = 2800L;

  /** The anchor spacing in force over both ranges, used by the self-check below. */
  public static final long ANCHOR_SPACING = 32L;

  /** What was not in force over a range. */
  public enum Relaxation {
    /** Nothing was in force: no digest binding, no ordering, no threshold. */
    EVERYTHING,
    /** The digest and the ordering were in force; only the seal threshold was lowered. */
    THRESHOLD_ONLY
  }

  /**
   * One contiguous range of heights over which the anchor rules were not fully in force.
   *
   * <p>Both bounds are INCLUSIVE and both are measured anchor heights: the first is the first header
   * that shows the defect and the last is the last one that shows it.
   */
  public static final class Window {

    private final long firstBlock;
    private final long lastBlock;
    private final long anchorHeights;
    private final Relaxation relaxation;
    private final int effectiveMinSeals;
    private final String reason;

    /**
     * Names a range.
     *
     * @param firstBlock the first affected height, inclusive
     * @param lastBlock the last affected height, inclusive
     * @param anchorHeights how many anchor heights the range spans; carried so that the count and
     *     the bounds are checked against each other rather than written twice
     * @param relaxation what was not in force
     * @param effectiveMinSeals the seal threshold that WAS in force over the range, which is the
     *     floor still applied inside it; zero when nothing was in force
     * @param reason why the range exists, and what was measured
     */
    public Window(
        final long firstBlock,
        final long lastBlock,
        final long anchorHeights,
        final Relaxation relaxation,
        final int effectiveMinSeals,
        final String reason) {
      if (firstBlock < 0L || lastBlock < firstBlock) {
        throw new IllegalArgumentException(
            "AERE PQ ANCHOR LAPSE: a window must be a non-negative, non-empty range, got ["
                + firstBlock
                + ", "
                + lastBlock
                + "]");
      }
      if (anchorHeights < 1L) {
        throw new IllegalArgumentException(
            "AERE PQ ANCHOR LAPSE: a window must span at least one anchor height, got "
                + anchorHeights);
      }
      if (effectiveMinSeals < 0) {
        throw new IllegalArgumentException(
            "AERE PQ ANCHOR LAPSE: the threshold in force cannot be negative, got "
                + effectiveMinSeals);
      }
      this.firstBlock = firstBlock;
      this.lastBlock = lastBlock;
      this.anchorHeights = anchorHeights;
      this.relaxation = relaxation;
      this.effectiveMinSeals = effectiveMinSeals;
      this.reason = reason;
    }

    /**
     * The first affected height.
     *
     * @return the inclusive lower bound
     */
    public long firstBlock() {
      return firstBlock;
    }

    /**
     * The last affected height.
     *
     * @return the inclusive upper bound
     */
    public long lastBlock() {
      return lastBlock;
    }

    /**
     * How many anchor heights this range spans.
     *
     * @return the span, in anchor heights
     */
    public long anchorHeights() {
      return anchorHeights;
    }

    /**
     * What was not in force over this range.
     *
     * @return the relaxation
     */
    public Relaxation relaxation() {
      return relaxation;
    }

    /**
     * The seal threshold that WAS in force over this range.
     *
     * @return the measured floor, zero when no rule was in force
     */
    public int effectiveMinSeals() {
      return effectiveMinSeals;
    }

    /**
     * Why this range exists.
     *
     * @return the reason, with what was measured
     */
    public String reason() {
      return reason;
    }

    /**
     * Whether a height falls inside this range.
     *
     * @param blockNumber the height being judged
     * @return true iff the height is within the inclusive bounds
     */
    public boolean covers(final long blockNumber) {
      return blockNumber >= firstBlock && blockNumber <= lastBlock;
    }

    @Override
    public String toString() {
      return "["
          + firstBlock
          + ", "
          + lastBlock
          + "] "
          + relaxation
          + " ("
          + anchorHeights
          + " anchor heights, threshold in force "
          + effectiveMinSeals
          + ")";
    }
  }

  private static final List<Window> WINDOWS =
      List.of(
          new Window(
              13_267_824L,
              13_268_944L,
              36L,
              Relaxation.EVERYTHING,
              0,
              "2026-08-10: the anchor rules were switched off on the whole validator set to restart "
                  + "a stopped chain, so the headers produced meanwhile carry the client version "
                  + "string in vanityData instead of the anchor digest, and their certificates "
                  + "carry the indices in arrival order rather than sorted. Measured: 36 anchor "
                  + "heights, all 36 affected, all with distinct non-negative indices"),
          new Window(
              13_268_976L,
              13_890_544L,
              19_425L,
              Relaxation.THRESHOLD_ONLY,
              1,
              "2026-08-10 onwards: the rules were restored immediately afterwards "
                  + "but with the emergency seal ceiling lowered, because raising the threshold "
                  + "back in one step had stopped the chain a second time. Every header here binds "
                  + "its digest and carries sorted indices; 2,926 of the 19,425 "
                  + "anchor heights in the range simply carry fewer seals than the schedule asks, "
                  + "the fewest being 1"));

  static {
    // The list is ordered and disjoint, and each entry's stated span agrees with its own bounds.
    // This runs at class initialisation so that a future entry which contradicts itself, or which
    // overlaps its neighbour, fails loudly at startup rather than silently widening what a node
    // accepts.
    Window previous = null;
    for (final Window window : WINDOWS) {
      if (previous != null && window.firstBlock() <= previous.lastBlock()) {
        throw new IllegalStateException(
            "AERE PQ ANCHOR LAPSE: windows must be ordered and disjoint, "
                + previous
                + " overlaps "
                + window);
      }
      final long derived = (window.lastBlock() - window.firstBlock()) / ANCHOR_SPACING + 1L;
      if (derived != window.anchorHeights()) {
        throw new IllegalStateException(
            "AERE PQ ANCHOR LAPSE: window "
                + window
                + " says it spans "
                + window.anchorHeights()
                + " anchor heights, but its bounds at spacing "
                + ANCHOR_SPACING
                + " span "
                + derived);
      }
      if (window.relaxation() == Relaxation.EVERYTHING && window.effectiveMinSeals() != 0) {
        throw new IllegalStateException(
            "AERE PQ ANCHOR LAPSE: window " + window + " has no rule in force, so no threshold");
      }
      if (window.relaxation() == Relaxation.THRESHOLD_ONLY && window.effectiveMinSeals() < 1) {
        throw new IllegalStateException(
            "AERE PQ ANCHOR LAPSE: window "
                + window
                + " relaxes only the threshold, so the threshold it replaces it with must be at "
                + "least 1; a floor of zero would accept an empty certificate where a certificate "
                + "was in fact required");
      }
      previous = window;
    }
  }

  private PqAnchorLapse() {}

  /**
   * Every named range, ordered by first height.
   *
   * @return an unmodifiable list, never null, possibly empty
   */
  public static List<Window> windows() {
    return WINDOWS;
  }

  /**
   * Whether the anchor rules were out of force ENTIRELY at this height.
   *
   * <p>This is the single question both anchor rules ask before they judge anything. They ask it
   * through this one method, for the same reason they share {@code anchorAppliesAt}: two rules that
   * each decided the boundary their own way could disagree about one header, and a header accepted
   * by one rule and refused by the other is a chain break.
   *
   * <p>It is deliberately FALSE inside a threshold-only range. There the digest binding and the
   * ordering did hold and are still required; only {@link #historicMinSeals(long, long)} moves.
   *
   * <p>AERE D-428 (2026-09-28): the ranges are facts about chain {@value #CHAIN_ID} and about no other chain. Before this the
   * predicates did not take the chain, so a node of ANY other network built from this source turned the anchor rules off over
   * the same heights, while the second client (PqAnchorLapse.cs) never did: two clients judging one header differently.
   *
   * @param chainId the chain of the header being judged
   * @param blockNumber the height being judged
   * @return true iff the height falls inside a range where nothing was in force
   */
  public static boolean isDisarmed(final long chainId, final long blockNumber) {
    if (chainId != CHAIN_ID) {
      return false;
    }
    for (final Window window : WINDOWS) {
      if (window.covers(blockNumber) && window.relaxation() == Relaxation.EVERYTHING) {
        return true;
      }
    }
    return false;
  }

  /**
   * The seal threshold that was actually in force at this height, when it was lower than the
   * configured schedule.
   *
   * <p>This is the same lever the fleet itself used at the time, the emergency ceiling, replayed
   * from a fixed range instead of from a runtime option. A node validating history therefore asks
   * the certificate for what was asked of the proposer that wrote it, and nothing more.
   *
   * @param chainId the chain of the header being judged; any chain but {@value #CHAIN_ID} gets empty (D-428)
   * @param blockNumber the height being judged
   * @return the threshold in force, or empty when the configured schedule applies unchanged
   */
  public static OptionalInt historicMinSeals(final long chainId, final long blockNumber) {
    if (chainId != CHAIN_ID) {
      return OptionalInt.empty();
    }
    for (final Window window : WINDOWS) {
      if (window.covers(blockNumber) && window.relaxation() == Relaxation.THRESHOLD_ONLY) {
        return OptionalInt.of(window.effectiveMinSeals());
      }
    }
    return OptionalInt.empty();
  }

  /**
   * The range covering a height, when there is one.
   *
   * @param chainId the chain of the header being judged; any chain but {@value #CHAIN_ID} gets empty (D-428)
   * @param blockNumber the height being judged
   * @return the range, or empty
   */
  public static Optional<Window> windowCovering(final long chainId, final long blockNumber) {
    if (chainId != CHAIN_ID) {
      return Optional.empty();
    }
    return WINDOWS.stream().filter(w -> w.covers(blockNumber)).findFirst();
  }

  /**
   * The first height of the earliest named range, or empty when there is none.
   *
   * @return the earliest affected height
   */
  public static Optional<Long> earliestAffectedBlock() {
    return WINDOWS.stream().map(Window::firstBlock).min(Comparator.naturalOrder());
  }
}
