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

import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE GARDA-PRAG (2026-08-02; doctrine revised 2026-08-20, see THE BOUND below). Refuse to start when
 * the staged Falcon seal threshold K is set to a value that STOPS THE ANCHORS, instead of letting the
 * node boot quietly and discover it one block later.
 *
 * <p><b>The hole this closes, measured before it was written.</b> Searched across the whole fork
 * tree, {@code grep -rn "minSeals" --include=*.java consensus app} filtered for any of {@code
 * quorum}, {@code throw}, {@code refus}, {@code abort} or {@code Illegal}: ZERO matches. {@link
 * PqAnchorConfig} refuses a NEGATIVE threshold and a step scheduled below the activation height, and
 * nothing else. The only guard that looked at the threshold at all was {@code
 * PqAnchorProducer.warnIfActivationHeightCanRefuse}, and it covers a different question (K at the
 * activation height itself), reaches only {@code LOG.error}, and returns. A halting threshold was
 * therefore a configuration a node accepted in silence.
 *
 * <p><b>THE BOUND (doctrine of 2026-08-20, after the late-seal salvage D-227), AND WHERE THE
 * ARITHMETIC COMES FROM.</b> THRESHOLD-01 ({@value #CODE}) refuses a schedule in which any effective
 * step is above {@code N - f}, with {@code f = floor((N-1)/3)} ({@link #byzantineBudget(int)}): the
 * highest value that may be configured is {@link #maxConfigurableThreshold(int)} {@code = N - f}.
 *
 * <ul>
 *   <li>Why {@code N - f}. Since D-227 (2026-08-14) the Falcon seal of a Commit is taken BEFORE the
 *       height gate discards the message, so the seal cache keeps the seals of every ALIVE keyed
 *       validator, not only those of the first quorum Commits; measured on mainnet 2800 across 5,400
 *       anchor blocks (2026-08-18..20): 8 and 9 seals per certificate at N=9. With f validators
 *       Byzantine or down, the design's own fault budget, at most {@code N - f} seals can ever exist,
 *       so a K above {@code N - f} makes anchor blocks unreachable inside the tolerated fault model.
 *       That is a halt bought by configuration, and it is refused.
 *   <li>The arithmetic, with Besu's own quorum {@code Q = ceil(2N/3)} ({@link
 *       BftHelpers#calculateRequiredValidatorQuorum(int)}): at N=7, Q=5 and N-f=5; at N=9, Q=6 and
 *       N-f=7, so K=7 starts; at N=10, Q=7 and N-f=7. Which N a chain runs is read from the set at
 *       startup, never written here.
 *   <li>{@code K >= Q} is a LIVENESS TAX, not a halt: anchors wait for late seals. It gets a loud WARN
 *       and the node starts; it is the operator's explicit choice of a quorum-grade certificate.
 *   <li>From H_r (1(b), 2026-10-01) a certificate holds the seals of ONE round, so every effective
 *       step that applies at an anchor at or above H_r must also be at most Q: THRESHOLD-02
 *       ({@value #CODE_ROUND_BOUND}), a refusal; below Q there, ROUND-05, a warning; a proposer cap
 *       below Q, ROUND-06, a warning (the v3 producer carries {@code max(cap, Q)}).
 * </ul>
 *
 * <p><b>What is a refusal and what is only a shout.</b> Above {@code quorum - f} the schedule is
 * still reachable but has no margin against f silent or keyless signers, which is the measured A10
 * and A13 exposure. That is a deliberate operator choice with a real cost, so it gets a loud WARN and
 * the node starts; so does a schedule at or above the quorum (the liveness tax above). Above {@code
 * N - f} the schedule is not reachable inside the fault model at all, so it gets a refusal. A guard
 * that refused all of these would take the emergency ladder away; a guard that shouted for all of
 * them would be the log line this class exists to replace.
 *
 * <p><b>HISTORY, until 2026-08-20 (kept dated, not rewritten; retired by D-227).</b> As written on
 * 2026-08-02, before the late-seal salvage, this guard refused at {@code K >= quorum(N)} and allowed
 * at most {@code quorum(N) - 1}, which was 4 on chain 2800 at N=7 then. The mechanics of that date:
 * the block was IMPORTED at the quorum-th Commit and {@code QbftController.consumeMessage} discarded
 * every later message for a height not above the head, so a proposer could gather at most {@code
 * quorum} seals at any N; measured on an isolated N=4 network (quorum 3): {@code k = 3} on every
 * header above the activation height, never 4, with all four nodes keyed and healthy. Requiring
 * K=quorum then required every one of the first quorum Commits to carry a valid, eligible Falcon
 * seal. The text of that date also named {@code N - f} the wrong bound, because at N=9 it accepts
 * K=7, two rungs above what a proposer could then gather. D-227 made the gathering continue past the
 * quorum, and on 2026-08-20 the refusal moved to {@code N - f} (the threshold plan of 2026-08-19,
 * section 7, test {@code
 * atNineValidatorsTheQuorumIsReachableAndAboveNMinusFIsNot}). The loop, the refusal message and the
 * doc of {@link #maxConfigurableThreshold(int)} were revised then; this class doc, the doc of {@link
 * #verifyThresholdAgainstQuorumOrAbort} and the fail-closed message kept the old doctrine in the
 * present tense until 2026-10-09 (1(b) step 11, consumatori/R9).
 *
 * <p><b>The verdict is computed from the SAME code path enforcement reads.</b> Every step is scored
 * with {@link PqAnchorConfig#minSealsAt(long)}, the exact method the producer calls, not with a
 * second reading of the raw schedule. That is why the emergency ceiling is honoured here for free: a
 * ceiling that lowers a fatal schedule below the bound makes the node start, which is precisely what
 * an operator needs at three in the morning, and a ceiling ABOVE the schedule rescues nothing,
 * because the ceiling can only ever lower.
 *
 * <p><b>Fail closed on the unknown.</b> A validator-set size of zero or less aborts. "I could not
 * count the validators" is not "the threshold is probably fine".
 *
 * <p><b>Inert when the anchor is not armed.</b> With no {@code aere.pq.anchorBlock}, or with the
 * anchor emergency-disarmed, this method returns before it computes anything, so a node without the
 * anchor starts exactly as one without this guard. (Corrected 2026-10-09: written on 2026-08-02, this
 * paragraph added "on chain 2800, where the anchor is armed on no node", which was true that day; on
 * 2800 the anchor is armed from block 13,014,000.)
 */
public final class PqAnchorThresholdGuard {

  private static final Logger LOG = LoggerFactory.getLogger(PqAnchorThresholdGuard.class);

  /** The stable machine-readable code emitted when this guard refuses to start a node. */
  public static final String CODE = "AERE-PQC-THRESHOLD-01";

  private PqAnchorThresholdGuard() {}

  /**
   * The highest seal threshold that may be configured for a validator set of this size.
   *
   * <p>REVISED 2026-08-20, and the revision is a measurement, not an opinion. Until D-227
   * (2026-08-14) a proposer could gather at most {@code quorum} seals: the block imported at the
   * quorum-th Commit and {@code QbftController.consumeMessage} discarded every later Commit, so this
   * method returned {@code quorum - 1} and the class doc above carries that history (its HISTORY
   * paragraph). D-227 (the
   * late-seal salvage, {@code PqLateSealSalvageTest}) extracts the Falcon seal BEFORE the height
   * gate discards the message, so the cache now accumulates seals from every ALIVE keyed validator.
   * Measured on mainnet 2800 across 5,400 anchor blocks (2026-08-18..20): certificates carry 8 and 9
   * seals at N=9, i.e. strictly more than quorum=6, which under the old mechanics was impossible.
   *
   * <p>The bound that remains fatal is availability under the tolerated fault budget: with f
   * validators Byzantine or down, at most {@code N - f} seals can ever exist, so a threshold above
   * {@code N - f} halts anchors inside the design's own fault model. At N=9 this is 7; at N=7 it is
   * 5. A threshold at or above the quorum is now a LIVENESS TAX (anchors wait for late seals),
   * shouted below, not a guaranteed halt.
   *
   * @param validatorCount the number of validators, at least 1
   * @return the highest configurable threshold K, {@code N - f}
   */
  public static int maxConfigurableThreshold(final int validatorCount) {
    return validatorCount - byzantineBudget(validatorCount);
  }

  /**
   * The number of faulty validators QBFT tolerates at this set size, {@code floor((N-1)/3)}.
   *
   * @param validatorCount the number of validators, at least 1
   * @return f
   */
  public static int byzantineBudget(final int validatorCount) {
    return (validatorCount - 1) / 3;
  }

  /**
   * Refuse to start when any effective step of the staged threshold schedule is above {@code N - f}
   * (THRESHOLD-01), or, from H_r, when a step that applies at an anchor at or above H_r is above the
   * QBFT quorum (THRESHOLD-02). A schedule at or above the quorum below H_r starts with a loud WARN
   * (the liveness tax of the class doc). Until 2026-10-09 this doc said the refusal was at the quorum,
   * the doctrine retired on 2026-08-20 (class doc, HISTORY).
   *
   * <p>Call this exactly once during node startup, from a point where the validator set is already
   * known and before the network and the consensus state machine are started, so that a refusal is a
   * clean refusal to start rather than a mid-flight halt.
   *
   * @param anchorConfig the height-indexed certificate-anchor configuration; a null, never-active or
   *     disarmed configuration makes this method a no-op
   * @param validatorCount the size of the validator set this node is starting into; zero or less
   *     aborts
   * @throws FalconSealSupport.ActivationConfigException when the anchor is armed and any step of the
   *     effective threshold schedule is above {@code N - f}, or, from H_r, above the quorum, or when
   *     the validator set size is unknown
   */
  public static void verifyThresholdAgainstQuorumOrAbort(
      final PqAnchorConfig anchorConfig, final int validatorCount) {

    if (anchorConfig == null || !anchorConfig.everActive()) {
      LOG.debug(
          "AERE PQ ANCHOR: threshold guard inert, the certificate anchor is not armed on this node.");
      return;
    }

    if (validatorCount < 1) {
      throw new FalconSealSupport.ActivationConfigException(
          FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
          CODE,
          "AERE PQ ANCHOR: REFUSING TO START (fail-closed). The V2 certificate anchor is armed at H="
              + anchorConfig.anchorBlock()
              + " but this node counted "
              + validatorCount
              + " validators, so the QBFT quorum and N - f cannot be computed and the configured seal "
              + "threshold cannot be checked against them. A threshold above N - f stops the "
              + "anchors, and a guard that treated an uncountable validator set as safe would be "
              + "exactly the silence this guard exists to remove. WHAT TO DO: start this node "
              + "without aere.pq.anchorBlock to diagnose, or fix whatever prevented the validator "
              + "set from being read.");
    }

    final int quorum = BftHelpers.calculateRequiredValidatorQuorum(validatorCount);
    final int maxConfigurable = maxConfigurableThreshold(validatorCount);
    final int f = byzantineBudget(validatorCount);
    final int noMarginAbove = quorum - f;

    long fatalHeight = -1L;
    int fatalThreshold = -1;
    long highestAt = anchorConfig.anchorBlock();
    int highest = anchorConfig.minSealsAt(anchorConfig.anchorBlock());

    for (final Map.Entry<Long, Integer> step : anchorConfig.minSealsSchedule().entrySet()) {
      final long at = step.getKey();
      // Scored through minSealsAt, the SAME method the producer calls, so the emergency ceiling is
      // applied here by exactly the code that will apply it in enforcement. A guard that re-derived
      // the effective threshold from the raw schedule could drift away from what is in force.
      final int effective = anchorConfig.minSealsAt(at);
      if (effective > highest) {
        highest = effective;
        highestAt = at;
      }
      if (effective > validatorCount - f && fatalHeight < 0L) {
        fatalHeight = at;
        fatalThreshold = effective;
      }
    }

    if (fatalHeight >= 0L) {
      throw new FalconSealSupport.ActivationConfigException(
          FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
          CODE,
          "AERE PQ ANCHOR: REFUSING TO START (fail-closed). The staged Falcon seal threshold reaches "
              + fatalThreshold
              + " at height "
              + fatalHeight
              + ", and the QBFT quorum for the "
              + validatorCount
              + " validators this node is starting into is "
              + quorum
              + " (ceil(2N/3)) with f = "
              + f
              + ". The highest threshold that may be configured at this set size is "
              + maxConfigurable
              + " = N - f. WHAT THIS MEANS (doctrine revised 2026-08-20 for D-227 late-seal "
              + "salvage): the seal cache accumulates seals from every ALIVE keyed validator, "
              + "measured on mainnet 2800 as 8-9 seals per certificate at N=9 across 5,400 anchors. "
              + "But with f validators Byzantine or down - the design's own fault budget - at most "
              + "N - f seals can ever exist, so a threshold of "
              + fatalThreshold
              + " makes anchor blocks unreachable inside the tolerated fault model. That is a halt "
              + "bought by configuration, and it starts at height "
              + fatalHeight
              + ". WHAT TO DO: lower the step to at most "
              + maxConfigurable
              + " in aere.pq.anchorMinSeals, or, if the chain is already stopped, restart with "
              + "--Xaere-pq-anchor-min-seals-max="
              + maxConfigurable
              + " which lowers the effective threshold without editing the schedule, or with "
              + "--Xaere-pq-anchor-disarm to switch the anchor rules off on this node entirely. "
              + "Schedule as read: "
              + anchorConfig.minSealsSchedule()
              + ", emergency ceiling: "
              + (anchorConfig.minSealsCeiling().isPresent()
                  ? Integer.toString(anchorConfig.minSealsCeiling().getAsInt())
                  : "none")
              + ".");
    }

    verifyRoundBoundThresholdsOrAbort(anchorConfig, validatorCount, quorum);

    if (highest >= quorum) {
      LOG.warn(
          "AERE PQ ANCHOR: threshold guard PASSED at a QUORUM-OR-ABOVE threshold. K reaches {} at "
              + "height {}; quorum for {} validators is {} and N - f is {}. Reachability now rests "
              + "on the D-227 late-seal salvage (measured on mainnet: 8-9 seals per certificate), "
              + "and the margin under the fault budget is {}: with f={} validators down, anchors "
              + "wait until {} of the remaining {} carry valid seals. This is the operator's "
              + "explicit choice of a liveness tax for a quorum-grade certificate.",
          highest,
          highestAt,
          validatorCount,
          quorum,
          validatorCount - f,
          (validatorCount - f) - highest,
          f,
          highest,
          validatorCount - f);
      return;
    }

    if (highest > noMarginAbove) {
      LOG.warn(
          "AERE PQ ANCHOR: threshold guard PASSED but the schedule has NO MARGIN. K reaches {} at "
              + "height {}, the quorum for {} validators is {} and f is {}, so the largest threshold "
              + "that survives f silent or keyless signers is {}. Above that line every one of the "
              + "first {} committers has to carry a valid Falcon seal minus at most {}. This is "
              + "allowed because it is an operator's decision, not because it is safe.",
          highest,
          highestAt,
          validatorCount,
          quorum,
          f,
          noMarginAbove,
          quorum,
          quorum - highest);
      return;
    }

    LOG.info(
        "AERE PQ ANCHOR: threshold guard passed. K reaches {} at height {}; quorum for {} "
            + "validators is {}, highest configurable threshold is {}, margin against silent "
            + "signers is {} of a tolerated f={}.",
        highest,
        highestAt,
        validatorCount,
        quorum,
        maxConfigurable,
        noMarginAbove - highest,
        f);
  }

  /** 1(b): K_eff above the quorum at an anchor a >= H_r. */
  public static final String CODE_ROUND_BOUND = "AERE-PQC-THRESHOLD-02";

  /** 1(b): K_eff below the quorum at an anchor a >= H_r (a warning, not a refusal). */
  public static final String CODE_ROUND_05 = "AERE-PQC-ROUND-05";

  /** 1(b): the proposer cap below the quorum (a warning; the producer carries max(maxSeals, Q)). */
  public static final String CODE_ROUND_06 = "AERE-PQC-ROUND-06";

  /**
   * AERE 1(b) (2026-10-01): from H_r a certificate holds the seals of ONE round, so the arithmetic of
   * "what a proposer can gather" is per round, not over all the seals heard. A round decided with
   * exactly Q Commit messages gives exactly Q seals of that round; with K_eff above Q the anchor can stay
   * unreachable although its parent was decided. So every effective step that applies to an anchor at
   * or above H_r (the step in force AT H_r, and every step above it) must be at most Q(N) of the set
   * this node starts into: THRESHOLD-02, a refusal at startup (D-334: never at first use). Below Q the
   * anchors do not prove their parent decided (decidedBy needs Q of one round): ROUND-05, a warning.
   * A proposer cap below Q would cut a deciding round short: ROUND-06, a warning (the producer carries
   * max(maxSeals, Q) anyway). Like THRESHOLD-01 this judges the set at startup; a vote that later
   * lowers N is held off by the voting tool and by the gate {@code pragul-k-cel-mult-cvorumul}.
   */
  private static void verifyRoundBoundThresholdsOrAbort(
      final PqAnchorConfig anchorConfig, final int validatorCount, final int quorum) {
    final long hr = anchorConfig.commitRoundBlock();
    if (hr == PqAnchorConfig.NEVER) {
      return;
    }
    // the steps that apply at a >= H_r: the one in force at H_r, and every one above it
    final java.util.NavigableMap<Long, Integer> from = new java.util.TreeMap<>();
    from.put(hr, anchorConfig.minSealsAt(hr));
    for (final Map.Entry<Long, Integer> step :
        anchorConfig.minSealsSchedule().tailMap(hr, false).entrySet()) {
      from.put(step.getKey(), anchorConfig.minSealsAt(step.getKey()));
    }
    int lowest = Integer.MAX_VALUE;
    long lowestAt = hr;
    for (final Map.Entry<Long, Integer> step : from.entrySet()) {
      final int effective = step.getValue();
      if (effective > quorum) {
        throw new FalconSealSupport.ActivationConfigException(
            FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
            CODE_ROUND_BOUND,
            "AERE PQ ANCHOR: REFUSING TO START (fail-closed). From H_r="
                + hr
                + " a certificate carries the seals of ONE round, and the effective threshold reaches "
                + effective
                + " at height "
                + step.getKey()
                + ", above the quorum "
                + quorum
                + " of the "
                + validatorCount
                + " validators this node starts into. A round decided with exactly "
                + quorum
                + " Commit messages gives "
                + quorum
                + " seals of that round, so such an anchor can stay unreachable over a decided parent."
                + " WHAT TO DO: a step of at most "
                + quorum
                + " at or below H_r, or the emergency ceiling --Xaere-pq-anchor-min-seals-max="
                + quorum
                + ", put on every node.");
      }
      if (effective < lowest) {
        lowest = effective;
        lowestAt = step.getKey();
      }
    }
    if (lowest < quorum) {
      LOG.warn(
          "{}: from H_r={} the effective threshold is {} at height {}, below the quorum {}: the anchors"
              + " there are valid but do not prove their parent decided (decidedBy and B1 need {} seals"
              + " of one round), so the decided head advances only where a certificate carries a quorum.",
          CODE_ROUND_05,
          hr,
          lowest,
          lowestAt,
          quorum,
          quorum);
    }
    if (anchorConfig.maxSealsCarried().isPresent()
        && anchorConfig.maxSealsCarried().getAsInt() < quorum) {
      // 1(b) step 11 (2026-10-09, besu-consens/R2): until this date the line ended by saying that this build's
      // producer wrote no v3 certificate at all, true of the step-3 build only; step 4 (0f58e00c, 2026-10-02)
      // brought PqAnchorProducer.applyV3, which carries cap' = max(maxSeals, Q). The second client's ROUND-06
      // line says the same (AereCommitRoundConfig: "the producer carries max(cap, Q)").
      LOG.warn(
          "{}: the proposer cap {} is below the quorum {}; from H_r={} the v3 producer carries"
              + " max(cap, quorum) = {} seals of one round, never fewer than the quorum (1(b) section 3.1 C).",
          CODE_ROUND_06,
          anchorConfig.maxSealsCarried().getAsInt(),
          quorum,
          hr,
          quorum);
    }
  }
}
