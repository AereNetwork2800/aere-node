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
 * AERE GARDA-PRAG (2026-08-02). Refuse to start when the staged Falcon seal threshold K is set to a
 * value that STOPS THE CHAIN, instead of letting the node boot quietly and discover it one block
 * later.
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
 * <p><b>THE BOUND, AND WHERE THE ARITHMETIC COMES FROM.</b> The refusal is {@code K >= quorum(N)},
 * i.e. the highest value that may be configured is {@code quorum(N) - 1}.
 *
 * <ul>
 *   <li>{@code quorum(N)} is Besu's own {@link BftHelpers#calculateRequiredValidatorQuorum(int)},
 *       {@code ceil(2N/3)}. At N=7 that is {@code ceil(14/3) = 5}, so the highest configurable
 *       threshold on chain 2800 as it stands is <b>4</b>.
 *   <li>{@code K = quorum} is a GUARANTEED HALT, and that is measured, not argued. A proposer
 *       assembles its certificate out of the Falcon seals it heard on Commit messages, and the block
 *       is IMPORTED at the quorum-th Commit; after the import {@code QbftController.consumeMessage}
 *       discards every message that targets a height not above the chain head, so the Commits that
 *       arrive afterwards never reach the seal cache. A proposer can therefore gather at most {@code
 *       quorum} seals, at ANY N. Measured on an isolated N=4 network (quorum 3): {@code k = 3} on
 *       EVERY header above the activation height, never 4, with all four nodes keyed and healthy.
 *       Requiring K=quorum thus requires that ALL of the first {@code quorum} Commits carry a valid,
 *       eligible Falcon seal: one validator without a key among them, or one seal that does not
 *       verify, and no proposer can ever propose again.
 *   <li><b>{@code K > N - f} is the WRONG bound and this guard deliberately does not use it.</b> At
 *       N=7 the two agree by coincidence, because {@code N - f = 7 - 2 = 5} equals {@code quorum} and
 *       both reject 5. They part company as soon as the set grows: at N=9, {@code quorum = 6} while
 *       {@code N - f = 7}, so {@code K > N - f} would happily accept K=7, which is two rungs above
 *       what a proposer can physically gather. Growing the validator set does not buy quorum margin;
 *       that was measured too, and it is asserted in the test.
 * </ul>
 *
 * <p><b>What is a refusal and what is only a shout.</b> Above {@code quorum - f} the schedule is
 * still reachable but has no margin against f silent or keyless signers, which is the measured A10
 * and A13 exposure. That is a deliberate operator choice with a real cost, so it gets a loud WARN and
 * the node starts. At or above {@code quorum} the schedule is not reachable at all, so it gets a
 * refusal. A guard that refused both would take the emergency ladder away; a guard that shouted for
 * both would be the log line this class exists to replace.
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
 * anchor emergency-disarmed, this method returns before it computes anything, so a binary carrying it
 * behaves exactly as today on chain 2800, where the anchor is armed on no node.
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
   * method returned {@code quorum - 1} and the class doc below carries that history. D-227 (the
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
   * Refuse to start when any step of the staged threshold schedule is at or above the QBFT quorum.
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
   *     effective threshold schedule reaches the quorum, or when the validator set size is unknown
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
              + " validators, so the QBFT quorum cannot be computed and the configured seal "
              + "threshold cannot be checked against it. A threshold at or above the quorum stops "
              + "the chain, and a guard that treated an uncountable validator set as safe would be "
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
}
