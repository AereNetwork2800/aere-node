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

import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.DetachedBlockHeaderValidationRule;

import java.util.concurrent.atomic.AtomicLong;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE OPTIUNI-URGENTA (2026-08-02): the NOISE half of the emergency controls.
 *
 * <p><b>The rule this exists to obey.</b> A quiet way out is worse than no way out. An emergency
 * control that silently degrades what a node checks will be set once at three in the morning by
 * somebody who means to remove it in the morning, and will still be set six months later, on a fleet
 * everybody believes is enforcing something it is not. So each of the three controls costs the
 * operator a complete ERROR line at EVERY height for as long as it is in force: not a startup
 * banner that scrolls away, not a metric nobody has a dashboard for, a line in the log of a running
 * node that never stops.
 *
 * <p><b>Why a header rule.</b> The alternative is a timer, and a timer would have to invent its own
 * idea of the current height and would drift away from the code that actually decides anything. This
 * rule is asked once per header by the same validator that decides whether the header may enter the
 * chain, and it reads the SAME {@link PqAnchorConfig} object the anchor rules read, so what it
 * announces cannot disagree with what is enforced.
 *
 * <p><b>It cannot reject anything.</b> {@link #validate} returns true on every path, including its
 * exception path. That is deliberate and it is what makes it safe to place FIRST in the ruleset: a
 * rule that always returns true cannot change the verdict of a conjunction, so putting it first
 * changes nothing except that the announcement is made even on headers a later rule goes on to
 * reject - which is exactly when an operator most needs to know that a control was overridden.
 *
 * <p><b>It says nothing when nothing is overridden.</b> No line is emitted at all when no control is
 * in force, so "the log contains no AERE-PQC-EMG line" is a measurable statement about a node, and
 * the silence is the control case that proves the shout is caused by the override and not by the
 * rule merely existing.
 *
 * <p>The registry bypass announces itself from {@code FalconSealSupport}, on the same per-height
 * basis, because only that class knows whether the bypass is actually carrying weight at a height.
 */
public class PqEmergencyShoutRule implements DetachedBlockHeaderValidationRule {

  private static final Logger LOG = LoggerFactory.getLogger(PqEmergencyShoutRule.class);

  private final PqAnchorConfig config;

  /** Highest height already announced, so one line is emitted per height and not per validation. */
  private final AtomicLong lastShout = new AtomicLong(-1L);

  /**
   * Instantiates the emergency announcement rule.
   *
   * @param config the height-indexed anchor configuration the anchor rules are running on; the
   *     announcement is derived from THIS object, not from a second reading of the configuration
   */
  public PqEmergencyShoutRule(final PqAnchorConfig config) {
    this.config = config;
  }

  @Override
  public boolean validate(final BlockHeader header, final BlockHeader parent) {
    try {
      final long number = header.getNumber();

      // A configured anchor that has been switched off is a different state from an anchor that was
      // never configured. Only the first is worth waking somebody for.
      final boolean disarmed = config.disabled() && config.anchorConfigured();
      final boolean lowered = config.emergencyCeilingLowersAt(number);

      if (!disarmed && !lowered) {
        return true;
      }
      if (lastShout.getAndSet(number) == number) {
        return true;
      }

      if (disarmed) {
        LOG.error(
            "AERE PQC EMERGENCY [AERE-PQC-EMG-DISARM-01]: height {} validated WITH THE CERTIFICATE "
                + "ANCHOR DISARMED. An activation height ({}) is configured on this node and both "
                + "anchor rules have been switched off by {}, so this node is NOT checking that the "
                + "post-quantum certificate in a header is the one the proposer wrote, and is NOT "
                + "enforcing any seal threshold. A stripped or swapped certificate is invisible to "
                + "this node. WHAT TO DO: this is a RECOVERY setting; once the cause is fixed, "
                + "restart WITHOUT it, together with the rest of the fleet. THIS LINE REPEATS AT "
                + "EVERY HEIGHT, BY DESIGN.",
            number,
            config.anchorBlock(),
            PqAnchorConfig.PROPERTY_DISABLE);
      }
      if (lowered) {
        LOG.error(
            "AERE PQC EMERGENCY [AERE-PQC-EMG-CEILING-01]: height {} validated WITH A LOWERED SEAL "
                + "THRESHOLD. The schedule in force asks for K={} at this height; the emergency "
                + "ceiling {} caps it, so the threshold actually enforced is K={}. Fewer "
                + "post-quantum signatures stand behind every block accepted while this is set. The "
                + "ceiling can only ever LOWER the threshold, never raise it, so this cannot be the "
                + "cause of a stall - but it is the reason a stall stopped. WHAT TO DO: raise the "
                + "value back, or remove the option, as soon as enough validators can seal again. "
                + "THIS LINE REPEATS AT EVERY HEIGHT, BY DESIGN.",
            number,
            config.scheduledMinSealsAt(number),
            config.minSealsCeiling().isPresent() ? config.minSealsCeiling().getAsInt() : -1,
            config.minSealsAt(number));
      }
      return true;
    } catch (final RuntimeException e) {
      // A rule whose only job is to talk must never be the reason a header is refused.
      LOG.warn("AERE PQC EMERGENCY: the emergency announcement itself failed: {}", e.toString());
      return true;
    }
  }

  @Override
  public boolean includeInLightValidation() {
    return true;
  }
}
