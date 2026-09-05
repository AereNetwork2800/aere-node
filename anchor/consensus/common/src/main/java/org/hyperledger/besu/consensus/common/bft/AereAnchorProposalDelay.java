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

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * D-337 (2026-09-04): how long the proposer waits, ONLY at an anchor height, before its proposal
 * timer fires.
 *
 * <p>WHY THIS EXISTS, measured on chain 2800. At an anchor height the proposer must carry K valid
 * seals of EVERY scheme in the schedule, and the SLH-DSA seals arrive with the commits of the
 * parent. With the hybrid certificate live, the proposal timer fires about half a second after the
 * parent and the sixth SLH-DSA seal is not there yet, so the producer refuses (it will not write a
 * certificate it cannot fill), round 0 expires, and the anchor costs the whole four-second
 * round-change timeout: eleven of twelve anchors measured on 2026-09-04, parent-to-anchor 5.6 s
 * instead of 0.8 s. Making the signature four times faster fixed the PARENT (3.3 s to 1 s) and did
 * not fix this, because the race is against the proposal timer, not against the CPU.
 *
 * <p>WHAT IT IS NOT. This is local timing, not consensus. A node that does not set it proposes
 * exactly as before; a proposal that arrives later is valid under the same rules (QBFT only
 * requires the timestamp to be at least a block period after the parent). So it can be set node by
 * node, with no activation height and no fleet agreement, and a wrong value costs liveness at
 * anchors, never a fork.
 *
 * <p>Unset or zero means today's behaviour, exactly. The value is read once, validated at node
 * start (from {@link BlockTimer}'s constructor), and refused if it is negative or above five
 * seconds: a delay longer than the round-change timeout would trade one stall for another.
 */
public final class AereAnchorProposalDelay {
  private static final Logger LOG = LoggerFactory.getLogger(AereAnchorProposalDelay.class);

  /** System property carrying the delay in milliseconds. */
  public static final String PROPERTY = "aere.pq.anchorProposalDelayMs";

  /** Environment variable carrying the delay in milliseconds. */
  public static final String ENV = "AERE_PQ_ANCHOR_PROPOSAL_DELAY_MS";

  /** The largest delay that can be configured; above this a stall is traded for a stall. */
  public static final long MAX_MILLIS = 5000L;

  private static volatile Long cached;

  private AereAnchorProposalDelay() {}

  /**
   * The configured delay in milliseconds, read once and memoised.
   *
   * @return the delay, zero when unset
   * @throws IllegalArgumentException if the value is not a number in [0, {@link #MAX_MILLIS}]
   */
  public static long configuredMillis() {
    Long local = cached;
    if (local == null) {
      synchronized (AereAnchorProposalDelay.class) {
        local = cached;
        if (local == null) {
          local = parse(readRaw());
          if (local > 0) {
            LOG.info(
                "AERE PQ-ANCHOR: proposals at anchor heights wait an extra {} ms for the seals of"
                    + " the parent (D-337). This is local timing, not consensus.",
                local);
          }
          cached = local;
        }
      }
    }
    return local;
  }

  /**
   * The delay to add to the proposal timer for a given height: the configured value at an anchor
   * height, zero everywhere else.
   *
   * @param blockNumber the height whose proposal timer is being started
   * @return milliseconds to add
   */
  public static long millisFor(final long blockNumber) {
    final long delay = configuredMillis();
    if (delay <= 0) {
      return 0L;
    }
    try {
      return PqAnchorProducer.config().anchorAppliesAt(blockNumber) ? delay : 0L;
    } catch (final RuntimeException e) {
      // The anchor configuration is read at start and refuses there; if it somehow cannot be read
      // here, the honest answer is "no extra delay", never an exception into the block timer.
      LOG.warn("AERE PQ-ANCHOR: cannot tell whether {} is an anchor height: {}", blockNumber, e.getMessage());
      return 0L;
    }
  }

  /**
   * Parse and validate a raw value.
   *
   * @param raw the text, possibly null or blank
   * @return the delay in milliseconds
   */
  static long parse(final String raw) {
    if (raw == null || raw.isBlank()) {
      return 0L;
    }
    final long value;
    try {
      value = Long.parseLong(raw.trim());
    } catch (final NumberFormatException e) {
      throw new IllegalArgumentException(
          "AERE-PQC-ANCHOR-CONF-05: " + PROPERTY + "='" + raw + "' is not a number of milliseconds");
    }
    if (value < 0 || value > MAX_MILLIS) {
      throw new IllegalArgumentException(
          "AERE-PQC-ANCHOR-CONF-05: "
              + PROPERTY
              + "="
              + value
              + " is outside [0, "
              + MAX_MILLIS
              + "] ms. A delay longer than the round-change timeout trades one stall for another.");
    }
    return value;
  }

  private static String readRaw() {
    final String property = System.getProperty(PROPERTY);
    return property != null ? property : System.getenv(ENV);
  }

  /**
   * Drop the memoised value. For tests only.
   */
  static void forgetForTesting() {
    synchronized (AereAnchorProposalDelay.class) {
      cached = null;
    }
  }
}
