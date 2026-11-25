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
package org.hyperledger.besu.ethereum.mainnet;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-620 j2cm (GHSA-j2cm, upstream 8c7f3c1c6cc7), ARMED AT A HEIGHT: from {@code
 * aere.j2cm.forkBlock} a FAILED transaction no longer applies the initial frame's selfdestructs
 * (upstream's fix, the post-state root every other client computes); below it, or with the
 * property absent, the selfdestructs of a failed transaction are applied as every Besu of the fleet
 * did up to the -2j delivery.
 *
 * <p>Why a height and not the binary alone: the fix changes the post-state root of a crafted
 * transaction (upstream's eip6780-failed-create vector), and a delivery reaches the fleet one node
 * at a time. With the fix live on three to five of the nine Besu validators, such a transaction
 * would split the fleet into two groups, neither holding the quorum of seven, and the chain would
 * stop. So the binary is staged everywhere first (absent property: today's behaviour), and the
 * height is set uniformly on every node that executes blocks (validators, the public RPC nodes,
 * the archive), like every other Aere rule. The second client already computes the fixed root.
 *
 * <p>The property is read when {@link MainnetTransactionProcessor} is initialised, that is when
 * the protocol schedule is built at startup: an unreadable value refuses the start, it is never
 * met for the first time on a transaction.
 */
public final class AereFailedTxSelfDestruct {

  private static final Logger LOG = LoggerFactory.getLogger(AereFailedTxSelfDestruct.class);

  /** The system property naming the height; absent means never. */
  public static final String FORK_BLOCK_PROPERTY = "aere.j2cm.forkBlock";

  /** The height of a rule that is never active. */
  public static final long NEVER = Long.MAX_VALUE;

  private static final long UNREAD = Long.MIN_VALUE;

  private static volatile long forkBlock = UNREAD;

  private AereFailedTxSelfDestruct() {
    // static
  }

  private static long read() {
    final String raw = System.getProperty(FORK_BLOCK_PROPERTY);
    if (raw == null || raw.isBlank()) {
      LOG.info(
          "AERE j2cm: {} absent, a failed transaction applies its selfdestructs (the form before the fix)",
          FORK_BLOCK_PROPERTY);
      return NEVER;
    }
    final long value;
    try {
      value = Long.parseLong(raw.trim());
    } catch (final NumberFormatException e) {
      throw new IllegalStateException(
          "AERE j2cm: "
              + FORK_BLOCK_PROPERTY
              + " must be a non-negative block number, got '"
              + raw
              + "'. Refusing to start with an unreadable consensus parameter.",
          e);
    }
    if (value < 0) {
      throw new IllegalStateException(
          "AERE j2cm: "
              + FORK_BLOCK_PROPERTY
              + " must be a non-negative block number, got "
              + value
              + ". Refusing to start with an unreadable consensus parameter.");
    }
    LOG.info(
        "AERE j2cm: from block {} a failed transaction no longer applies its selfdestructs", value);
    return value;
  }

  /**
   * The armed height, read from {@link #FORK_BLOCK_PROPERTY} on first use.
   *
   * @return the height, or {@link #NEVER}
   */
  public static long forkBlock() {
    long f = forkBlock;
    if (f == UNREAD) {
      f = read();
      forkBlock = f;
    }
    return f;
  }

  /**
   * Whether a failed transaction in a block at this height keeps its selfdestructs out of the
   * world state (upstream's fix).
   *
   * @param blockNumber the number of the block being executed
   * @return true at or above the armed height
   */
  public static boolean fixedAt(final long blockNumber) {
    return blockNumber >= forkBlock();
  }

  /**
   * Arms the rule at a height (tests and tools).
   *
   * @param height the height, or {@link #NEVER}
   */
  public static void install(final long height) {
    if (height < 0) {
      throw new IllegalArgumentException("AERE j2cm: a negative height " + height);
    }
    forkBlock = height;
  }

  /** Forgets the armed height: the next use reads {@link #FORK_BLOCK_PROPERTY} again (tests). */
  public static void uninstall() {
    forkBlock = UNREAD;
  }
}
