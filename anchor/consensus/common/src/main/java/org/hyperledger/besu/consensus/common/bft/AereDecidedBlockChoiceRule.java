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

import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.util.Comparator;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 2: the block choice rule of a VALIDATOR, a wrapper
 * over the chain's own rule ({@code DefaultBlockchain.getBlockChoiceRule()}, total difficulty).
 *
 * <p>{@code DefaultBlockchain} calls it only when a new block does NOT extend the current head (the
 * extension of the head is taken without asking, and keeps invariant I). It answers:
 *
 * <ul>
 *   <li>below H_ev (both blocks lower than the activation height): the chain's own rule, exactly as
 *       today;
 *   <li>otherwise, with compat(x) = x descends from D or is an ancestor of D: a compatible new block
 *       against an incompatible head wins (+1), an incompatible new block against a compatible head
 *       loses (-1), and in every other case the chain's own rule decides;
 *   <li>any failure while judging (an ancestry that cannot be followed, a missing header): the
 *       chain's own rule, with a WARN, so the rule can never stop an import it cannot judge.
 * </ul>
 *
 * <p>So on a node that decided B* at h, a tail B' -> C' built by one key on a sibling of B* stays a
 * fork however heavy it is (H1), and a head that is still provisional (above D) follows total
 * difficulty as before. It is meant for validators only: readers keep total difficulty.
 */
public final class AereDecidedBlockChoiceRule implements Comparator<BlockHeader> {

  private static final Logger LOG = LoggerFactory.getLogger(AereDecidedBlockChoiceRule.class);

  private final Comparator<BlockHeader> upstream;
  private final AereDecidedHead decided;
  private final AtomicLong calls = new AtomicLong();
  private final AtomicLong overrides = new AtomicLong();
  private final AtomicLong fallbacks = new AtomicLong();

  /**
   * The rule over an upstream rule.
   *
   * @param upstream the chain's own rule (total difficulty)
   * @param decided the node's decided head
   */
  public AereDecidedBlockChoiceRule(
      final Comparator<BlockHeader> upstream, final AereDecidedHead decided) {
    this.upstream = Objects.requireNonNull(upstream, "upstream");
    this.decided = Objects.requireNonNull(decided, "decided");
  }

  /**
   * Wrap the chain's current rule and install the wrapper on the chain.
   *
   * @param blockchain the chain
   * @param decided the node's decided head
   * @return the installed rule
   */
  public static AereDecidedBlockChoiceRule install(
      final MutableBlockchain blockchain, final AereDecidedHead decided) {
    final AereDecidedBlockChoiceRule rule =
        new AereDecidedBlockChoiceRule(blockchain.getBlockChoiceRule(), decided);
    blockchain.setBlockChoiceRule(rule);
    return rule;
  }

  @Override
  public int compare(final BlockHeader newBlock, final BlockHeader head) {
    calls.incrementAndGet();
    int verdict;
    try {
      verdict = decide(newBlock, head);
    } catch (final RuntimeException e) {
      final long n = fallbacks.incrementAndGet();
      LOG.warn(
          "AERE D-412 decided head: the block choice rule could not judge block {} against the head"
              + " {} ({}); total difficulty decides (fallback {})",
          newBlock.getNumber(),
          head.getNumber(),
          e.getMessage(),
          n);
      verdict = 0;
    }
    if (verdict != 0) {
      overrides.incrementAndGet();
      return verdict;
    }
    return upstream.compare(newBlock, head);
  }

  /** +1 / -1 when D decides, 0 when the chain's own rule must. */
  private int decide(final BlockHeader newBlock, final BlockHeader head) {
    if (!decided.active(Math.max(newBlock.getNumber(), head.getNumber()))) {
      return 0;
    }
    final boolean newCompatible = decided.compatible(newBlock);
    final boolean headCompatible = decided.compatible(head);
    if (newCompatible && !headCompatible) {
      return 1;
    }
    if (headCompatible && !newCompatible) {
      return -1;
    }
    return 0;
  }

  /**
   * How many times the chain asked.
   *
   * @return the count
   */
  public long calls() {
    return calls.get();
  }

  /**
   * How many answers came from D rather than from the chain's own rule.
   *
   * @return the count
   */
  public long overrides() {
    return overrides.get();
  }

  /**
   * How many times judging failed and the chain's own rule decided.
   *
   * @return the count
   */
  public long fallbacks() {
    return fallbacks.get();
  }
}
