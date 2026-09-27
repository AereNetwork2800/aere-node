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
package org.hyperledger.besu.ethereum.eth.sync;

import org.hyperledger.besu.ethereum.core.BlockHeader;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-412 (2026-09-26), Rule C. A process-wide gate the block PROPAGATION path asks before it adopts
 * a block arriving from the network as the new canonical head.
 *
 * <p>WHY IT EXISTS. From AIP-22 stage 5 (H_hdr) a header carries only the proposer's single Falcon-512
 * seal, so a valid header no longer proves a quorum agreed the block: an honest committed block and a
 * block a single key forged are indistinguishable to header validation. The quorum agreement lives OFF
 * the header, in the commit seals a validator heard (AIP-21, {@code PqSealCache}). Measured on rep28098,
 * a single validator forged its own between-anchor block, gossiped it, and honest validators imported it
 * as head and built on top. This gate lets a validator refuse to ADOPT such a propagated block at the tip
 * of its own consensus height unless it holds a post-quantum commit quorum for it. Block VALIDITY is
 * unchanged (this is fork choice, not validation), so the sync downloader - a different code path that
 * does not consult this gate - still imports the same chain and catch-up is unaffected.
 *
 * <p>WHY A STATIC REGISTRY. This module ({@code ethereum/eth}) sits below the consensus modules and
 * cannot depend on them, so the smart part of the decision (the seal cache, the registry, the validator
 * set) lives in a consensus-aware implementation that registers itself here at startup, exactly as
 * {@code PqSealCache.instance()} and the other AERE consensus singletons are process-wide. The interface
 * takes only {@code ethereum/core} types, so there is no backward dependency. Unset, the gate is
 * {@link #ALLOW_ALL} and behaviour is byte-for-byte as before.
 *
 * <p>FAIL OPEN. {@link #mayAdopt} never throws: a bug in the installed gate reverts to the current
 * behaviour (adopt), never to refusing every block, because a repair that could stop the chain is worse
 * than the exposure it closes.
 */
public final class PropagatedBlockAdoptionGate {

  private static final Logger LOG = LoggerFactory.getLogger(PropagatedBlockAdoptionGate.class);

  /** The decision a consensus-aware implementation supplies. */
  @FunctionalInterface
  public interface Gate {
    /**
     * Whether this node may adopt a block that arrived by propagation as the new canonical head.
     *
     * @param header the propagated block's header, already header-validated
     * @param parent the parent header, already on this node's chain
     * @return true to adopt (import as head), false to leave this height to this node's own consensus
     */
    boolean mayAdopt(BlockHeader header, BlockHeader parent);
  }

  /** The default: adopt everything, i.e. exactly the behaviour before this gate existed. */
  public static final Gate ALLOW_ALL = (header, parent) -> true;

  private static volatile Gate gate = ALLOW_ALL;

  private PropagatedBlockAdoptionGate() {}

  /**
   * Install the gate for this process. A consensus builder calls this at startup.
   *
   * @param g the gate, or null to reset to {@link #ALLOW_ALL}
   */
  public static void install(final Gate g) {
    gate = (g == null) ? ALLOW_ALL : g;
  }

  /** Reset to {@link #ALLOW_ALL}. For tests and a deliberate operator reset. */
  public static void reset() {
    gate = ALLOW_ALL;
  }

  /**
   * Whether the installed gate allows adopting this propagated block. Never throws: on any error it
   * allows (fail open), so a gate bug can never stop the chain.
   *
   * @param header the propagated block's header
   * @param parent the parent header
   * @return true to adopt
   */
  public static boolean mayAdopt(final BlockHeader header, final BlockHeader parent) {
    try {
      return gate.mayAdopt(header, parent);
    } catch (final RuntimeException e) {
      LOG.warn(
          "AERE D-412: propagation adoption gate threw ({}); allowing the block, as before the gate.",
          e.toString());
      return true;
    }
  }
}
