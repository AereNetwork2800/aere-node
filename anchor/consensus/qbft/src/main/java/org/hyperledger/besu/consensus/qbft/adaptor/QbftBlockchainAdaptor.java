/*
 * Copyright contributors to Besu.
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
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0010-aere-pq-round-bound-commit-seal.patch.
 */
package org.hyperledger.besu.consensus.qbft.adaptor;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.util.Optional;

/** Adaptor class to allow a {@link Blockchain} to be used as a {@link QbftBlockchain}. */
public class QbftBlockchainAdaptor implements QbftBlockchain {
  private final Blockchain blockchain;
  private final AereDecidedHead aereDecided;

  /**
   * Create a new instance of the adaptor.
   *
   * @param blockchain The {@link Blockchain} to adapt.
   */
  public QbftBlockchainAdaptor(final Blockchain blockchain) {
    this(blockchain, null);
  }

  /**
   * Create a new instance of the adaptor for a validator with AERE rule D (D-412, the decided head).
   * While the next height's decided block needs a proof (D + 1 >= max(1, H_ev - 1), the proof height:
   * the parent of H_ev must be proved too), the head the QBFT state machine runs on is the decided head
   * D, not the canonical head: the canonical head above D is provisional. This moves, at once, start(),
   * stop(), the height guard of consumeMessage, the late-seal salvage (D-227), and the guards of the
   * block timer and of the round expiry.
   *
   * @param blockchain The {@link Blockchain} to adapt.
   * @param aereDecided the node's decided head, or null for upstream behaviour
   */
  public QbftBlockchainAdaptor(final Blockchain blockchain, final AereDecidedHead aereDecided) {
    this.blockchain = blockchain;
    this.aereDecided = aereDecided;
  }

  @Override
  public QbftBlockHeader getChainHeadHeader() {
    final Optional<BlockHeader> aereHead = aereGoverningHead();
    if (aereHead.isPresent()) {
      return new QbftBlockHeaderAdaptor(aereHead.get());
    }
    BlockHeader chainHeadHeader = blockchain.getChainHeadHeader();
    return new QbftBlockHeaderAdaptor(chainHeadHeader);
  }

  @Override
  public long getChainHeadBlockNumber() {
    final Optional<BlockHeader> aereHead = aereGoverningHead();
    if (aereHead.isPresent()) {
      return aereHead.get().getNumber();
    }
    return blockchain.getChainHeadBlockNumber();
  }

  /** AERE D-412: D's header when the next height's decided block needs a proof, empty otherwise. */
  private Optional<BlockHeader> aereGoverningHead() {
    if (aereDecided == null || !aereDecided.provable(aereDecided.decided().number() + 1)) {
      return Optional.empty();
    }
    return aereDecided.decidedHeader();
  }
}
