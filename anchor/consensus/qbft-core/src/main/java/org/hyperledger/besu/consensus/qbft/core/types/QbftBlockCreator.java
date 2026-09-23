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
 * found, as section 4(c) requires. The change itself is in patches/0003-aere-pq-anchor.patch.
 */
package org.hyperledger.besu.consensus.qbft.core.types;

import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;

import java.util.Collection;
import java.util.Collections;
import java.util.Optional;

/** Responsible for creating a block. */
public interface QbftBlockCreator {

  /**
   * Block creation result.
   *
   * @param block the block
   * @param blockAccessList optional block access list
   */
  public record BlockCreationResult(QbftBlock block, Optional<BlockAccessList> blockAccessList) {}

  /**
   * Create a block.
   *
   * @param headerTimeStampSeconds the header timestamp
   * @param parentHeader the parent header
   * @return the block
   */
  BlockCreationResult createBlock(long headerTimeStampSeconds, QbftBlockHeader parentHeader);

  /**
   * Create sealed block.
   *
   * @param block the block
   * @param roundNumber the round number
   * @param commitSeals the commit seals
   * @return the block
   */
  QbftBlock createSealedBlock(
      final QbftBlock block, final int roundNumber, final Collection<SECPSignature> commitSeals);

  /**
   * Create sealed block, additionally embedding a gossiped parallel Falcon-512 quorum certificate
   * (AERE hybrid PQC). The default implementation ignores the Falcon seals and delegates to the
   * ECDSA-only sealing, so existing implementations remain valid; the QBFT block creator adaptor
   * overrides this to aggregate the Falcon seals into a per-block quorum certificate.
   *
   * @param block the block
   * @param roundNumber the round number
   * @param commitSeals the decisive ECDSA commit seals
   * @param falconSeals the gossiped parallel Falcon-512 seals collected from commit messages
   * @return the block
   */
  default QbftBlock createSealedBlock(
      final QbftBlock block,
      final int roundNumber,
      final Collection<SECPSignature> commitSeals,
      final Collection<FalconSeal> falconSeals) {
    return createSealedBlock(block, roundNumber, commitSeals);
  }

  /**
   * AIP-22 stage 5: seal a block from H_hdr, with NO ECDSA committed seal and the proposer's
   * post-quantum seal as element 6, everything else of the proposed header carried over (the anchor
   * certificate included). An implementation that cannot do this must say so, never seal the old way.
   *
   * @param block the proposed block
   * @param roundNumber the round number
   * @param proposerSeal the proposal's post-quantum seal
   * @return the sealed block
   */
  default QbftBlock createSealedBlockWithProposerSeal(
      final QbftBlock block, final int roundNumber, final FalconSeal proposerSeal) {
    throw new UnsupportedOperationException(
        "AERE-PQC-HDR-02: this block creator cannot seal a stage-5 header (proposer seal, no ECDSA seals)");
  }

  /**
   * Convenience empty Falcon seal collection.
   *
   * @return an empty collection of Falcon seals
   */
  static Collection<FalconSeal> noFalconSeals() {
    return Collections.emptyList();
  }
}
