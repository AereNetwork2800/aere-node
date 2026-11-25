/*
 * Copyright contributors to the Aere Network.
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
package org.hyperledger.besu.consensus.qbft.core.validation;

import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;

import java.util.Optional;

/**
 * AERE stage E (b), package E04 (2026-11-04; AIP-22 10.6 entry 16): the prepared block of a RoundChange is held by any store
 * (the future buffer, the rule-D raw store, the proposed-block store) only when the RoundChange carries prepared metadata and the
 * block's hash AT THE HEADER'S OWN ROUND equals the hash the metadata names: the predicate validation uses
 * ({@code RoundChangeMessageValidator.validateWithBlock}: metadata present, then {@code
 * metadata.getPreparedBlockHash().equals(block.getHash())}, where {@code block.getHash()} hashes the header with its own round and
 * the seals removed). It is NOT the re-hash at the prepared round, which belongs only to the re-proposal ({@code
 * ProposalValidator}): with it an honest RoundChange prepared after a proposal whose header carries another round would be refused
 * (corrected in the draft on 2026-11-02 after E05, AERE-E05-RC-HASH).
 *
 * <p>Applied by the controller BEFORE any store and before the relay, as a refusal that depends on the bytes alone (10.8): no honest
 * RoundChange carries a block without metadata, and the hash an honest one names is its block's. A local policy with NO activation
 * height: it acts from the delivery of the binary. A RoundChange without a block is not judged here.
 *
 * <p>What this class does NOT yet replace: the validator's own copy of the one-line comparison stays in the upstream file
 * (patched only by the chain); it is the same expression, and the proof compares the two on the same vectors.
 */
public final class AerePreparedBlock {

  private AerePreparedBlock() {}

  /**
   * Whether a RoundChange's carried block may be held: no block at all, or metadata present and naming exactly this block's hash.
   *
   * @param roundChange the round change
   * @return true when it carries no block, or a block its metadata names
   */
  public static boolean namesItsBlock(final RoundChange roundChange) {
    return namesItsBlock(roundChange.getPreparedRoundMetadata(), roundChange.getProposedBlock());
  }

  /**
   * The rule on its two inputs.
   *
   * @param metadata the prepared metadata
   * @param block the carried block
   * @return true when there is no block, or the metadata is present and names the block's own-round hash
   */
  public static boolean namesItsBlock(
      final Optional<PreparedRoundMetadata> metadata, final Optional<QbftBlock> block) {
    if (block.isEmpty()) {
      return true;
    }
    return metadata.isPresent() && metadata.get().getPreparedBlockHash().equals(block.get().getHash());
  }
}
