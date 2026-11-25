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

import org.hyperledger.besu.datatypes.Address;

import java.util.Optional;

import org.apache.tuweni.bytes.Bytes32;

/**
 * AERE AIP-22 stage 4: a consensus payload that carries a post-quantum seal {@code (index, signature)}.
 * The four QBFT payloads (proposal, prepare, commit, round-change) implement it; from H_fin the author
 * of a message is the id of its seal's index, and only once the seal is VERIFIED
 * ({@link AerePqFinality#authorFromSeal}): the author decides whether a message is even relayed, which
 * happens before the layers judge it.
 */
public interface PqSealed {

  /**
   * The post-quantum seal this payload carries, if any.
   *
   * @return the seal
   */
  Optional<FalconSeal> getFalconSeal();

  /**
   * The message this payload's seal signs over a chain, as the seal layer that judges it builds it
   * (PREPARE, PROPOSAL and ROUND-CHANGE carry every field of it). Empty when the payload alone does not
   * determine it (a COMMIT's seal signs the block's on-chain hash).
   *
   * @param chainId the chain id that goes into the message
   * @return the message, or empty
   */
  default Optional<Bytes32> pqSealMessage(final long chainId) {
    return Optional.empty();
  }

  /**
   * For a COMMIT, the address that signed its commit seal; empty for every other payload. From H_fin a
   * COMMIT's author is its seal index's id only when that is this signer's id (the binding its seal
   * layer checks), and the seal itself is judged by the commit layer, armed at or below H_fin.
   *
   * @return the commit seal's signer, or empty
   */
  default Optional<Address> commitSealSigner() {
    return Optional.empty();
  }

  /**
   * AERE stage E (b), E07 (2026-11-08; AIP-22 10.4 (b)): whether this payload is a COMMIT vote. From H_e a commit's author is
   * given by its wire seal alone ({@link AerePqFinality#authorFromWireSeal}), never by its own seals, so {@link
   * AerePqFinality#authorFromSeal} asks this before anything else.
   * @return true for a commit payload
   */
  default boolean commitVote() {
    return false;
  }
}
