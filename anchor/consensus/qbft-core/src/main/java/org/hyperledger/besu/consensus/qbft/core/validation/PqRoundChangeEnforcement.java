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
 */
package org.hyperledger.besu.consensus.qbft.core.validation;

import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.datatypes.Address;

import java.util.Optional;

import org.apache.tuweni.bytes.Bytes32;

/**
 * POST-QUANTUM ENFORCEMENT ON THE ROUND-CHANGE. The last hot-path message (AERE PQ, 2026-08-31).
 *
 * <p>From the armed height onwards, a ROUND-CHANGE is not accepted without a valid post-quantum
 * seal from its OWN author. The structure copies {@link PqProposalEnforcement} line for line on
 * purpose: a second rendering of the same idea, written differently, diverges eventually.
 *
 * <p><b>WHAT THIS LAYER BUYS, said precisely.</b> With PREPARE armed, an adversary who breaks
 * ECDSA cannot finalize; with PROPOSAL armed, it cannot open rounds. What it can still do is FORCE
 * round changes: a forged quorum of round-changes moves every honest node to a round of the
 * adversary's choosing, over and over - the remaining liveness lever, and, because a round-change
 * may claim a prepared block, a lever over WHICH block gets re-proposed. This layer closes it: a
 * round-change whose author cannot produce a Falcon seal does not count towards a round change on
 * an armed node.
 *
 * <p><b>WHAT THE SEAL SIGNS.</b> Its own domain, {@code AERE-PQ-ROUNDCHANGE-1}, over (chainId,
 * height, targetRound, prepared metadata). The metadata is in the preimage so a seal from a bare
 * round-change cannot be pasted onto one that claims a prepared block, and vice versa.
 *
 * <p><b>DISARMED BY DEFAULT.</b> Without the property, {@link #fromSystemConfig()} returns null and
 * the validator behaves exactly as upstream. A value that is PRESENT but unreadable REFUSES loudly:
 * a node that boots disarmed because of a mistyped character looks exactly like a correctly
 * configured one, right up to the day it matters.
 */
public final class PqRoundChangeEnforcement {

  /** The height nothing ever reaches: disarmed. */
  public static final long DISARMED = Long.MAX_VALUE;

  /** The property that arms ROUND-CHANGE enforcement. */
  public static final String PROPERTY_FORK_BLOCK = "aere.pq.roundChangePq.forkBlock";

  /** The equivalent environment variable. */
  public static final String ENV_FORK_BLOCK = "AERE_PQ_ROUNDCHANGEPQ_FORKBLOCK";

  private final long armedFromBlock;
  private final PqSignerRegistry registry;
  private final long chainId;

  /**
   * @param armedFromBlock first height (inclusive) at which enforcement applies; {@link #DISARMED}
   *     for today's behaviour
   * @param registry the signer registry, injected, never a singleton
   * @param chainId the chain that goes into the signed message
   */
  public PqRoundChangeEnforcement(
      final long armedFromBlock, final PqSignerRegistry registry, final long chainId) {
    this.armedFromBlock = armedFromBlock;
    this.registry = registry;
    this.chainId = chainId;
  }

  /**
   * The same enforcement, with the chain id taken from the anchor configuration.
   *
   * <p>THE CHAIN ID IS AN ARGUMENT, NOT A GLOBAL - the PROPOSAL enforcement's own test caught the
   * version that read it mid-decision. The factories fetch the value once, at construction, where
   * it is visible.
   *
   * @param armedFromBlock first height at which enforcement applies
   * @param registry the signer registry
   */
  public PqRoundChangeEnforcement(final long armedFromBlock, final PqSignerRegistry registry) {
    this(armedFromBlock, registry, PqAnchorProducer.config().chainId());
  }

  /**
   * The configured enforcement, read FRESH on every call.
   *
   * @return the armed enforcement, or null when the property is set nowhere
   * @throws IllegalStateException AERE-PQC-ROUNDCHANGE-ENF-01 when the value is present but is not
   *     a non-negative decimal height
   */
  public static PqRoundChangeEnforcement fromSystemConfig() {
    String raw = System.getProperty(PROPERTY_FORK_BLOCK);
    if (raw == null) {
      raw = System.getenv(ENV_FORK_BLOCK);
    }
    if (raw == null || raw.isBlank()) {
      return null;
    }
    final long armedFrom;
    try {
      armedFrom = Long.parseLong(raw.trim());
      if (armedFrom < 0) {
        throw new NumberFormatException("negative");
      }
    } catch (final NumberFormatException e) {
      throw new IllegalStateException(
          "AERE-PQC-ROUNDCHANGE-ENF-01: "
              + PROPERTY_FORK_BLOCK
              + " is set but not a non-negative block height: '"
              + raw
              + "'. A mistyped value must refuse, never silently disarm.");
    }
    return new PqRoundChangeEnforcement(armedFrom, PqSignerRegistry.falconSealSupport());
  }

  /** Whether enforcement is active at this height. */
  public boolean armedAt(final long height) {
    return height >= armedFromBlock;
  }

  /**
   * Decides whether a ROUND-CHANGE may be accepted.
   *
   * @param height the height the round-change targets (the round's sequence number)
   * @param targetRound the round the author wants to move to; it is part of the signed message
   * @param author the RECOVERED author of the signed message (from its ECDSA signature)
   * @param preparedRoundMetadata the prepared-round claim carried by the payload, if any; it is
   *     part of the signed message
   * @param seal the post-quantum seal carried by the payload, if any
   * @return empty when the round-change is acceptable; otherwise the refusal, with names and
   *     numbers
   */
  public Optional<String> refusal(
      final long height,
      final int targetRound,
      final Address author,
      final Optional<PreparedRoundMetadata> preparedRoundMetadata,
      final Optional<FalconSeal> seal) {
    if (!armedAt(height)) {
      return Optional.empty();
    }
    if (seal == null || seal.isEmpty()) {
      return Optional.of(
          "AERE FULL-PQ: round-change at height " + height + " towards round " + targetRound
              + " carries NO post-quantum seal and enforcement is armed from " + armedFromBlock
              + " - the round-change is refused");
    }
    final FalconSeal fs = seal.get();
    final Address bound;
    try {
      bound = registry.addressForIndexAtOwnHead(height, fs.getValidatorIndex());
    } catch (final RuntimeException e) {
      return Optional.of(
          "AERE FULL-PQ: registry refused index " + fs.getValidatorIndex() + " at height "
              + height + ": " + e.getMessage());
    }
    if (bound == null || !bound.equals(author)) {
      return Optional.of(
          "AERE FULL-PQ: round-change seal index " + fs.getValidatorIndex() + " is bound to "
              + bound + " but the round-change was authored by " + author
              + " - a seal cannot vouch for someone else's round-change");
    }

    final Bytes32 message;
    try {
      message =
          preparedRoundMetadata.isPresent()
              ? PqAnchor.roundChangeMessage(
                  chainId,
                  height,
                  targetRound,
                  preparedRoundMetadata.get().getPreparedRound(),
                  preparedRoundMetadata.get().getPreparedBlockHash().getBytes())
              : PqAnchor.roundChangeMessage(chainId, height, targetRound);
    } catch (final RuntimeException e) {
      // A message we cannot build means we cannot judge, and "cannot judge" must never be a pass:
      // that would be exactly the silent disarming this file exists to refuse.
      return Optional.of(
          "AERE FULL-PQ: could not build the round-change message at height " + height
              + " towards round " + targetRound + ": " + e.getMessage());
    }

    final boolean valid;
    try {
      // AERE stage E (b), review of E11 (finding MEDIU 1, written 2026-11-12; AIP-22 10.8 "the same bytes are not verified twice
      // on one node"): from H_e through the memo of the receive path, so a seal the decoder already verified costs nothing here;
      // below H_e, and with no memo, registry.verifyAtOwnHead exactly as before
      valid =
          AerePqFinality.verifyThroughMemo(
              height, fs.getValidatorIndex(), message, fs.getSignature(), registry::verifyAtOwnHead);
    } catch (final RuntimeException e) {
      return Optional.of(
          "AERE FULL-PQ: verification threw for index " + fs.getValidatorIndex() + " at height "
              + height + ": " + e.getMessage());
    }
    if (!valid) {
      return Optional.of(
          "AERE FULL-PQ: post-quantum seal of index " + fs.getValidatorIndex()
              + " does NOT verify over the round-change message at height " + height
              + " towards round " + targetRound + " - the round-change is refused");
    }
    return Optional.empty();
  }
}
