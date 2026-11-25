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
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.Optional;

import org.apache.tuweni.bytes.Bytes32;

/**
 * POST-QUANTUM ENFORCEMENT ON PREPARE. Step 4 of the design note
 * PREPARE-SI-ROUNDCHANGE-SUB-PQ-PROIECTARE-2026-08-28.
 *
 * <p>From the armed height onwards, a PREPARE does not count without a valid post-quantum seal from
 * its OWN author. The structure copies {@link PqCommitEnforcement} line for line on purpose: a
 * second rendering of the same idea, written differently, diverges from the first one eventually.
 *
 * <p><b>WHY THIS IS A DIFFERENT LAYER FROM COMMIT, AND MORE DANGEROUS.</b> Measured 2026-08-28
 * (finding D-277): commit enforcement can be bypassed by a single unarmed proposer. It gathers the
 * commits, forms the block, and the others import it, because block import validates the HEADER,
 * not the votes. PREPARE does not work that way: an armed node that refuses unsealed PREPAREs never
 * reaches the "prepared" state, so it never sends COMMIT at all, and the unarmed node alone is not
 * a quorum. So PREPARE enforcement is STRICTLY STRONGER - and that is exactly why it no longer has
 * the safety net commit had during an activation. Arm it only after coverage has been measured.
 *
 * <p><b>WHAT THE SEAL SIGNS, AND WHY NOT THE SAME THING AS COMMIT.</b> Its own domain,
 * {@code AERE-PQ-PREPARE-1}, over (chainId, height, ROUND, digest). Under the commit domain, a
 * PREPARE seal produced HONESTLY could be pasted onto a forged COMMIT and the enforcement there
 * would accept it. The round is part of the message too: two PREPAREs for the same block in
 * different rounds are two different assertions, and a seal from a failed round must not justify
 * another one.
 *
 * <p><b>DISARMED BY DEFAULT.</b> Without the property, {@link #fromSystemConfig()} returns null and
 * the validator behaves exactly as upstream. A value that is PRESENT but unreadable REFUSES loudly:
 * a node that boots disarmed because of a mistyped character looks exactly like a correctly
 * configured one, right up to the day it matters.
 */
public final class PqPrepareEnforcement {

  /** The height nothing ever reaches: disarmed. */
  public static final long DISARMED = Long.MAX_VALUE;

  /** The property that arms PREPARE enforcement. */
  public static final String PROPERTY_FORK_BLOCK = "aere.pq.preparePq.forkBlock";

  /** The equivalent environment variable. */
  public static final String ENV_FORK_BLOCK = "AERE_PQ_PREPAREPQ_FORKBLOCK";

  private final long armedFromBlock;
  private final PqSignerRegistry registry;
  private final long chainId;

  /**
   * @param armedFromBlock first height (inclusive) at which enforcement applies; {@link #DISARMED}
   *     for today's behaviour
   * @param registry the signer registry, injected, never a singleton
   * @param chainId the chain that goes into the signed message
   */
  public PqPrepareEnforcement(
      final long armedFromBlock, final PqSignerRegistry registry, final long chainId) {
    this.armedFromBlock = armedFromBlock;
    this.registry = registry;
    this.chainId = chainId;
  }

  /**
   * The same enforcement, with the chain id taken from the anchor configuration.
   *
   * <p>THE CHAIN ID IS AN ARGUMENT, NOT A GLOBAL, and its own test caught that: the first version
   * read it from {@code PqAnchorProducer.config()} in the middle of a consensus decision, so the
   * test signed over 2800 while the enforcement verified over whatever the process configuration
   * happened to be. A consensus decision that depends on global state cannot be tested honestly,
   * and cannot be read either. The factories below fetch the value once, at construction, where it
   * is visible.
   *
   * @param armedFromBlock first height at which enforcement applies
   * @param registry the signer registry
   */
  public PqPrepareEnforcement(final long armedFromBlock, final PqSignerRegistry registry) {
    this(armedFromBlock, registry, PqAnchorProducer.config().chainId());
  }

  /**
   * The configured enforcement, read FRESH on every call.
   *
   * @return the armed enforcement, or null when the property is set nowhere
   * @throws IllegalStateException AERE-PQC-PREPARE-ENF-01 when the value is present but is not a
   *     non-negative decimal height
   */
  public static PqPrepareEnforcement fromSystemConfig() {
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
          "AERE-PQC-PREPARE-ENF-01: "
              + PROPERTY_FORK_BLOCK
              + " is set but not a non-negative block height: '"
              + raw
              + "'. A mistyped value must refuse, never silently disarm.");
    }
    return new PqPrepareEnforcement(armedFrom, PqSignerRegistry.falconSealSupport());
  }

  /** Whether enforcement is active at this height. */
  public boolean armedAt(final long height) {
    return height >= armedFromBlock;
  }

  /**
   * Decides whether a PREPARE may count.
   *
   * @param height the height the PREPARE targets (the round's sequence number)
   * @param round the PREPARE's round; it is part of the signed message
   * @param author the RECOVERED author of the signed message (from its ECDSA signature)
   * @param digest the digest of the block the PREPARE speaks about
   * @param seal the post-quantum seal carried by the payload, if any
   * @return empty when the PREPARE counts; otherwise the refusal, with names and numbers
   */
  public Optional<String> refusal(
      final long height,
      final int round,
      final Address author,
      final Hash digest,
      final Optional<FalconSeal> seal) {
    if (!armedAt(height)) {
      return Optional.empty();
    }
    if (seal == null || seal.isEmpty()) {
      return Optional.of(
          "AERE FULL-PQ: prepare at height " + height + " round " + round
              + " carries NO post-quantum seal and enforcement is armed from " + armedFromBlock
              + " - the vote does not count");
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
          "AERE FULL-PQ: prepare seal index " + fs.getValidatorIndex() + " is bound to " + bound
              + " but the prepare was authored by " + author
              + " - a seal cannot vouch for someone else's vote");
    }

    final Bytes32 message;
    try {
      message = PqAnchor.prepareMessage(chainId, height, round, digest.getBytes());
    } catch (final RuntimeException e) {
      // A message we cannot build means we cannot judge, and "cannot judge" must never be a pass:
      // that would be exactly the silent disarming this file exists to refuse.
      return Optional.of(
          "AERE FULL-PQ: could not build the prepare message at height " + height + " round "
              + round + ": " + e.getMessage());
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
              + " does NOT verify over the prepare message at height " + height + " round " + round
              + " - the vote does not count");
    }
    return Optional.empty();
  }
}
