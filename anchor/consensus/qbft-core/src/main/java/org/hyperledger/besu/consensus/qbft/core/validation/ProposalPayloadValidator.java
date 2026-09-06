/*
 * Copyright contributors to Hyperledger Besu.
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
package org.hyperledger.besu.consensus.qbft.core.validation;

import static com.google.common.base.Preconditions.checkState;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.payload.ProposalPayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockValidator;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;

import java.util.Optional;

import com.google.common.annotations.VisibleForTesting;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The Proposal payload validator.
 *
 * <p>AERE (2026-08-30): an OPTIONAL post-quantum enforcement hook, gated on height (see {@link
 * PqProposalEnforcement}). When no enforcement is supplied, behaviour is byte for byte the upstream
 * one - and that is the configuration of every node today. Same pattern as the PREPARE and commit
 * validators, deliberately: a second rendering of the same idea, written differently, diverges
 * eventually.
 *
 * <p>The 3-argument constructor - the one production code calls - wires the enforcement itself
 * from the system configuration, exactly as {@link PrepareValidator} does. That self-wiring is the
 * security property: an enforcement that had to be passed in explicitly could be dropped by any
 * refactor without a single test failing.
 */
public class ProposalPayloadValidator {

  private static final String ERROR_PREFIX = "Invalid Proposal Payload";

  private static final Logger LOG = LoggerFactory.getLogger(ProposalPayloadValidator.class);
  private final Address expectedProposer;
  private final ConsensusRoundIdentifier targetRound;
  private final QbftBlockValidator blockValidator;
  private final PqProposalEnforcement pqEnforcement;

  /**
   * Instantiates a new Proposal payload validator, with the post-quantum enforcement wired from
   * the system configuration. This is the constructor production code calls.
   *
   * @param expectedProposer the expected proposer
   * @param targetRound the target round
   * @param blockValidator the block validator
   */
  @VisibleForTesting
  public ProposalPayloadValidator(
      final Address expectedProposer,
      final ConsensusRoundIdentifier targetRound,
      final QbftBlockValidator blockValidator) {
    this(expectedProposer, targetRound, blockValidator, PqProposalEnforcement.fromSystemConfig());
  }

  /**
   * Instantiates a new Proposal payload validator with an explicit post-quantum enforcement. Test
   * seam; production goes through the 3-argument constructor above.
   *
   * @param expectedProposer the expected proposer
   * @param targetRound the target round
   * @param blockValidator the block validator
   * @param pqEnforcement the post-quantum enforcement, or null for upstream behaviour
   */
  @VisibleForTesting
  public ProposalPayloadValidator(
      final Address expectedProposer,
      final ConsensusRoundIdentifier targetRound,
      final QbftBlockValidator blockValidator,
      final PqProposalEnforcement pqEnforcement) {
    this.expectedProposer = expectedProposer;
    this.targetRound = targetRound;
    this.blockValidator = blockValidator;
    this.pqEnforcement = pqEnforcement;
  }

  /**
   * Validate.
   *
   * @param signedPayload the signed Proposal payload
   * @return the boolean
   */
  public boolean validate(final SignedData<ProposalPayload> signedPayload) {
    return validate(signedPayload, true);
  }

  /**
   * Validate without block validation.
   *
   * @param signedPayload the signed Proposal payload
   * @return the boolean
   */
  public boolean validateWithoutBlockValidation(final SignedData<ProposalPayload> signedPayload) {
    return validate(signedPayload, false);
  }

  /**
   * Validate with optional block validation.
   *
   * @param signedPayload the signed Proposal payload
   * @param validateBlock whether to validate the block
   * @return the boolean
   */
  private boolean validate(
      final SignedData<ProposalPayload> signedPayload, final boolean validateBlock) {

    if (!signedPayload.getAuthor().equals(expectedProposer)) {
      LOG.info("{}: proposal created by non-proposer", ERROR_PREFIX);
      return false;
    }

    final ProposalPayload payload = signedPayload.getPayload();

    if (!payload.getRoundIdentifier().equals(targetRound)) {
      LOG.info("{}: proposal is not for expected round", ERROR_PREFIX);
      return false;
    }

    final QbftBlock block = payload.getProposedBlock();
    if (validateBlock && !validateBlock(block, payload.getBlockAccessList())) {
      return false;
    }

    if (block.getHeader().getNumber() != payload.getRoundIdentifier().getSequenceNumber()) {
      LOG.info("{}: block number does not match sequence number", ERROR_PREFIX);
      return false;
    }

    // AERE full-PQ: from the armed height, a proposal is not accepted without a valid post-quantum
    // seal from its OWN proposer. Below the height, and on every node without the property, this
    // is a null check and nothing more - the upstream path, call for call.
    if (pqEnforcement != null) {
      final Optional<String> refusal =
          pqEnforcement.refusal(
              payload.getRoundIdentifier().getSequenceNumber(),
              payload.getRoundIdentifier().getRoundNumber(),
              signedPayload.getAuthor(),
              block.getHash(),
              payload.getFalconSeal());
      if (refusal.isPresent()) {
        LOG.info("{}: {}", ERROR_PREFIX, refusal.get());
        return false;
      }
    }

    return true;
  }

  private boolean validateBlock(
      final QbftBlock block, final Optional<BlockAccessList> blockAccessList) {
    checkState(blockValidator != null, "block validation not possible, no block validator.");

    final var validationResult = blockValidator.validateBlock(block, blockAccessList);

    if (!validationResult.success()) {
      LOG.info(
          "{}: block did not pass validation. Reason {}",
          ERROR_PREFIX,
          validationResult.errorMessage());
      return false;
    }

    return true;
  }
}
