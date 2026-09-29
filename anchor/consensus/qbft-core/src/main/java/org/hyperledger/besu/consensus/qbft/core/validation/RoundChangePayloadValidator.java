/*
 * Copyright ConsenSys AG.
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

import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.datatypes.Address;

import java.util.Collection;
import java.util.Optional;

import com.google.common.annotations.VisibleForTesting;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Note: This does not validate that the received payload is for a future round, only that it was
 * signed by a known validator, and is for the current chain height. Future-round check must be
 * performed elsewhere (eg. the BlockHeightManager)
 *
 * <p>AERE (2026-08-31): an OPTIONAL post-quantum enforcement hook, gated on height (see {@link
 * PqRoundChangeEnforcement}). When no enforcement is supplied, behaviour is byte for byte the
 * upstream one - and that is the configuration of every node today. Same pattern as the PREPARE,
 * commit and PROPOSAL validators, deliberately: a second rendering of the same idea, written
 * differently, diverges eventually.
 *
 * <p>The 2-argument constructor - the one production code calls, from both {@code
 * MessageValidatorFactory} and {@code ProposalValidator} (the justification path) - wires the
 * enforcement itself from the system configuration. That self-wiring is the security property: an
 * enforcement that had to be passed in explicitly could be dropped by any refactor without a
 * single test failing. It also means round-changes are judged in BOTH places they arrive:
 * standalone, and inside a proposal's round-change certificate.
 */
public class RoundChangePayloadValidator {

  private static final String ERROR_PREFIX = "Invalid RoundChange Payload";
  private static final Logger LOG = LoggerFactory.getLogger(RoundChangePayloadValidator.class);

  /** maximum allowed round (AERE D-434: ported from upstream 118f8b1920, GHSA-23rh-rrqg-wq82) */
  public static final int MAX_ALLOWED_ROUND = 1000;

  private final Collection<Address> validators;
  private final long chainHeight;
  private final PqRoundChangeEnforcement pqEnforcement;

  /**
   * Instantiates a new Round change payload validator, with the post-quantum enforcement wired
   * from the system configuration. This is the constructor production code calls.
   *
   * @param validators the validators
   * @param chainHeight the chain height
   */
  public RoundChangePayloadValidator(final Collection<Address> validators, final long chainHeight) {
    this(validators, chainHeight, PqRoundChangeEnforcement.fromSystemConfig());
  }

  /**
   * Instantiates a new Round change payload validator with an explicit post-quantum enforcement.
   * Test seam; production goes through the 2-argument constructor above.
   *
   * @param validators the validators
   * @param chainHeight the chain height
   * @param pqEnforcement the post-quantum enforcement, or null for upstream behaviour
   */
  @VisibleForTesting
  public RoundChangePayloadValidator(
      final Collection<Address> validators,
      final long chainHeight,
      final PqRoundChangeEnforcement pqEnforcement) {
    this.validators = validators;
    this.chainHeight = chainHeight;
    this.pqEnforcement = pqEnforcement;
  }

  /**
   * Validate.
   *
   * @param signedPayload the signed payload
   * @return the boolean
   */
  public boolean validate(final SignedData<RoundChangePayload> signedPayload) {

    if (!validators.contains(signedPayload.getAuthor())) {
      LOG.info("{}: did not originate from a recognized validator.", ERROR_PREFIX);
      return false;
    }

    final RoundChangePayload payload = signedPayload.getPayload();

    if (payload.getRoundIdentifier().getSequenceNumber() != chainHeight) {
      LOG.info("{}: did not target expected height", ERROR_PREFIX);
      return false;
    }

    final int targetRound = payload.getRoundIdentifier().getRoundNumber();
    if (targetRound <= 0 || targetRound > MAX_ALLOWED_ROUND) {
      LOG.info("{}: target round number out of range [1, {}]", ERROR_PREFIX, MAX_ALLOWED_ROUND);
      return false;
    }

    if (payload.getPreparedRoundMetadata().isPresent()) {
      final PreparedRoundMetadata metadata = payload.getPreparedRoundMetadata().get();
      if (metadata.getPreparedRound() >= targetRound) {
        LOG.info("{}: prepared metadata is from a round ahead of target round", ERROR_PREFIX);
        return false;
      }

      if (metadata.getPreparedRound() < 0) {
        LOG.info("{}: prepared metadata is from a negative round number", ERROR_PREFIX);
        return false;
      }
    }

    // AERE full-PQ: from the armed height, a round-change is not accepted without a valid
    // post-quantum seal from its OWN author. Below the height, and on every node without the
    // property, this is a null check and nothing more - the upstream path, call for call.
    if (pqEnforcement != null) {
      final Optional<String> refusal =
          pqEnforcement.refusal(
              payload.getRoundIdentifier().getSequenceNumber(),
              targetRound,
              signedPayload.getAuthor(),
              payload.getPreparedRoundMetadata(),
              payload.getFalconSeal());
      if (refusal.isPresent()) {
        LOG.info("{}: {}", ERROR_PREFIX, refusal.get());
        return false;
      }
    }

    return true;
  }
}
