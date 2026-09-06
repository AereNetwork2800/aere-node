/*
 * Copyright 2020 ConsenSys AG.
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

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.Collection;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The Prepare validator.
 *
 * <p>AERE (2026-08-29), step 4 of PREPARE-SI-ROUNDCHANGE-SUB-PQ-PROIECTARE-2026-08-28: an OPTIONAL
 * post-quantum enforcement hook, gated on height (see {@link PqPrepareEnforcement}). When no
 * enforcement is supplied, behaviour is byte for byte the upstream one - and that is the
 * configuration of every node today. Same pattern as {@link CommitValidator}, deliberately: a
 * second rendering of the same idea, written differently, diverges eventually.
 */
public class PrepareValidator {

  private static final String ERROR_PREFIX = "Invalid Prepare Message";

  private static final Logger LOG = LoggerFactory.getLogger(PrepareValidator.class);

  private final Collection<Address> validators;
  private final ConsensusRoundIdentifier targetRound;
  private final Hash expectedDigest;
  // AERE full-PQ: optional enforcement, gated on height. Null means upstream behaviour, which is
  // exactly what runs on every node today.
  private final PqPrepareEnforcement pqEnforcement;

  /**
   * Instantiates a new Prepare validator, self-wiring the AERE post-quantum enforcement from the
   * system configuration. Without the arming property the hook is null and nothing changes.
   *
   * @param validators the validators
   * @param targetRound the target round
   * @param expectedDigest the expected digest
   */
  public PrepareValidator(
      final Collection<Address> validators,
      final ConsensusRoundIdentifier targetRound,
      final Hash expectedDigest) {
    this(validators, targetRound, expectedDigest, PqPrepareEnforcement.fromSystemConfig());
  }

  /**
   * Instantiates a new Prepare validator with optional post-quantum enforcement.
   *
   * @param validators the validators
   * @param targetRound the target round
   * @param expectedDigest the expected digest
   * @param pqEnforcement the height-gated enforcement, or null for upstream behaviour
   */
  public PrepareValidator(
      final Collection<Address> validators,
      final ConsensusRoundIdentifier targetRound,
      final Hash expectedDigest,
      final PqPrepareEnforcement pqEnforcement) {
    this.validators = validators;
    this.targetRound = targetRound;
    this.expectedDigest = expectedDigest;
    this.pqEnforcement = pqEnforcement;
  }

  /**
   * Validate.
   *
   * @param msg the msg
   * @return the boolean
   */
  public boolean validate(final Prepare msg) {
    return validate(msg.getSignedPayload());
  }

  /**
   * Validate.
   *
   * @param signedPayload the signed payload
   * @return the boolean
   */
  public boolean validate(final SignedData<PreparePayload> signedPayload) {
    if (!validators.contains(signedPayload.getAuthor())) {
      LOG.info("{}: did not originate from a recognized validator.", ERROR_PREFIX);
      return false;
    }

    final PreparePayload payload = signedPayload.getPayload();

    if (!payload.getRoundIdentifier().equals(targetRound)) {
      LOG.info("{}: did not target expected round/height", ERROR_PREFIX);
      return false;
    }

    if (!payload.getDigest().equals(expectedDigest)) {
      LOG.info("{}: did not contain expected digest", ERROR_PREFIX);
      return false;
    }

    // AERE full-PQ: from the armed height on, a PREPARE counts only with a valid post-quantum seal
    // bound to THIS very author. Below it, or with no enforcement supplied, nothing changes.
    if (pqEnforcement != null) {
      final Optional<String> refusal =
          pqEnforcement.refusal(
              targetRound.getSequenceNumber(),
              targetRound.getRoundNumber(),
              signedPayload.getAuthor(),
              expectedDigest,
              payload.getFalconSeal());
      if (refusal.isPresent()) {
        LOG.info("{}: {}", ERROR_PREFIX, refusal.get());
        return false;
      }
    }

    return true;
  }
}
