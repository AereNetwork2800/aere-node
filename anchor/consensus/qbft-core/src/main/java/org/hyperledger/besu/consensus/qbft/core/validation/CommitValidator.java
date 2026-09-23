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
 * found, as section 4(c) requires. The change: an OPTIONAL, height-gated post-quantum enforcement
 * hook (see PqCommitEnforcement). When no enforcement is supplied, behaviour is byte-for-byte the
 * upstream behaviour; the existing constructor keeps that contract for every existing caller.
 */
package org.hyperledger.besu.consensus.qbft.core.validation;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;

import java.util.Collection;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** The Commit validator. */
public class CommitValidator {

  private static final String ERROR_PREFIX = "Invalid Commit Message";

  private static final Logger LOG = LoggerFactory.getLogger(CommitValidator.class);

  private final Collection<Address> validators;
  private final ConsensusRoundIdentifier targetRound;
  private final Hash expectedDigest;
  private final Hash expectedCommitDigest;
  // AERE D-311 (2026-09-02): the message the post-quantum seal must have signed. It is NOT always
  // the committed-seal digest: once the anchor is armed the emitter signs the anchor form (see
  // PqAnchorProducer.commitSealMessage). The upstream-shaped constructors keep the digest, so no
  // existing caller changes behaviour; the production path (MessageValidator) passes the real one.
  private final Hash expectedPqSealMessage;
  // AERE full-PQ: optional height-gated enforcement. Null means "upstream behaviour", which is
  // exactly what the pre-existing constructor supplies, so nothing changes for existing callers.
  private final PqCommitEnforcement pqEnforcement;

  /**
   * Instantiates a new Commit validator, self-wiring the AERE post-quantum enforcement from the
   * system configuration.
   *
   * <p>With {@code aere.pq.commitPq.forkBlock} absent -- every fleet node today, and every test
   * JVM -- this is byte-for-byte the upstream behaviour. With it set, commits at or above that
   * height only count with a valid post-quantum seal of their own author. A present but broken
   * value refuses loudly here rather than silently disarming.
   *
   * @param validators the validators
   * @param targetRound the target round
   * @param expectedDigest the expected digest
   * @param expectedCommitDigest the expected commit digest
   */
  public CommitValidator(
      final Collection<Address> validators,
      final ConsensusRoundIdentifier targetRound,
      final Hash expectedDigest,
      final Hash expectedCommitDigest) {
    this(
        validators,
        targetRound,
        expectedDigest,
        expectedCommitDigest,
        expectedCommitDigest,
        PqCommitEnforcement.fromSystemConfig());
  }

  /**
   * AERE D-311: the production constructor. Self-wires enforcement from the system configuration
   * and takes the exact message the PQ seal signs at this height, computed by the caller with
   * {@code PqAnchorProducer.commitSealMessage}, the same helper the emitter uses.
   *
   * @param validators the validators
   * @param targetRound the target round
   * @param expectedDigest the expected digest
   * @param expectedCommitDigest the expected commit digest (ECDSA committed seal)
   * @param expectedPqSealMessage the message the post-quantum seal must have signed
   */
  public CommitValidator(
      final Collection<Address> validators,
      final ConsensusRoundIdentifier targetRound,
      final Hash expectedDigest,
      final Hash expectedCommitDigest,
      final Hash expectedPqSealMessage) {
    this(
        validators,
        targetRound,
        expectedDigest,
        expectedCommitDigest,
        expectedPqSealMessage,
        PqCommitEnforcement.fromSystemConfig());
  }

  /**
   * Instantiates a new Commit validator with optional post-quantum enforcement.
   *
   * <p>AERE full-PQ: when {@code pqEnforcement} is non-null and armed at this round's height, a
   * Commit only validates if it carries a post-quantum seal whose index is bound to the message
   * author and whose signature verifies over the commit digest. A vote without valid PQ does not
   * count toward quorum.
   *
   * @param validators the validators
   * @param targetRound the target round
   * @param expectedDigest the expected digest
   * @param expectedCommitDigest the expected commit digest
   * @param pqEnforcement the height-gated enforcement, or null for upstream behaviour
   */
  public CommitValidator(
      final Collection<Address> validators,
      final ConsensusRoundIdentifier targetRound,
      final Hash expectedDigest,
      final Hash expectedCommitDigest,
      final PqCommitEnforcement pqEnforcement) {
    this(validators, targetRound, expectedDigest, expectedCommitDigest, expectedCommitDigest, pqEnforcement);
  }

  /** AERE D-311: the message the post-quantum seal must have signed; for the plumbing proof only. */
  @com.google.common.annotations.VisibleForTesting
  Hash expectedPqSealMessageForTesting() {
    return expectedPqSealMessage;
  }

  /**
   * AERE D-311: the fully explicit constructor (tests and the production constructor above).
   *
   * @param validators the validators
   * @param targetRound the target round
   * @param expectedDigest the expected digest
   * @param expectedCommitDigest the expected commit digest (ECDSA committed seal)
   * @param expectedPqSealMessage the message the post-quantum seal must have signed
   * @param pqEnforcement the enforcement, or null for upstream behaviour
   */
  public CommitValidator(
      final Collection<Address> validators,
      final ConsensusRoundIdentifier targetRound,
      final Hash expectedDigest,
      final Hash expectedCommitDigest,
      final Hash expectedPqSealMessage,
      final PqCommitEnforcement pqEnforcement) {
    this.validators = validators;
    this.targetRound = targetRound;
    this.expectedDigest = expectedDigest;
    this.expectedCommitDigest = expectedCommitDigest;
    this.expectedPqSealMessage = expectedPqSealMessage;
    this.pqEnforcement = pqEnforcement;
  }

  /**
   * Validate.
   *
   * @param msg the msg
   * @return the boolean
   */
  public boolean validate(final Commit msg) {
    return validate(msg.getSignedPayload());
  }

  /**
   * Validate.
   *
   * @param signedPayload the signed payload
   * @return the boolean
   */
  public boolean validate(final SignedData<CommitPayload> signedPayload) {
    if (!validators.contains(signedPayload.getAuthor())) {
      LOG.info("{}: did not originate from a recognized validator.", ERROR_PREFIX);
      return false;
    }

    final CommitPayload payload = signedPayload.getPayload();

    if (!payload.getRoundIdentifier().equals(targetRound)) {
      LOG.info(
          "{}: did not target expected round {} was {}",
          ERROR_PREFIX,
          targetRound,
          payload.getRoundIdentifier());
      return false;
    }

    if (!payload.getDigest().equals(expectedDigest)) {
      LOG.info(
          "{}: did not contain expected digest {} was {}",
          ERROR_PREFIX,
          expectedDigest,
          payload.getDigest());
      return false;
    }

    final Address commitSealCreator =
        AerePqIdentity.author(
            Util.signatureToAddress(payload.getCommitSeal(), expectedCommitDigest),
            targetRound.getSequenceNumber());

    if (!commitSealCreator.equals(signedPayload.getAuthor())) {
      LOG.info(
          "{}: Seal was not created by the message transmitter {} was {}",
          ERROR_PREFIX,
          commitSealCreator,
          signedPayload.getAuthor());
      return false;
    }

    // AERE full-PQ: above the arming height a commit vote only counts with a valid post-quantum
    // seal bound to this very author. Below it (or with no enforcement supplied) nothing changes.
    if (pqEnforcement != null) {
      final Optional<String> refusal =
          pqEnforcement.refusal(
              targetRound.getSequenceNumber(),
              signedPayload.getAuthor(),
              expectedPqSealMessage,
              payload.getFalconSeal(),
              payload.getExtraSeals());
      if (refusal.isPresent()) {
        LOG.info("{}: {}", ERROR_PREFIX, refusal.get());
        return false;
      }
    }

    return true;
  }
}
