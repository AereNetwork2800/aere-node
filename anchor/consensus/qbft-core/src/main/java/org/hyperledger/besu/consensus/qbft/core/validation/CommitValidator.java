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
 * AERE D-412 (2026-09-29, regula D pasul 1): the body of validate() moved, unchanged in order
 * and in its refusal texts, into AereVoteCounts.refusal, parametrized on (height, round, digest),
 * so the decision-evidence collector counts a Commit with this very predicate, not a copy.
 */
package org.hyperledger.besu.consensus.qbft.core.validation;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.Collection;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** The Commit validator. */
public class CommitValidator {

  private static final String ERROR_PREFIX = "Invalid Commit Message";

  private static final Logger LOG = LoggerFactory.getLogger(CommitValidator.class);

  private final Collection<Address> validators;
  // AERE D-311 (2026-09-02): the target carries the message the post-quantum seal must have
  // signed. It is NOT always the committed-seal digest: once the anchor is armed the emitter signs
  // the anchor form (see PqAnchorProducer.commitSealMessage). The upstream-shaped constructors keep
  // the digest, so no existing caller changes behaviour; the production path (MessageValidator)
  // passes the real one. AERE D-412: round and digests live in one AereVoteCounts.Target.
  private final AereVoteCounts.Target target;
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
  Optional<Hash> expectedPqSealMessageForTesting() {
    return target.pqSealMessage();
  }

  /**
   * AERE 1(b) (2026-10-01, decision H9): THE PRODUCTION CONSTRUCTOR. The validator judges against the
   * very target object the emitter signs from ({@code AereVoteCounts.Target.of}): round, digest,
   * commit digest and the round-bound PQ message, in one object, so the two can never be computed in
   * two ways. The constructors with explicit hashes remain for the probes inherited from upstream;
   * a gate demands zero production callers of them.
   *
   * @param validators the validators
   * @param target the target, from {@code AereVoteCounts.Target.of} or {@code atRound}
   * @param pqEnforcement the height-gated enforcement, or null for upstream behaviour
   */
  public CommitValidator(
      final Collection<Address> validators,
      final AereVoteCounts.Target target,
      final PqCommitEnforcement pqEnforcement) {
    this.validators = validators;
    this.target = java.util.Objects.requireNonNull(target, "target");
    this.pqEnforcement = pqEnforcement;
  }

  /**
   * AERE D-412 (2026-09-30): the whole target this validator was handed (round, digest, commit
   * digest, PQ seal message), so a proof can compare the production wiring with the emitter's own
   * expressions instead of with the function that computed it.
   *
   * @return the target
   */
  @com.google.common.annotations.VisibleForTesting
  AereVoteCounts.Target targetForTesting() {
    return target;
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
    this.target =
        AereVoteCounts.Target.explicit(
            targetRound, expectedDigest, expectedCommitDigest, expectedPqSealMessage);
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
    // AERE D-412: the one shared predicate (AereVoteCounts), same checks, same order, same texts.
    final Optional<String> refusal =
        AereVoteCounts.refusal(signedPayload, validators, target, pqEnforcement);
    if (refusal.isPresent()) {
      LOG.info("{}: {}", ERROR_PREFIX, refusal.get());
      return false;
    }
    return true;
  }
}
