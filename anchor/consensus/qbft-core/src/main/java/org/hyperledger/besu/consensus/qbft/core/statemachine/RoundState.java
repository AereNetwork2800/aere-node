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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidator;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The Round state holds all the messages for a given round and tracks whether quorum has been
 * reached for the round to be prepared or committed.
 */
public class RoundState {
  private static final Logger LOG = LoggerFactory.getLogger(RoundState.class);

  private final ConsensusRoundIdentifier roundIdentifier;
  private final MessageValidator validator;
  private final long quorum;

  private Optional<Proposal> proposalMessage = Optional.empty();

  // Must track the actual Prepare message, not just the sender, as these may need to be reused
  // to send out in a PrepareCertificate.
  private final Map<Address, Prepare> prepareMessages = new LinkedHashMap<>();
  private final Map<Address, Commit> commitMessages = new LinkedHashMap<>();
  // AERE D-454 (2026-09-30): from H_fin a Commit heard before the proposal waits here, keyed by its bytes, within a quota
  // per (claimed author, envelope class); it takes its author's slot in commitMessages only once it validates.
  private final AereD454PendingCommits aereD454Pending = new AereD454PendingCommits();

  private boolean prepared = false;
  private boolean committed = false;

  /**
   * Instantiates a new Round state.
   *
   * @param roundIdentifier the round identifier
   * @param quorum the quorum
   * @param validator the validator
   */
  public RoundState(
      final ConsensusRoundIdentifier roundIdentifier,
      final int quorum,
      final MessageValidator validator) {
    this.roundIdentifier = roundIdentifier;
    this.quorum = quorum;
    this.validator = validator;
  }

  /**
   * Gets round identifier.
   *
   * @return the round identifier
   */
  public ConsensusRoundIdentifier getRoundIdentifier() {
    return roundIdentifier;
  }

  /**
   * Gets the message validator.
   *
   * @return the message validator
   */
  public MessageValidator getValidator() {
    return validator;
  }

  /**
   * Sets proposed block.
   *
   * @param msg the Proposal payload msg
   * @return the proposed block
   */
  public boolean setProposedBlock(final Proposal msg) {

    if (proposalMessage.isEmpty()) {
      if (validator.validateProposal(msg)) {
        proposalMessage = Optional.of(msg);
        prepareMessages.entrySet().removeIf(e -> !validator.validatePrepare(e.getValue()));
        commitMessages.entrySet().removeIf(e -> !validator.validateCommit(e.getValue()));
        // AERE D-454: the commits kept aside before the proposal (from H_fin) are judged now, SELF-enveloped first; each
        // takes its author's slot only if it validates. Below H_fin nothing is kept aside, so this calls nothing.
        aereD454Pending.release(validator::validateCommit, commitMessages);
        updateState();
        return true;
      }
    }

    return false;
  }

  /**
   * Add prepare message.
   *
   * @param msg the msg
   */
  public void addPrepareMessage(final Prepare msg) {
    if (proposalMessage.isEmpty() || validator.validatePrepare(msg)) {
      prepareMessages.putIfAbsent(msg.getAuthor(), msg);
      LOG.trace("Round state added prepare message prepare={}", msg);
    }
    updateState();
  }

  /**
   * Add commit message.
   *
   * @param msg the msg
   */
  public void addCommitMessage(final Commit msg) {
    // AERE D-454 (2026-09-30): from H_fin (AIP-22 stage 4) the author of a Commit is read from its seal index WITHOUT the
    // Falcon check, so a copy of A's commit seal in anyone's envelope is "A's". Before the proposal it took A's slot here, A's
    // own message was dropped by putIfAbsent, and the copy was removed at the proposal: A's vote was lost for as long as
    // gossip deduplication keeps A's message from coming back. From H_fin a slot is taken only after validation. Below H_fin
    // this method is exactly the upstream one.
    if (AereD454PendingCommits.governs(roundIdentifier.getSequenceNumber())) {
      if (proposalMessage.isEmpty()) {
        aereD454Pending.hold(msg);
      } else if (!commitMessages.containsKey(msg.getAuthor()) && validator.validateCommit(msg)) {
        commitMessages.putIfAbsent(msg.getAuthor(), msg);
        LOG.trace("Round state added commit message commit={}", msg);
      }
      updateState();
      return;
    }
    if (proposalMessage.isEmpty() || validator.validateCommit(msg)) {
      commitMessages.putIfAbsent(msg.getAuthor(), msg);
      LOG.trace("Round state added commit message commit={}", msg);
    }

    updateState();
  }

  private void updateState() {
    prepared = (prepareMessages.size() >= quorum) && proposalMessage.isPresent();
    committed = (commitMessages.size() >= quorum) && proposalMessage.isPresent();
    LOG.trace(
        "Round state updated prepared={} committed={} preparedQuorum={}/{} committedQuorum={}/{}",
        prepared,
        committed,
        prepareMessages.size(),
        quorum,
        commitMessages.size(),
        quorum);
  }

  /**
   * Gets proposed block.
   *
   * @return the proposed block
   */
  public Optional<QbftBlock> getProposedBlock() {
    return proposalMessage.map(p -> p.getSignedPayload().getPayload().getProposedBlock());
  }

  /**
   * AIP-22 stage 5: the post-quantum seal of the accepted proposal, which becomes element 6 of the
   * sealed header from H_hdr (every node writes the same one, the proposer's).
   *
   * @return the proposal's seal, or empty
   */
  public Optional<FalconSeal> getProposalFalconSeal() {
    return proposalMessage.flatMap(p -> p.getSignedPayload().getPayload().getFalconSeal());
  }

  /**
   * Gets proposed block access list.
   *
   * @return the block access list
   */
  public Optional<BlockAccessList> getProposedBlockAccessList() {
    return proposalMessage.flatMap(Proposal::getBlockAccessList);
  }

  /**
   * Is prepared.
   *
   * @return the boolean
   */
  public boolean isPrepared() {
    return prepared;
  }

  /**
   * Is committed.
   *
   * @return the boolean
   */
  public boolean isCommitted() {
    return committed;
  }

  /**
   * Gets commit seals.
   *
   * @return the commit seals
   */
  public Collection<SECPSignature> getCommitSeals() {
    return commitMessages.values().stream()
        .map(cp -> cp.getSignedPayload().getPayload().getCommitSeal())
        .collect(Collectors.toList());
  }

  /**
   * AERE D-412, project 2(c): the commit messages this round counted, signed and whole, in the order
   * they were added (one per author). The journal of decisions keeps exactly these, so that at a
   * restart the decision is judged again by the same predicate that judged them live.
   *
   * @return the counted commit messages (a copy)
   */
  public List<Commit> getCommitMessages() {
    return List.copyOf(commitMessages.values());
  }

  /**
   * Gets the parallel post-quantum Falcon seals gossiped on the collected commit messages (AERE
   * hybrid PQC). Only commits that carried a Falcon seal contribute; the result is the raw set of
   * gossiped seals, to be verified and de-duplicated by the block creator / header validation rule
   * when the quorum certificate is assembled and checked.
   *
   * @return the gossiped Falcon seals (possibly empty, never null)
   */
  /**
   * AERE ANCHOR V2: the extra (non-Falcon) scheme seals gossiped on the collected commit messages,
   * raw and unverified, for the seal cache and the v2 certificate producer.
   *
   * @return the gossiped scheme seals (possibly empty, never null)
   */
  public java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> getExtraSeals() {
    return commitMessages.values().stream()
        .flatMap(cp -> cp.getSignedPayload().getPayload().getExtraSeals().stream())
        .collect(Collectors.toList());
  }

  public Collection<FalconSeal> getFalconSeals() {
    return commitMessages.values().stream()
        .map(cp -> cp.getSignedPayload().getPayload().getFalconSeal())
        .filter(Objects::nonNull)
        .filter(Optional::isPresent)
        .map(Optional::get)
        .collect(Collectors.toList());
  }

  /**
   * Construct prepared certificate.
   *
   * @return the optional prepared certificate
   */
  public Optional<PreparedCertificate> constructPreparedCertificate() {
    if (isPrepared()) {
      return Optional.of(
          new PreparedCertificate(
              proposalMessage.get().getSignedPayload().getPayload().getProposedBlock(),
              prepareMessages.values().stream()
                  .map(Prepare::getSignedPayload)
                  .collect(Collectors.toList()),
              roundIdentifier.getRoundNumber(),
              proposalMessage.get().getBlockAccessList()));
    }
    return Optional.empty();
  }
}
