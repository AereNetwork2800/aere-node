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
package org.hyperledger.besu.consensus.qbft.core.network;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.CommitMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.PrepareMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.ProposalMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.RoundChangeMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.statemachine.PreparedCertificate;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;
import org.hyperledger.besu.plugin.services.securitymodule.SecurityModuleException;

import java.util.List;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** The Qbft message transmitter. */
public class QbftMessageTransmitter {

  private static final Logger LOG = LoggerFactory.getLogger(QbftMessageTransmitter.class);

  private final MessageFactory messageFactory;
  private final ValidatorMulticaster multicaster;

  /**
   * Instantiates a new Qbft message transmitter.
   *
   * @param messageFactory the message factory
   * @param multicaster the multicaster
   */
  public QbftMessageTransmitter(
      final MessageFactory messageFactory, final ValidatorMulticaster multicaster) {
    this.messageFactory = messageFactory;
    this.multicaster = multicaster;
  }

  /**
   * Multicast proposal.
   *
   * @param roundIdentifier the round identifier
   * @param block the block
   * @param blockAccessList the block access list
   * @param roundChanges the round changes
   * @param prepares the prepares
   */
  public void multicastProposal(
      final ConsensusRoundIdentifier roundIdentifier,
      final QbftBlock block,
      final Optional<BlockAccessList> blockAccessList,
      final List<SignedData<RoundChangePayload>> roundChanges,
      final List<SignedData<PreparePayload>> prepares) {
    multicastProposal(roundIdentifier, block, blockAccessList, roundChanges, prepares,
        Optional.empty());
  }

  /**
   * Multicast proposal carrying the proposer's optional post-quantum seal (AERE PQ, 2026-08-30).
   *
   * <p>THE SEAL MUST BE THE SAME OBJECT the caller embedded in its local copy, and this overload
   * exists because the first network run proved what happens without it: this method RE-CREATES
   * the proposal from scratch, so the local copy carried a seal, the wire copy carried none, and
   * at the enforcement height every peer refused round after round while the proposer's own log
   * said it had emitted. F84 scenario A, 2026-08-30 - the witness went red, exactly its job.
   * The same two-copies trap was closed at PREPARE the day before it could bite; here it bit
   * first, on a testnet, which is where it is allowed to.
   *
   * @param roundIdentifier the round identifier
   * @param block the block
   * @param blockAccessList the block access list
   * @param roundChanges the round changes
   * @param prepares the prepares
   * @param falconSeal the proposer's post-quantum seal, or empty
   */
  public void multicastProposal(
      final ConsensusRoundIdentifier roundIdentifier,
      final QbftBlock block,
      final Optional<BlockAccessList> blockAccessList,
      final List<SignedData<RoundChangePayload>> roundChanges,
      final List<SignedData<PreparePayload>> prepares,
      final Optional<FalconSeal> falconSeal) {
    try {
      final Proposal data =
          falconSeal.isPresent()
              ? messageFactory.createProposal(
                  roundIdentifier, block, blockAccessList, roundChanges, prepares, falconSeal)
              : messageFactory.createProposal(
                  roundIdentifier, block, blockAccessList, roundChanges, prepares);

      final ProposalMessageData message = ProposalMessageData.create(data);

      multicaster.send(message);
    } catch (final SecurityModuleException e) {
      LOG.warn("Failed to generate signature for Proposal (not sent): {} ", e.getMessage());
    }
  }

  /**
   * Multicast prepare.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   */
  public void multicastPrepare(final ConsensusRoundIdentifier roundIdentifier, final Hash digest) {
    multicastPrepare(roundIdentifier, digest, Optional.empty());
  }

  /**
   * Multicast a prepare carrying an OPTIONAL post-quantum seal of this node.
   *
   * <p>The seal arrives ALREADY COMPUTED from the caller, and that is not a convenience: Falcon signatures are
   * randomized, so signing the same message twice yields two different byte strings. If the local
   * copy and the one on the wire each signed their own, the same validator would produce two
   * valid and DIFFERENT for the same round. It is computed once, above, and passed through both.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param falconSeal the seal, or empty
   */
  public void multicastPrepare(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final Optional<FalconSeal> falconSeal) {
    try {
      final Prepare data = messageFactory.createPrepare(roundIdentifier, digest, falconSeal);

      final PrepareMessageData message = PrepareMessageData.create(data);

      multicaster.send(message);
    } catch (final SecurityModuleException e) {
      LOG.warn("Failed to generate signature for Prepare (not sent): {} ", e.getMessage());
    }
  }

  /**
   * Multicast commit.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the commit seal
   */
  public void multicastCommit(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal) {
    multicastCommit(roundIdentifier, digest, commitSeal, Optional.empty());
  }

  /**
   * Multicast commit carrying an optional parallel Falcon-512 seal (AERE hybrid PQC).
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the ECDSA commit seal
   * @param falconSeal the optional parallel post-quantum Falcon seal
   */
  public void multicastCommit(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal,
      final Optional<FalconSeal> falconSeal) {
    multicastCommit(roundIdentifier, digest, commitSeal, falconSeal, java.util.List.of());
  }

  /**
   * Multicast commit carrying a HYBRID post-quantum certificate: the Falcon seal in its own slot
   * plus the other schemes' seals alongside it (AERE HIBRID, 2026-08-25).
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the ECDSA commit seal
   * @param falconSeal the optional parallel Falcon seal
   * @param extraSeals the non-Falcon scheme seals; empty on every node not hybrid-configured
   */
  public void multicastCommit(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal,
      final Optional<FalconSeal> falconSeal,
      final java.util.List<SchemeSeal> extraSeals) {
    try {
      final Commit data =
          messageFactory.createCommit(roundIdentifier, digest, commitSeal, falconSeal, extraSeals);

      final CommitMessageData message = CommitMessageData.create(data);

      multicaster.send(message);
    } catch (final SecurityModuleException e) {
      LOG.warn("Failed to generate signature for Commit (not sent): {} ", e.getMessage());
    }
  }

  /**
   * Multicast round change.
   *
   * @param roundIdentifier the round identifier
   * @param preparedRoundCertificate the prepared round certificate
   */
  public void multicastRoundChange(
      final ConsensusRoundIdentifier roundIdentifier,
      final Optional<PreparedCertificate> preparedRoundCertificate) {
    try {
      final RoundChange data =
          messageFactory.createRoundChange(roundIdentifier, preparedRoundCertificate);

      final RoundChangeMessageData message = RoundChangeMessageData.create(data);

      multicaster.send(message);
    } catch (final SecurityModuleException e) {
      LOG.warn("Failed to generate signature for RoundChange (not sent): {} ", e.getMessage());
    }
  }

  /**
   * Multicast an ALREADY BUILT round change, without re-creating it. AERE PQ (2026-08-31): the
   * height manager signs its round-change ONCE - Falcon signatures are randomised, so re-creating
   * the message here would put a DIFFERENT object on the wire than the one handled locally, the
   * exact defect F84 measured on the PROPOSAL (local copy sealed, wire copy not). The seal-less
   * path keeps using the overload above, call for call as upstream.
   *
   * @param roundChange the round change to send, exactly as built
   */
  public void multicastRoundChange(final RoundChange roundChange) {
    final RoundChangeMessageData message = RoundChangeMessageData.create(roundChange);
    multicaster.send(message);
  }

  /**
   * AERE stage E (b), E09 (written 2026-11-09; AIP-22 10.7 "Wire copies built twice"): multicast an ALREADY BUILT proposal,
   * without re-creating it. From H_e the wire seal is a randomised Falcon-512 signature over E, so WIRE-1 is signed exactly
   * once per emitted message and the bytes sent are the bytes kept: the round sends the object its emitter built (and keeps
   * in RoundState), as {@link #multicastRoundChange(RoundChange)} already does. A rebuild here would sign WIRE-1 a second
   * time (two valid copies of one claim, the signing cost doubled); a rebuild without signing would send a proposal without
   * its wire seal, refused by every node (the F84 shape).
   *
   * @param proposal the proposal to send, exactly as built
   */
  public void multicastProposal(final Proposal proposal) {
    multicaster.send(ProposalMessageData.create(proposal));
  }

  /**
   * AERE stage E (b), E09 (2026-11-09): multicast an ALREADY BUILT prepare. From H_e a Prepare is deterministic (65 zero bytes
   * in its slot, the same PREPARE-1 object), so a rebuild would give the same bytes; it is still sent as built, so the bytes
   * sent are the bytes kept in RoundState by construction, and its PREPARE-1 seal is not verified a second time.
   *
   * @param prepare the prepare to send, exactly as built
   */
  public void multicastPrepare(final Prepare prepare) {
    multicaster.send(PrepareMessageData.create(prepare));
  }

  /**
   * AERE stage E (b), E09 (2026-11-09): multicast an ALREADY BUILT commit (see {@link #multicastProposal(Proposal)}); the same
   * object is the copy in RoundState, the own commit of the decided-head hook and the one its echo re-sends.
   *
   * @param commit the commit to send, exactly as built
   */
  public void multicastCommit(final Commit commit) {
    multicaster.send(CommitMessageData.create(commit));
  }
}
