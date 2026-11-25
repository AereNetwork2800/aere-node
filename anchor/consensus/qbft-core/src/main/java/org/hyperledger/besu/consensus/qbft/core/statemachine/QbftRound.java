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

import static java.util.Collections.emptyList;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqHeaderSeal;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorNotReadyException;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.RoundTimer;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.network.QbftMessageTransmitter;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory.StageEMessage;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCreator;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCreator.BlockCreationResult;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockImporter;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMinedBlockObserver;
import org.hyperledger.besu.consensus.qbft.core.types.QbftProtocolSchedule;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;
import org.hyperledger.besu.plugin.services.securitymodule.SecurityModuleException;
import org.hyperledger.besu.util.Subscribers;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** The Qbft round. */
public class QbftRound {

  private static final Logger LOG = LoggerFactory.getLogger(QbftRound.class);

  private final Subscribers<QbftMinedBlockObserver> observers;

  /** The Round state. */
  protected final RoundState roundState;

  /** The Block creator. */
  protected final QbftBlockCreator blockCreator;

  /** The Protocol context. */
  protected final QbftBlockInterface blockInterface;

  /** The Protocol schedule. */
  protected final QbftProtocolSchedule protocolSchedule;

  private final NodeKey nodeKey;
  private final Address localAddress;
  private final MessageFactory messageFactory; // used only to create stored local msgs
  private final QbftMessageTransmitter transmitter;

  private final QbftBlockHeader parentHeader;

  // AERE hybrid PQC: guards against re-importing once a block has been successfully imported this
  // round, while still allowing a retry if an earlier import attempt was rejected (e.g. a post-fork
  // Falcon quorum certificate that was not yet complete when the first attempt ran).
  private boolean blockImported = false;

  // AERE ANCHOR V2: the ROUND-INDEPENDENT on-chain hash of the block this round is deciding.
  //
  // Why it is not simply block.getHash(): a proposal block is built with the COMMITTED-SEAL header
  // functions, so its hash includes the round number and differs between rounds for one and the
  // same block. The certificate carried by the NEXT block is looked up, and its message M is built,
  // from the parent's on-chain hash, which excludes both the commit seals and the round. Keying the
  // seal cache on anything round dependent would silently produce empty certificates at every round
  // change. Replacing the round with 0 in the committed-seal encoding yields byte-for-byte the
  // on-chain pre-image, so this is the same hash the parent header will carry once imported.
  private Hash pqOnchainHash;

  // AERE D-337 (2026-09-28): the post-quantum seals of THIS node's Commit in this round, signed ONCE.
  //
  // Two paths emit this node's Commit: accepting the proposal (the local copy, and the wire copy in
  // the rare case the node is already prepared) and becoming prepared later (the wire copy, the
  // usual case). Each used to sign on its own, so at the parent of an anchor every Besu validator
  // made two SLH-DSA signatures back to back on the consensus thread, the first before its Prepare
  // and the second between "prepared" and its Commit. Measured on 2800 (2026-09-28, import times in
  // ms measured at a reading node of the network): the anchor-parent slot 1,036 ms against
  // 599 for the other slots. The message is fixed by (block, commit hash), both fixed for the round
  // once the proposal is accepted, so the second signing could only produce another valid seal over
  // the same bytes. It now reuses the first, and the local and wire Commits carry the same seals
  // (Falcon is randomised: before this, they carried two different valid Falcon seals).
  //
  // What is NOT reused: an attempt that produced no Falcon seal, or no extras where extras apply.
  // Those are retried exactly as before, so a node whose first attempt failed keeps its second chance.
  private Hash pqSealedCommitHash;
  private Optional<FalconSeal> pqSealedFalcon = Optional.empty();

  // AERE 1(b), AERE-R1B-OWNTARGET (decision H9): THE ONE TARGET of this node's own vote in this round. The ECDSA
  // commit seal signs its commitDigest, the post-quantum seals sign its pqSealMessage (M_r of THIS round from
  // H_r - 1), and the verifier judges every Commit against the same object (MessageValidator through
  // AereVoteCounts.Target.of), so the emitter and the verifier cannot compute the message in two ways. Memoised
  // per round on the block it was computed for.
  private org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts.Target pqOwnTarget;
  private Hash pqOwnTargetBlock;

  // AERE 1(b), H8: whether this node's Commit of this round has been SENT. From H_r - 1 the node's own seal enters
  // the seal store only then: a node that merely accepted the proposal (and never got prepared) holds a seal it
  // never gave, and counting it would let the store reach Q for a round that never had Q Commits (judgement 1,
  // C1). Below H_r the store is the one of before (the own seal enters at acceptance), call by call.
  private boolean pqOwnCommitSent = false;
  // AERE 1(b): this node's Commit of this round, created at acceptance; from H_r - 1 handed to the decided-head
  // evidence only once sent (H8)
  private Commit pqLocalCommit;
  private java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> pqSealedExtras =
      java.util.List.of();

  /**
   * Instantiates a new Qbft round.
   *
   * @param roundState the round state
   * @param blockCreator the block creator
   * @param blockInterface the block interface
   * @param protocolSchedule the protocol schedule
   * @param observers the observers
   * @param nodeKey the node key
   * @param localAddress the local address
   * @param messageFactory the message factory
   * @param transmitter the transmitter
   * @param roundTimer the round timer
   * @param parentHeader the parent header
   */
  public QbftRound(
      final RoundState roundState,
      final QbftBlockCreator blockCreator,
      final QbftBlockInterface blockInterface,
      final QbftProtocolSchedule protocolSchedule,
      final Subscribers<QbftMinedBlockObserver> observers,
      final NodeKey nodeKey,
      final Address localAddress,
      final MessageFactory messageFactory,
      final QbftMessageTransmitter transmitter,
      final RoundTimer roundTimer,
      final QbftBlockHeader parentHeader) {
    this.roundState = roundState;
    this.blockCreator = blockCreator;
    this.blockInterface = blockInterface;
    this.protocolSchedule = protocolSchedule;
    this.observers = observers;
    this.nodeKey = nodeKey;
    this.localAddress = localAddress;
    this.messageFactory = messageFactory;
    this.transmitter = transmitter;
    this.parentHeader = parentHeader;
    roundTimer.startTimer(getRoundIdentifier());
  }

  /**
   * Gets round identifier.
   *
   * @return the round identifier
   */
  public ConsensusRoundIdentifier getRoundIdentifier() {
    return roundState.getRoundIdentifier();
  }

  /**
   * Gets round state.
   *
   * @return the round state
   */
  public RoundState getRoundState() {
    return roundState;
  }

  /**
   * Create a block
   *
   * @param headerTimeStampSeconds of the block
   * @return a block creation result
   */
  public BlockCreationResult createBlock(final long headerTimeStampSeconds) {
    LOG.debug("Creating proposed block. round={}", roundState.getRoundIdentifier());
    return blockCreator.createBlock(headerTimeStampSeconds, this.parentHeader);
  }

  /**
   * Start round with.
   *
   * @param roundChangeArtifacts the round change artifacts
   * @param headerTimestamp the header timestamp
   */
  public void startRoundWith(
      final RoundChangeArtifacts roundChangeArtifacts, final long headerTimestamp) {
    final Optional<PreparedCertificate> bestPreparedCertificate =
        roundChangeArtifacts.getBestPreparedPeer();

    final QbftBlock blockToPublish;
    final Optional<BlockAccessList> blockAccessList;
    if (bestPreparedCertificate.isEmpty()) {
      LOG.debug("Sending proposal with new block. round={}", roundState.getRoundIdentifier());
      final BlockCreationResult blockCreationResult;
      try {
        blockCreationResult = blockCreator.createBlock(headerTimestamp, this.parentHeader);
      } catch (final RuntimeException thrown) {
        // MEASURED 2026-08-02: the refusal reaches here WRAPPED. AbstractBlockCreator.createBlock
        // catches every exception from the extra-data calculator and rethrows it as
        // IllegalStateException, so catching PqAnchorNotReadyException directly never fired and the
        // escape aborted handleRoundChangePayload, skipping the multicastRoundChange that
        // doRoundChange issues after it. Anything that is NOT a refusal is rethrown untouched.
        final PqAnchorNotReadyException e = PqAnchorNotReadyException.findIn(thrown);
        if (e == null) {
          throw thrown;
        }
        // AERE ANCHOR V2: this node cannot back the block with a certificate that reaches the
        // staged threshold, so it does NOT propose. See PqAnchorNotReadyException for why refusing
        // is strictly better than proposing a header we have already computed to be invalid: in
        // QBFT both end at the same round timer, so proposing anyway buys no liveness at all.
        LOG.warn("AERE PQ-ANCHOR: not proposing. round={}. {}", getRoundIdentifier(), e.getMessage());
        return;
      }
      blockToPublish = blockCreationResult.block();
      blockAccessList = blockCreationResult.blockAccessList();
    } else {
      LOG.debug(
          "Sending proposal from PreparedCertificate. round={}", roundState.getRoundIdentifier());
      QbftBlock preparedBlock = bestPreparedCertificate.get().getBlock();
      blockToPublish =
          blockInterface.replaceRoundAndProposerForProposalBlock(
              preparedBlock, roundState.getRoundIdentifier().getRoundNumber(), localAddress);
      blockAccessList = bestPreparedCertificate.get().getBlockAccessList();
    }

    LOG.debug(" proposal - new/prepared block hash : {}", blockToPublish.getHash());

    updateStateWithProposalAndTransmit(
        blockToPublish,
        blockAccessList,
        roundChangeArtifacts.getRoundChanges(),
        bestPreparedCertificate.map(PreparedCertificate::getPrepares).orElse(emptyList()));
  }

  /**
   * Update state with proposal and transmit.
   *
   * @param block the block
   * @param blockAccessList optional block access list
   * @param roundChanges the round changes
   * @param prepares the prepares
   */
  protected void updateStateWithProposalAndTransmit(
      final QbftBlock block,
      final Optional<BlockAccessList> blockAccessList,
      final List<SignedData<RoundChangePayload>> roundChanges,
      final List<SignedData<PreparePayload>> prepares) {
    // AERE stage E (b), E09 (2026-11-09; AIP-22 10.7): from H_e, chosen by the height of this round, the proposal is emitted
    // in two steps and sent as built, or not at all (AERE-PQC-E-04); below H_e the code that follows, unchanged
    if (AerePqEcdsaFree.active(getRoundIdentifier().getSequenceNumber())) {
      aereProposeFromHe(block, blockAccessList, roundChanges, prepares);
      return;
    }
    final Proposal proposal;
    try {
      // AERE PQ PROPOSAL (2026-08-30): the seal is computed once, here, and rides INSIDE the
      // signed payload. With the gate closed - every node today - the seal is empty and the OLD
      // overload is taken call for call, so a node that emits nothing new behaves identically to
      // one from before this change. Same pattern as PREPARE and commit, deliberately.
      final Optional<FalconSeal> proposalSeal = proposalSealFor(block);
      proposal =
          proposalSeal.isPresent()
              ? messageFactory.createProposal(
                  getRoundIdentifier(), block, blockAccessList, roundChanges, prepares,
                  proposalSeal)
              : messageFactory.createProposal(
                  getRoundIdentifier(), block, blockAccessList, roundChanges, prepares);
    } catch (final SecurityModuleException e) {
      LOG.warn("Failed to create a signed Proposal, waiting for next round.", e);
      return;
    }

    // THE SAME seal object goes on the wire. The transmitter re-creates the proposal, so without
    // this the local copy is sealed and the wire copy is not - measured on the first network run
    // (F84 scenario A): every peer refused height H round after round while this node's own log
    // said it had emitted. And it must be the SAME object, not a second signing: Falcon signatures
    // are randomised, so a re-signed wire copy would differ from the local one byte for byte.
    // With the gate closed the OLD call is taken, call for call - the upstream tests assert the
    // five-argument form, and a node that emits nothing new must go through the same calls.
    final Optional<FalconSeal> wireSeal =
        proposal.getSignedPayload().getPayload().getFalconSeal();
    if (wireSeal.isPresent()) {
      transmitter.multicastProposal(
          proposal.getRoundIdentifier(),
          proposal.getSignedPayload().getPayload().getProposedBlock(),
          proposal.getBlockAccessList(),
          roundChanges,
          prepares,
          wireSeal);
    } else {
      transmitter.multicastProposal(
          proposal.getRoundIdentifier(),
          proposal.getSignedPayload().getPayload().getProposedBlock(),
          proposal.getBlockAccessList(),
          roundChanges,
          prepares);
    }
    if (updateStateWithProposedBlock(proposal)) {
      sendPrepare(block);
    }
  }

  /**
   * Handle proposal message.
   *
   * @param msg the msg
   */
  public void handleProposalMessage(final Proposal msg) {
    LOG.debug(
        "Received a proposal message. round={}. author={}",
        roundState.getRoundIdentifier(),
        msg.getAuthor());
    final QbftBlock block = msg.getSignedPayload().getPayload().getProposedBlock();
    if (updateStateWithProposedBlock(msg)) {
      sendPrepare(block);
    }
  }

  private void sendPrepare(final QbftBlock block) {
    LOG.debug("Sending prepare message. round={}", roundState.getRoundIdentifier());
    // AERE stage E (b), E09 (2026-11-09; AIP-22 10.7): from H_e the own Prepare enters RoundState only once its PREPARE-1
    // seal is signed, and is sent as built; without the seal: nothing recorded, nothing sent, AERE-PQC-E-04
    if (AerePqEcdsaFree.active(getRoundIdentifier().getSequenceNumber())) {
      aerePrepareFromHe(block);
      return;
    }
    try {
      // AERE PQ PREPARE (2026-08-28), step 2: the seal is computed EXACTLY ONCE here and is
      // handed to both the local copy and the one on the wire. Falcon signatures are randomised,
      // so two signings of the same message give two different byte strings; if each copy signed
      // its own, the same validator would produce two valid and DIFFERENT PREPAREs for the same
      // round. The gate is closed on every node today, so this is empty until a decision.
      final Optional<FalconSeal> falconSeal = prepareSealFor(block);
      // WITH THE GATE CLOSED the OLD path is taken, call for call. This is not style: the upstream
      // tests assert exactly the two-argument call, and more importantly a node that emits nothing
      // new must behave identically to one from before this change - not merely write the same
      // bytes, but go through the same calls. That way the binary can sit on the fleet with
      // nothing changing until a decision is made. Same pattern as commit.
      final Prepare localPrepareMessage =
          falconSeal.isPresent()
              ? messageFactory.createPrepare(getRoundIdentifier(), block.getHash(), falconSeal)
              : messageFactory.createPrepare(getRoundIdentifier(), block.getHash());
      peerIsPrepared(localPrepareMessage);
      if (falconSeal.isPresent()) {
        transmitter.multicastPrepare(
            localPrepareMessage.getRoundIdentifier(), localPrepareMessage.getDigest(), falconSeal);
      } else {
        transmitter.multicastPrepare(
            localPrepareMessage.getRoundIdentifier(), localPrepareMessage.getDigest());
      }
    } catch (final SecurityModuleException e) {
      LOG.warn("Failed to create a signed Prepare; {}", e.getMessage());
    }
  }

  /**
   * This node's post-quantum seal for the PREPARE of the given block, or empty.
   *
   * <p>The signed message has ITS OWN DOMAIN and contains the ROUND - see PqAnchor.prepareMessage
   * and the 2026-08-28 design note. Under the commit domain, a PREPARE seal given honestly could
   * be pasted onto a forged COMMIT.
   */
  Optional<FalconSeal> prepareSealFor(final QbftBlock block) {
    final long blockNumber = block.getHeader().getNumber();
    final Bytes32 message =
        PqAnchor.prepareMessage(
            PqAnchorProducer.config().chainId(),
            blockNumber,
            getRoundIdentifier().getRoundNumber(),
            block.getHash().getBytes());
    return FalconSealSupport.instance().signPrepare(blockNumber, message);
  }

  /**
   * This node's post-quantum seal for its own PROPOSAL of the given block, or empty.
   *
   * <p>Its own domain again - see PqAnchor.proposalMessage. A proposal is an offer, not a vote:
   * under the PREPARE or commit domain, a proposal seal given honestly could be pasted onto a
   * forged vote and counted.
   */
  Optional<FalconSeal> proposalSealFor(final QbftBlock block) {
    final long blockNumber = block.getHeader().getNumber();
    final Bytes32 message =
        PqAnchor.proposalMessage(
            PqAnchorProducer.config().chainId(),
            blockNumber,
            getRoundIdentifier().getRoundNumber(),
            block.getHash().getBytes());
    return FalconSealSupport.instance().signProposal(blockNumber, message);
  }

  /**
   * Handle prepare message.
   *
   * @param msg the msg
   */
  public void handlePrepareMessage(final Prepare msg) {
    LOG.debug(
        "Received a prepare message. round={}. author={}",
        roundState.getRoundIdentifier(),
        msg.getAuthor());
    peerIsPrepared(msg);
  }

  /**
   * Handle commit message.
   *
   * @param msg the msg
   */
  public void handleCommitMessage(final Commit msg) {
    LOG.debug(
        "Received a commit message. round={}. author={}",
        roundState.getRoundIdentifier(),
        msg.getAuthor());
    peerIsCommitted(msg);
  }

  /**
   * Construct prepared certificate.
   *
   * @return the optional PreparedCertificate
   */
  public Optional<PreparedCertificate> constructPreparedCertificate() {
    return roundState.constructPreparedCertificate();
  }

  private boolean updateStateWithProposedBlock(final Proposal msg) {
    final boolean wasPrepared = roundState.isPrepared();
    final boolean blockAccepted = roundState.setProposedBlock(msg);

    if (blockAccepted) {
      final QbftBlock block = roundState.getProposedBlock().get();
      // AERE stage E (b), E09 (2026-11-09; AIP-22 10.7): from H_e no commit seal is signed (its field is 65 zero bytes), and
      // the own Commit enters RoundState only at its two send points, as the object sent (here when the proposal already
      // made this node prepared, else in peerIsPrepared); a node that is not prepared no longer counts its unsent Commit
      if (AerePqEcdsaFree.active(getRoundIdentifier().getSequenceNumber())) {
        aereAcceptFromHe(block, wasPrepared);
        return true;
      }

      // AERE hybrid PQC: compute the commit hash once, then produce BOTH the decisive ECDSA commit
      // seal and the parallel Falcon-512 seal over the SAME commit hash. The Falcon seal is gossiped
      // on the commit message so every validator's post-quantum seal reaches the block assembler.
      final Hash commitHash;
      final SECPSignature commitSeal;
      try {
        commitHash = ownTarget(block).commitDigest();
        commitSeal = nodeKey.sign(Bytes32.wrap(commitHash.getBytes()));
      } catch (final SecurityModuleException e) {
        LOG.warn("Failed to construct commit seal; {}", e.getMessage());
        return true;
      }
      // AERE HYBRID: the Falcon seal and the other schemes' extras, over the SAME message, signed
      // once per round (D-337, pqSealCommitOnce).
      pqSealCommitOnce(block, commitHash);
      final Optional<FalconSeal> falconSeal = pqSealedFalcon;
      final java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> extraSeals =
          pqSealedExtras;

      // There are times handling a proposed block is enough to enter prepared.
      if (wasPrepared != roundState.isPrepared()) {
        LOG.debug("Sending commit message. round={}", roundState.getRoundIdentifier());
        if (!extraSeals.isEmpty()) {
          transmitter.multicastCommit(
              getRoundIdentifier(), block.getHash(), commitSeal, falconSeal, extraSeals);
        } else if (falconSeal.isPresent()) {
          transmitter.multicastCommit(getRoundIdentifier(), block.getHash(), commitSeal, falconSeal);
        } else {
          transmitter.multicastCommit(getRoundIdentifier(), block.getHash(), commitSeal);
        }
        pqOwnCommitSent = true; // AERE 1(b), H8
      }

      // can automatically add _our_ commit message to the roundState
      // cannot create a prepare message here, as it may be _our_ proposal, and thus we cannot also
      // prepare
      try {
        final Commit localCommitMessage =
            falconSeal.isPresent()
                ? messageFactory.createCommit(
                    roundState.getRoundIdentifier(),
                    msg.getBlock().getHash(),
                    commitSeal,
                    falconSeal,
                    extraSeals)
                : messageFactory.createCommit(
                    roundState.getRoundIdentifier(), msg.getBlock().getHash(), commitSeal);
        roundState.addCommitMessage(localCommitMessage);
        // AERE D-412 rule D: kept aside by the decided-head wiring; it becomes evidence only if this
        // round commits (a commit of a node that never got prepared is never counted).
        // AERE 1(b), H8 for the evidence (review of step 4, 2026-10-01): from H_r - 1 the own Commit carries a seal
        // over M_r, and the decided-head proof re-sends what it keeps (the echo on a round change); a Commit that was
        // never SENT must not leave the node that way either. So from H_r - 1 it is handed over only once sent (here
        // when the proposal already made the node prepared, else in peerIsPrepared). Below H_r: as before (L1).
        pqLocalCommit = localCommitMessage;
        if (!pqRoundBound(block.getHeader().getNumber()) || pqOwnCommitSent) {
          AereDecidedHook.current().ownCommit(localCommitMessage);
        }
      } catch (final SecurityModuleException e) {
        LOG.warn("Failed to create signed Commit message; {}", e.getMessage());
        return true;
      }

      // AERE ANCHOR V2: remember every Falcon seal heard for THIS block, so the proposer of the
      // NEXT block can carry a certificate over it. This is the local node's own seal.
      pqCacheHeardSeals(block);

      // It is possible sufficient commit seals are now available and the block should be imported
      maybeImportBlock();
    }

    return blockAccepted;
  }

  private void peerIsPrepared(final Prepare msg) {
    final boolean wasPrepared = roundState.isPrepared();
    roundState.addPrepareMessage(msg);
    if (wasPrepared != roundState.isPrepared()) {
      LOG.debug("Sending commit message. round={}", roundState.getRoundIdentifier());
      final QbftBlock block = roundState.getProposedBlock().get();
      // AERE stage E (b), E09 (2026-11-09; AIP-22 10.7): the second send point of the own Commit from H_e
      if (AerePqEcdsaFree.active(getRoundIdentifier().getSequenceNumber())) {
        aereSealCommitOnce(block);
        aereSendCommitFromHe(block);
        return;
      }
      try {
        final Hash commitHash = ownTarget(block).commitDigest();
        final SECPSignature commitSeal = nodeKey.sign(Bytes32.wrap(commitHash.getBytes()));
        // AERE HIBRID: aceleasi sigilii si pe drumul tarziu, ca cele doua locuri sa nu divearga; D-337:
        // chiar ACELEASI, semnate o data la acceptarea propunerii, nu o a doua semnare SLH-DSA aici.
        pqSealCommitOnce(block, commitHash);
        final Optional<FalconSeal> falconSeal = pqSealedFalcon;
        final java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> extraSeals =
            pqSealedExtras;
        if (!extraSeals.isEmpty()) {
          transmitter.multicastCommit(
              getRoundIdentifier(), block.getHash(), commitSeal, falconSeal, extraSeals);
        } else if (falconSeal.isPresent()) {
          transmitter.multicastCommit(getRoundIdentifier(), block.getHash(), commitSeal, falconSeal);
        } else {
          transmitter.multicastCommit(getRoundIdentifier(), block.getHash(), commitSeal);
        }
        // AERE 1(b), H8: the Commit is sent now; from H_r - 1 this is when the node's own seal enters the store
        pqOwnCommitSent = true;
        if (pqRoundBound(block.getHeader().getNumber())) {
          pqCacheHeardSeals(block);
          // H8 for the evidence: the own Commit kept at acceptance becomes evidence now that it was sent
          if (pqLocalCommit != null) {
            AereDecidedHook.current().ownCommit(pqLocalCommit);
          }
        }
        // Note: the local-node's commit message was added to RoundState on block acceptance
        // and thus does not need to be done again here.
      } catch (final SecurityModuleException e) {
        LOG.warn("Failed to construct a commit seal: {}", e.getMessage());
      }
    }
  }

  private void peerIsCommitted(final Commit msg) {
    roundState.addCommitMessage(msg);
    // AERE ANCHOR V2: top up the seal cache on EVERY commit, including commits that arrive after
    // this node has already imported the block. Those late seals are exactly the ones that let a
    // proposer reach the threshold K without waiting for its own round to be re-run.
    roundState.getProposedBlock().ifPresent(this::pqCacheHeardSeals);
    if (roundState.getProposedBlock().isEmpty()) {
      pqCacheSealsOfCommitWithoutProposal(msg);
    }
    // AERE hybrid PQC: attempt import on every commit while not yet imported. In the common case
    // this fires exactly once (on the quorum-th commit). Post-fork, if the first attempt lacked a
    // complete Falcon quorum certificate (e.g. one of the quorum's validators had a faulty Falcon
    // key), a later commit that carries a valid Falcon seal lets the honest quorum complete.
    maybeImportBlock();
  }

  private void maybeImportBlock() {
    if (roundState.isCommitted() && !blockImported) {
      importBlockToChain();
    }
  }

  private void importBlockToChain() {

    // AERE hybrid PQC: pass the gossiped Falcon seals collected from commit messages so the block
    // assembler can embed the post-quantum certificate. When no Falcon seals were gossiped (Falcon
    // disabled), fall back to the unchanged ECDSA-only sealing path.
    //
    // WHAT GETS EMBEDDED, corrected 2026-08-19 (finding D-235): NOT a per-block 2f+1 quorum. The
    // assembler writes a certificate only at an anchor height, over the PARENT, and it needs at
    // least K valid seals, K being the configured schedule (6 of 9 on chain 2800 today). Between
    // anchor heights nothing is written. The older wording here said "a >= 2f+1 Falcon quorum
    // certificate" and described the legacy per-block rule, which is retired at the anchor block.
    // AERE AIP-22 stage 5: from H_hdr the sealed header carries no ECDSA committed seal and the
    // accepted proposal's post-quantum seal as element 6 (the same bytes on every node). A proposal
    // without one cannot have been accepted from H_fin <= H_hdr; if it happens anyway nothing is
    // imported, because the only other header this node could build is one every node refuses.
    final long aereHeight = roundState.getRoundIdentifier().getSequenceNumber();
    if (AerePqHeaderSeal.active(aereHeight)) {
      final Optional<FalconSeal> proposerSeal = roundState.getProposalFalconSeal();
      if (proposerSeal.isEmpty()) {
        LOG.error(
            "AERE-PQC-HDR-02: committed at {} but the accepted proposal carries no post-quantum seal;"
                + " a header from H_hdr cannot be sealed without it. Not importing.",
            aereHeight);
        return;
      }
      importSealedBlock(
          blockCreator.createSealedBlockWithProposerSeal(
              roundState.getProposedBlock().get(),
              roundState.getRoundIdentifier().getRoundNumber(),
              proposerSeal.get()));
      return;
    }
    final Collection<FalconSeal> falconSeals = roundState.getFalconSeals();
    final QbftBlock blockToImport =
        falconSeals.isEmpty()
            ? blockCreator.createSealedBlock(
                roundState.getProposedBlock().get(),
                roundState.getRoundIdentifier().getRoundNumber(),
                roundState.getCommitSeals())
            : blockCreator.createSealedBlock(
                roundState.getProposedBlock().get(),
                roundState.getRoundIdentifier().getRoundNumber(),
                roundState.getCommitSeals(),
                falconSeals);

    importSealedBlock(blockToImport);
  }

  /** Imports a sealed block into the chain (shared by the stage-5 and the ECDSA sealing paths). */
  private void importSealedBlock(final QbftBlock blockToImport) {
    final long blockNumber = blockToImport.getHeader().getNumber();
    if (getRoundIdentifier().getRoundNumber() > 0) {
      LOG.info(
          "Importing proposed block to chain. round={}, hash={}",
          getRoundIdentifier(),
          blockToImport.getHash());
    } else {
      LOG.debug(
          "Importing proposed block to chain. round={}, hash={}",
          getRoundIdentifier(),
          blockToImport.getHash());
    }

    // AERE D-412, project 2(c): the decision is journaled durably BEFORE the block exists in the chain, so a process that
    // dies between the import and the durable write of D restarts knowing (and able to prove) what it decided at this
    // height, instead of running it again (D2.2). Synchronous, on this thread.
    AereDecidedHook.current()
        .beforeOwnImport(
            blockToImport, getRoundIdentifier().getRoundNumber(), roundState.getCommitMessages());
    final QbftBlockImporter blockImporter =
        protocolSchedule.getBlockImporter(blockToImport.getHeader());
    final boolean result =
        blockImporter.importBlock(blockToImport, roundState.getProposedBlockAccessList());
    if (!result) {
      // Do NOT set blockImported: a post-fork block whose Falcon quorum certificate is not yet
      // complete can be retried as more commits (with valid Falcon seals) arrive this round.
      LOG.error(
          "Failed to import proposed block to chain. block={} blockHeader={}",
          blockNumber,
          blockToImport.getHeader());
    } else {
      blockImported = true;
      // AERE 1(b): Commits of rounds r > 0 heard without the proposal were held aside under their digest; now that the
      // block is known, each one whose digest is this block's digest at its round moves under (n, hash, r)
      if (pqRoundBound(blockNumber)) {
        PqSealCache.instance()
            .resolvePending(
                blockNumber,
                pqOnchainHashOf(blockToImport),
                rr ->
                    org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts.Target.atRound(
                            blockInterface, blockToImport, blockNumber, rr)
                        .digest());
      }
      // AERE D-412 rule D: this node's own round committed and its block is in the chain: Q1 of the
      // own round moves the decided head (on the wiring's own executor, not on this thread). The round
      // is the one that committed: only this round's own commit becomes a vote.
      AereDecidedHook.current().ownRoundDecided(blockToImport, getRoundIdentifier().getRoundNumber());
      notifyNewBlockListeners(blockToImport);
    }
  }

  /**
   * AERE 1(b): the target of this node's own vote for {@code block} in this round, computed
   * once per round by {@code AereVoteCounts.Target.of}, the function the verifier uses. Replaces the deleted
   * commitHashFor and pqSealMessageFor (decision H9).
   */
  private org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts.Target ownTarget(
      final QbftBlock block) {
    if (pqOwnTarget == null || !block.getHash().equals(pqOwnTargetBlock)) {
      pqOwnTarget =
          org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts.Target.of(
              blockInterface, block, getRoundIdentifier());
      pqOwnTargetBlock = block.getHash();
    }
    return pqOwnTarget;
  }

  /** AERE 1(b): whether the commit seals of height n are round-bound (the one decider, PqAnchorProducer). */
  private static boolean pqRoundBound(final long blockNumber) {
    return PqAnchorProducer.commitSealFormAt(PqAnchorProducer.config(), blockNumber)
        == PqAnchorProducer.CommitSealForm.ROUND_BOUND;
  }

  /**
   * AERE ANCHOR V2: remember the Falcon seals heard for a block, keyed on its ROUND-INDEPENDENT
   * on-chain hash, which is the key the producer of the next block looks under. Cheap and
   * idempotent: the cache keeps the first seal seen per validator index.
   */
  /**
   * D-339 (2026-09-04): keep the seals of a Commit even when this node has NO proposal for the
   * round, keyed on the digest the Commit itself names.
   *
   * <p>Why, measured on chain 2800 the same evening: the proposer of an anchor kept refusing with
   * "this node holds 1 valid eligible Falcon seal ... 0 rejected" - it was not rejecting seals, it
   * had never heard them. The path above caches only when the round holds the proposed block, so a
   * node that missed the proposal of the parent's round (or imported that block by any route other
   * than its own round) collected the Commits and threw their seals away. It then could not build
   * the certificate of the next anchor, the round expired, and every 32nd height paid the
   * round-change timeout. Eleven of twelve anchors measured before this fix.
   *
   * <p>Safety: only the seal is copied, never the message; the digest is the one the Commit names,
   * so a losing round writes an entry under a hash that never becomes canonical and is simply never
   * looked up; and the producer Falcon-verifies every cached seal against the anchored registry
   * before carrying it, so a seal that lies about its index still cannot reach a header.
   *
   * @param msg the commit whose seals are kept
   */
  private void pqCacheSealsOfCommitWithoutProposal(final Commit msg) {
    final long height = roundState.getRoundIdentifier().getSequenceNumber();
    final int r = msg.getRoundIdentifier().getRoundNumber();
    final java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> extras =
        msg.getExtraSeals();
    // AERE 1(b): from H_r - 1, at a round r > 0 the digest the Commit names is not the on-chain hash; the seals are
    // held aside under it and moved under (n, hash, r) when the block is imported (resolvePending). At r = 0, and
    // below H_r at every round, the store of before, call by call (the round is ignored below H_r).
    if (r > 0 && pqRoundBound(height)) {
      PqSealCache.instance()
          .recordPendingRound(
              height,
              msg.getDigest(),
              r,
              msg.getAuthor(),
              msg.getFalconSeal().map(java.util.List::of).orElse(java.util.List.of()),
              extras);
      return;
    }
    msg.getFalconSeal()
        .ifPresent(
            seal ->
                PqSealCache.instance()
                    .record(height, msg.getDigest(), r, java.util.List.of(seal)));
    if (!extras.isEmpty()) {
      PqSealCache.instance().recordExtras(height, msg.getDigest(), r, extras);
    }
  }

  private void pqCacheHeardSeals(final QbftBlock block) {
    Collection<FalconSeal> seals = roundState.getFalconSeals();
    if (seals.isEmpty()) {
      return;
    }
    final long n = block.getHeader().getNumber();
    final int r = getRoundIdentifier().getRoundNumber();
    java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> extras =
        roundState.getExtraSeals();
    // AERE 1(b), H8: from H_r - 1 the node's OWN seal is kept out of the store until its Commit was sent
    if (pqRoundBound(n) && !pqOwnCommitSent && pqSealedFalcon.isPresent()) {
      final int own = pqSealedFalcon.get().getValidatorIndex();
      seals = seals.stream().filter(s -> s.getValidatorIndex() != own).toList();
      extras = extras.stream().filter(s -> s.getValidatorIndex() != own).toList();
      if (seals.isEmpty()) {
        return;
      }
    }
    final Hash onchain = pqOnchainHashOf(block);
    PqSealCache.instance().record(n, onchain, r, seals);
    // AERE ANCHOR V2: the extra scheme seals ride the same commits and go under the same key.
    if (!extras.isEmpty()) {
      PqSealCache.instance().recordExtras(n, onchain, r, extras);
    }
  }

  /**
   * AERE ANCHOR V2: the round-independent on-chain hash of the block this round is deciding,
   * computed once per round. Replacing the round with 0 in the committed-seal encoding produces
   * byte-for-byte the on-chain pre-image, because that encoding differs from the on-chain one only
   * by writing the real round instead of a forced zero.
   */
  private Hash pqOnchainHashOf(final QbftBlock block) {
    if (pqOnchainHash == null) {
      pqOnchainHash = blockInterface.replaceRoundForCommitBlock(block, 0).getHash();
    }
    return pqOnchainHash;
  }

  /**
   * AERE HIBRID (2026-08-25): the non-Falcon seals of this node's hybrid certificate, over the
   * SAME message the Falcon seal signs (the two are one certificate; two messages would be two
   * certificates and the verifier could not bind them). Empty on every node that is not
   * hybrid-configured, and below the emission gate: {@link HybridSealProducer} never throws and
   * never emits half a certificate.
   */
  java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> extraSealsFor(
      final QbftBlock block, final Hash commitHash) {
    // ANCHOR PARENTS ONLY (2026-09-03, D-329): an SLH-DSA-128s signature costs seconds here; it is
    // only ever used in the next anchor's certificate, which is built over the anchor's parent. So
    // the extras are signed only when the block being committed is the parent of an anchor height.
    // The same predicate gates the enforcement (PqCommitEnforcement.anchorParentByConfig).
    final long number = block.getHeader().getNumber();
    if (!pqExtrasApplyAt(number)) {
      return java.util.List.of();
    }
    // 1(b): no message (a round outside 0..1024 at a round-bound height) means no extras (R-03)
    return ownTarget(block)
        .pqSealMessage()
        .map(message -> hybridExtrasOrEmpty(number, Bytes32.wrap(message.getBytes())))
        .orElse(java.util.List.of());
  }

  /** The anchor-parent predicate of {@link #extraSealsFor}, in one place for it and the D-337 reuse. */
  static boolean pqExtrasApplyAt(final long number) {
    return org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.config()
        .anchorAppliesAt(number + 1L);
  }

  /**
   * D-337 (2026-09-28): signs this node's Commit seals for this round at most once. A result is
   * reused only when it is complete - a Falcon seal, and the extras wherever extras apply - so an
   * attempt that failed is retried on the next path exactly as before this change.
   *
   * <p>Package-private, with {@link #falconSealFor} and {@link #extraSealsFor}, for the probe that
   * counts the signings on the two paths (PqCommitSealsSignedOnceTest).
   *
   * @param block the proposed block of this round
   * @param commitHash its commit hash in this round
   */
  void pqSealCommitOnce(final QbftBlock block, final Hash commitHash) {
    if (commitHash.equals(pqSealedCommitHash)
        && pqSealedFalcon.isPresent()
        && (!pqSealedExtras.isEmpty() || !pqExtrasApplyAt(block.getHeader().getNumber()))) {
      return;
    }
    final Optional<FalconSeal> falcon = falconSealFor(block, commitHash);
    pqSealedExtras =
        falcon.isPresent() ? extraSealsFor(block, commitHash) : java.util.List.of();
    pqSealedFalcon = falcon;
    pqSealedCommitHash = commitHash;
  }

  /**
   * D-334 (2026-09-03, mainnet 2800, 125 s of halted chain): the hybrid loader is lazy, so a
   * registry the container could not read surfaced here, as an exception thrown INTO the QBFT
   * state machine, at every anchor parent, on every armed node. Three such nodes plus one node
   * restarting left five of nine. A broken hybrid configuration may cost this node its SLH-DSA
   * contribution; it must never cost the node its vote. The loader still refuses to START on the
   * same defect (QbftBesuControllerBuilder calls it at boot), so this catch is the second net.
   *
   * @param number the height being committed
   * @param message the seal message
   * @return the extras, or an empty list with an ERROR line when the hybrid support cannot sign
   */
  static java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> hybridExtrasOrEmpty(
      final long number, final Bytes32 message) {
    try {
      return org.hyperledger.besu.consensus.common.bft.HybridSealSupport.instance()
          .producer()
          .sealsFor(number, message);
    } catch (final RuntimeException e) {
      LOG.error(
          "AERE HIBRID: extras NOT signed at height {} - {}. This node keeps voting but contributes no"
              + " SLH-DSA seal until the hybrid configuration is repaired (D-334).",
          number,
          e.getMessage());
      return java.util.List.of();
    }
  }


  Optional<FalconSeal> falconSealFor(final QbftBlock block, final Hash commitHash) {
    // FalconSealSupport.sign never throws (any fault is swallowed and logged), and returns empty
    // when this node holds no Falcon signing key, so the ECDSA commit path is never affected.
    //
    // AERE FIX-OPRIRE-CONSENS (b): the block NUMBER is now a mandatory argument. Seal ATTACHMENT is
    // gated on the activation height (and on registry coverage of the whole validator set) inside
    // FalconSealSupport.sign, so merely holding a Falcon key no longer makes a node emit a
    // Falcon-carrying Commit. There is deliberately no height-less sign() overload left: a call site
    // physically cannot bypass the gate.
    //
    // AERE ANCHOR V2: WHAT IS SIGNED changes one block BEFORE the anchor activates, because the
    // certificate carried by block H is made of seals over block H-1. From that height the message
    // is M = keccak256(RLP["AERE-PQ-COMMIT-1", chainId, number, ON-CHAIN block hash]) instead of the
    // ECDSA committed-seal hash. The committed-seal hash could not be used: it includes the ROUND,
    // which is not in the block-hash pre-image, so a validator holding only the parent header could
    // not rebuild it. Every node flips at the same height, since the height is a pure function of
    // the same configured H; a node configured with a different H emits seals nobody can use, and
    // the producer drops them on verification rather than carrying them into a header.
    // AERE HIBRID (2026-08-25): mesajul se calcula intr-UN singur loc, pqSealMessageFor, impartit cu extrasele
    // hibride; din 1(b) (2026-10-01) locul acela e tinta unica ownTarget, aceeasi pe care o judeca verificatorul.
    final long blockNumber = block.getHeader().getNumber();
    // AERE 1(b): the message of the one target (H9); empty at a round outside 0..1024 (AERE-PQ-COMMIT-R-03)
    return ownTarget(block)
        .pqSealMessage()
        .flatMap(message -> pqSign(blockNumber, Bytes32.wrap(message.getBytes())));
  }

  /**
   * The one call that signs this node's Falcon commit seal, over the message {@link #falconSealFor} took from the one
   * target. Package-private so the emitter probe (AereRoundBoundEmitterTest) can see WHICH message is signed, on the
   * real state machine, instead of stubbing the whole seal (review of step 4).
   *
   * @param blockNumber the height being committed
   * @param message the message to sign
   * @return the seal, or empty when this node holds no Falcon key or the attachment gate is closed
   */
  Optional<FalconSeal> pqSign(final long blockNumber, final Bytes32 message) {
    return FalconSealSupport.instance().sign(blockNumber, message);
  }

  // ---------------------------------------------------------------------------------------------------------------------------
  // AERE stage E (b), E09 (written 2026-11-09; AIP-22 draft 33, 10.7). From H_e, chosen by the height of this round (never by
  // the head), every message of this node carries every seal its height requires, WIRE-1 included, or it is not sent: the
  // decision to send is taken BEFORE any local recording, and a message not sent is recorded neither as this node's own vote
  // nor as evidence (RoundState, AereDecidedHook, the seal store). Each refusal writes AERE-PQC-E-04 once per height and type
  // (AerePqEcdsaFree.withholdUnsealed). No ECDSA is signed. Below H_e none of this runs: the branches above return to the
  // code of today, call for call.
  // ---------------------------------------------------------------------------------------------------------------------------

  /**
   * AERE stage E (b), E09: the own proposal from H_e. Its PROPOSAL-1 seal, then the two steps (MessageFactory.emitProposal:
   * empty slot, E, WIRE-1 signed once, the slot, the object decoded from the bytes), then the multicast of THAT object, then
   * RoundState. A proposal not sent leads to no Prepare.
   */
  private void aereProposeFromHe(
      final QbftBlock block,
      final Optional<BlockAccessList> blockAccessList,
      final List<SignedData<RoundChangePayload>> roundChanges,
      final List<SignedData<PreparePayload>> prepares) {
    final long h = getRoundIdentifier().getSequenceNumber();
    Optional<FalconSeal> seal;
    String failed = "this node holds no PROPOSAL-1 (Falcon-512) seal for it";
    try {
      seal = proposalSealFor(block);
    } catch (final RuntimeException e) {
      seal = Optional.empty();
      failed = "its PROPOSAL-1 (Falcon-512) signing threw " + e;
    }
    final StageEMessage<Proposal> built =
        seal.isPresent()
            ? messageFactory.emitProposal(
                getRoundIdentifier(), block, blockAccessList, roundChanges, prepares, seal.get())
            : StageEMessage.notSent(failed);
    if (AerePqEcdsaFree.withholdUnsealed(
        h, AerePqEcdsaFree.MessageKind.PROPOSAL, built.message().isPresent(), built.refusal())) {
      return;
    }
    final Proposal proposal = built.message().get();
    transmitter.multicastProposal(proposal);
    if (updateStateWithProposedBlock(proposal)) {
      sendPrepare(block);
    }
  }

  /** AERE stage E (b), E09: the own Prepare from H_e (65 zero bytes in its slot, its PREPARE-1 seal required). */
  private void aerePrepareFromHe(final QbftBlock block) {
    final long h = getRoundIdentifier().getSequenceNumber();
    Optional<FalconSeal> seal;
    String failed = "this node holds no PREPARE-1 (Falcon-512) seal for it";
    try {
      seal = prepareSealFor(block);
    } catch (final RuntimeException e) {
      seal = Optional.empty();
      failed = "its PREPARE-1 (Falcon-512) signing threw " + e;
    }
    final StageEMessage<Prepare> built =
        seal.isPresent()
            ? messageFactory.emitPrepare(getRoundIdentifier(), block.getHash(), seal.get())
            : StageEMessage.notSent(failed);
    if (AerePqEcdsaFree.withholdUnsealed(
        h, AerePqEcdsaFree.MessageKind.PREPARE, built.message().isPresent(), built.refusal())) {
      return;
    }
    final Prepare prepare = built.message().get();
    peerIsPrepared(prepare);
    transmitter.multicastPrepare(prepare);
  }

  /**
   * AERE stage E (b), E09: the acceptance of a proposal from H_e. COMMIT-2 and the extras are signed here, once per round
   * (pqSealCommitOnce, D-337), as today; the own Commit is built, sent and recorded only if this acceptance made the node
   * prepared (the first send point), else in peerIsPrepared (the second). No ECDSA commit seal is signed.
   */
  private void aereAcceptFromHe(final QbftBlock block, final boolean wasPrepared) {
    aereSealCommitOnce(block);
    // AERE E09 review #1 (2026-11-10; AIP-22 10.7): ONE import attempt at the acceptance, as below H_e. A Commit sent here
    // ends with the seal store and the import attempt (aereSendCommitFromHe); calling them again re-ran a FAILED import at
    // once on the QBFT thread (a second beforeOwnImport, a second block execution, measured by the review: 2 attempts)
    if (wasPrepared != roundState.isPrepared()) {
      LOG.debug("Sending commit message. round={}", roundState.getRoundIdentifier());
      if (aereSendCommitFromHe(block)) {
        return;
      }
    }
    // AERE ANCHOR V2: remember the Falcon seals heard for THIS block (the own one only once the own Commit was sent)
    pqCacheHeardSeals(block);
    maybeImportBlock();
  }

  /**
   * AERE stage E (b), E09: COMMIT-2 and the extras of this round, signed at most once (pqSealCommitOnce, D-337). From H_e a
   * signer that throws leaves the seals as they were (none, the first time), so the Commit is not sent (AERE-PQC-E-04) instead
   * of an exception escaping into the state machine; below H_e this helper is not called and today's code is unchanged.
   */
  private void aereSealCommitOnce(final QbftBlock block) {
    try {
      pqSealCommitOnce(block, ownTarget(block).commitDigest());
    } catch (final RuntimeException e) {
      LOG.warn(
          "AERE E09: the commit seals of height {} threw, so its Commit is not sent: {}",
          getRoundIdentifier().getSequenceNumber(),
          e.toString());
    }
  }

  /**
   * AERE stage E (b), E09: the own Commit from H_e, at one of its two send points. It needs COMMIT-2 and, where the grammar of
   * the height requires them (PqCommitEnforcement.extrasRequiredByGrammar: an anchor parent with the brake off, the one
   * predicate of the emission, the counting rule (iii), the grammar and the rule-D collector), the extras; then WIRE-1 (the
   * two steps). Sent as built, then the SAME object goes into RoundState and to the decided-head hook (whose echo re-sends it),
   * and its seals into the store; then the block may be imported (the own Commit can be the one that completes the quorum).
   * Not sent: nothing recorded, AERE-PQC-E-04.
   *
   * @return true when the Commit was sent (its seals cached and the import attempted here), false when withheld
   */
  private boolean aereSendCommitFromHe(final QbftBlock block) {
    final long h = getRoundIdentifier().getSequenceNumber();
    final boolean extrasRequired = PqCommitEnforcement.extrasRequiredByGrammar(h);
    final Optional<FalconSeal> falcon = pqSealedFalcon;
    final java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> extras =
        extrasRequired ? pqSealedExtras : java.util.List.of();
    final StageEMessage<Commit> built;
    if (falcon.isEmpty()) {
      built = StageEMessage.notSent("this node holds no COMMIT-2 (Falcon-512) seal for it");
    } else if (extrasRequired && extras.isEmpty()) {
      built =
          StageEMessage.notSent(
              "the extras its height requires (an anchor parent, the brake off) were not signed");
    } else {
      built = messageFactory.emitCommit(getRoundIdentifier(), block.getHash(), falcon.get(), extras);
    }
    if (AerePqEcdsaFree.withholdUnsealed(
        h, AerePqEcdsaFree.MessageKind.COMMIT, built.message().isPresent(), built.refusal())) {
      return false;
    }
    final Commit sent = built.message().get();
    transmitter.multicastCommit(sent);
    pqOwnCommitSent = true;
    pqLocalCommit = sent;
    roundState.addCommitMessage(sent);
    AereDecidedHook.current().ownCommit(sent);
    pqCacheHeardSeals(block);
    maybeImportBlock();
    return true;
  }

  private void notifyNewBlockListeners(final QbftBlock block) {
    observers.forEach(obs -> obs.blockMined(block));
  }
}
