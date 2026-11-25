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

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.events.RoundExpiry;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.PqAnchorNotReadyException;
import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.network.QbftMessageTransmitter;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCreator;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftValidatorProvider;
import org.hyperledger.besu.consensus.qbft.core.validation.FutureRoundProposalMessageValidator;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidatorFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;
import org.hyperledger.besu.plugin.services.securitymodule.SecurityModuleException;

import java.time.Clock;
import java.util.Collection;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;

import com.google.common.collect.Maps;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Responsible for starting/clearing Consensus rounds at a given block height. One of these is
 * created when a new block is imported to the chain. It immediately then creates a Round-0 object,
 * and sends a Proposal message. If the round times out prior to importing a block, this class is
 * responsible for creating a RoundChange message and transmitting it.
 */
public class QbftBlockHeightManager implements BaseQbftBlockHeightManager {

  private static final Logger LOG = LoggerFactory.getLogger(QbftBlockHeightManager.class);

  private final QbftRoundFactory roundFactory;
  private final QbftValidatorProvider validatorProvider;
  private final RoundChangeManager roundChangeManager;
  private final QbftBlockHeader parentHeader;
  private final QbftMessageTransmitter transmitter;
  private final MessageFactory messageFactory;
  private final Map<Integer, RoundState> futureRoundStateBuffer = Maps.newHashMap();
  private final FutureRoundProposalMessageValidator futureRoundProposalMessageValidator;
  private final Clock clock;
  private final Function<ConsensusRoundIdentifier, RoundState> roundStateCreator;
  private final QbftFinalState finalState;

  private Optional<PreparedCertificate> latestPreparedCertificate = Optional.empty();
  private Optional<QbftRound> currentRound = Optional.empty();
  private boolean isEarlyRoundChangeEnabled = false;

  /**
   * Instantiates a new Qbft block height manager.
   *
   * @param parentHeader the parent header
   * @param finalState the final state
   * @param roundChangeManager the round change manager
   * @param qbftRoundFactory the qbft round factory
   * @param clock the clock
   * @param messageValidatorFactory the message validator factory
   * @param messageFactory the message factory
   * @param validatorProvider the validator provider
   */
  public QbftBlockHeightManager(
      final QbftBlockHeader parentHeader,
      final QbftFinalState finalState,
      final RoundChangeManager roundChangeManager,
      final QbftRoundFactory qbftRoundFactory,
      final Clock clock,
      final MessageValidatorFactory messageValidatorFactory,
      final MessageFactory messageFactory,
      final QbftValidatorProvider validatorProvider) {
    this.parentHeader = parentHeader;
    this.roundFactory = qbftRoundFactory;
    this.validatorProvider = validatorProvider;
    this.transmitter =
        new QbftMessageTransmitter(messageFactory, finalState.getValidatorMulticaster());
    this.messageFactory = messageFactory;
    this.clock = clock;
    this.roundChangeManager = roundChangeManager;
    this.finalState = finalState;

    futureRoundProposalMessageValidator =
        messageValidatorFactory.createFutureRoundProposalMessageValidator(
            getChainHeight(), parentHeader);

    roundStateCreator =
        (roundIdentifier) ->
            new RoundState(
                roundIdentifier,
                finalState.getQuorum(),
                messageValidatorFactory.createMessageValidator(roundIdentifier, parentHeader));

    final long nextBlockHeight = parentHeader.getNumber() + 1;
    final ConsensusRoundIdentifier roundIdentifier =
        new ConsensusRoundIdentifier(nextBlockHeight, 0);

    finalState.getBlockTimer().startTimer(roundIdentifier, parentHeader::getTimestamp);
  }

  /**
   * Instantiates a new Qbft block height manager. Secondary constructor with early round change
   * option.
   *
   * @param parentHeader the parent header
   * @param finalState the final state
   * @param roundChangeManager the round change manager
   * @param qbftRoundFactory the qbft round factory
   * @param clock the clock
   * @param messageValidatorFactory the message validator factory
   * @param messageFactory the message factory
   * @param validatorProvider the validator provider
   * @param isEarlyRoundChangeEnabled enable round change when f+1 RC messages are received
   */
  public QbftBlockHeightManager(
      final QbftBlockHeader parentHeader,
      final QbftFinalState finalState,
      final RoundChangeManager roundChangeManager,
      final QbftRoundFactory qbftRoundFactory,
      final Clock clock,
      final MessageValidatorFactory messageValidatorFactory,
      final MessageFactory messageFactory,
      final QbftValidatorProvider validatorProvider,
      final boolean isEarlyRoundChangeEnabled) {
    this(
        parentHeader,
        finalState,
        roundChangeManager,
        qbftRoundFactory,
        clock,
        messageValidatorFactory,
        messageFactory,
        validatorProvider);
    this.isEarlyRoundChangeEnabled = isEarlyRoundChangeEnabled;
  }

  @Override
  public void handleBlockTimerExpiry(final ConsensusRoundIdentifier roundIdentifier) {
    if (currentRound.isPresent()) {
      // It is possible for the block timer to take longer than it should due to the precision of
      // the timer in Java and the OS. This means occasionally the proposal can arrive before the
      // block timer expiry and hence the round has already been set. There is no negative impact
      // on the protocol in this case.
      return;
    }

    startNewRound(0);

    final QbftRound qbftRound = currentRound.get();

    logValidatorChanges(qbftRound);

    if (roundIdentifier.equals(qbftRound.getRoundIdentifier())) {
      buildBlockAndMaybePropose(roundIdentifier, qbftRound);
    } else {
      LOG.trace(
          "Block timer expired for a round ({}) other than current ({})",
          roundIdentifier,
          qbftRound.getRoundIdentifier());
    }
  }

  private void buildBlockAndMaybePropose(
      final ConsensusRoundIdentifier roundIdentifier, final QbftRound qbftRound) {

    // mining will be checked against round 0 as the current round is initialised to 0 above
    final boolean isProposer =
        finalState.isLocalNodeProposerForRound(qbftRound.getRoundIdentifier());

    if (!isProposer) {
      // nothing to do here...
      LOG.trace("This node is not a proposer so it will not send a proposal: " + roundIdentifier);
      return;
    }

    final long headerTimeStampSeconds = Math.round(clock.millis() / 1000D);
    final QbftBlockCreator.BlockCreationResult blockCreationResult;
    try {
      blockCreationResult = qbftRound.createBlock(headerTimeStampSeconds);
    } catch (final RuntimeException thrown) {
      // MEASURED 2026-08-02: see PqAnchorNotReadyException.findIn. The refusal arrives wrapped in
      // IllegalStateException from AbstractBlockCreator, so the narrow catch never fired. Anything
      // that is not a refusal is rethrown untouched.
      final PqAnchorNotReadyException e = PqAnchorNotReadyException.findIn(thrown);
      if (e == null) {
        throw thrown;
      }
      // AERE ANCHOR V2: this node is the proposer but cannot back the block with a Falcon quorum
      // certificate that reaches the staged threshold K, so it does NOT propose. The round times
      // out and the next proposer takes over. Proposing anyway would emit a header this node has
      // already computed to be invalid under its own rules, and in QBFT it would cost exactly the
      // same round timer, so it would buy nothing. The usual cause is a node that has just
      // restarted and holds no seals until it takes part in one commit: at most one lost turn.
      LOG.warn("AERE PQ-ANCHOR: not proposing. round={}. {}", roundIdentifier, e.getMessage());
      return;
    }
    final QbftBlock block = blockCreationResult.block();
    final Optional<BlockAccessList> blockAccessList = blockCreationResult.blockAccessList();
    if (!block.isEmpty()) {
      LOG.trace(
          "Block is not empty and this node is a proposer so it will send a proposal: "
              + roundIdentifier);
      qbftRound.updateStateWithProposalAndTransmit(
          block, blockAccessList, Collections.emptyList(), Collections.emptyList());
    } else {
      // handle the block times period
      final long currentTimeInMillis = finalState.getClock().millis();
      boolean emptyBlockExpired =
          finalState
              .getBlockTimer()
              .checkEmptyBlockExpired(parentHeader::getTimestamp, currentTimeInMillis);
      if (emptyBlockExpired) {
        LOG.trace(
            "Block has no transactions and this node is a proposer so it will send a proposal: "
                + roundIdentifier);
        qbftRound.updateStateWithProposalAndTransmit(
            block, blockAccessList, Collections.emptyList(), Collections.emptyList());
      } else {
        LOG.trace(
            "Block has no transactions but emptyBlockPeriodSeconds did not expired yet: "
                + roundIdentifier);
        finalState
            .getBlockTimer()
            .resetTimerForEmptyBlock(
                roundIdentifier, parentHeader::getTimestamp, currentTimeInMillis);
        finalState.getRoundTimer().cancelTimer();
        currentRound = Optional.empty();
      }
    }
  }

  /**
   * If the list of validators for the next block to be proposed/imported has changed from the
   * previous block, log the change. Only log for round 0 (i.e. once per block).
   *
   * @param qbftRound The current round
   */
  private void logValidatorChanges(final QbftRound qbftRound) {
    if (qbftRound.getRoundIdentifier().getRoundNumber() == 0) {
      final Collection<Address> previousValidators =
          validatorProvider.getValidatorsForBlock(parentHeader);
      final Collection<Address> validatorsForHeight =
          validatorProvider.getValidatorsAfterBlock(parentHeader);
      if (!(validatorsForHeight.containsAll(previousValidators))
          || !(previousValidators.containsAll(validatorsForHeight))) {
        LOG.info(
            "QBFT Validator list change. Previous chain height {}: {}. Current chain height {}: {}.",
            parentHeader.getNumber(),
            previousValidators,
            parentHeader.getNumber() + 1,
            validatorsForHeight);
      }
    }
  }

  @Override
  public void roundExpired(final RoundExpiry expire) {
    if (currentRound.isEmpty()) {
      LOG.error(
          "Received Round timer expiry before round is created timerRound={}", expire.getView());
      return;
    }

    QbftRound qbftRound = currentRound.get();
    if (!expire.getView().equals(qbftRound.getRoundIdentifier())) {
      LOG.trace(
          "Ignoring Round timer expired which does not match current round. round={}, timerRound={}",
          qbftRound.getRoundIdentifier(),
          expire.getView());
      return;
    }

    doRoundChange(qbftRound.getRoundIdentifier().getRoundNumber() + 1);
  }

  private synchronized void doRoundChange(final int newRoundNumber) {

    if (currentRound.isPresent()
        && currentRound.get().getRoundIdentifier().getRoundNumber() >= newRoundNumber) {
      return;
    }
    LOG.debug(
        "Round has expired or changing based on RC quorum, creating PreparedCertificate and notifying peers. round={}",
        currentRound.get().getRoundIdentifier());
    // The prepared certificate of the round being abandoned is latched by startNewRound, which
    // covers this path and the two that do not pass through here.
    startNewRound(newRoundNumber);
    if (currentRound.isEmpty()) {
      LOG.info("Failed to start round ");
      return;
    }
    QbftRound qbftRoundNew = currentRound.get();

    // AERE stage E (b), E09 (2026-11-09; AIP-22 10.7): from H_e, chosen by the height of the new round, the own round change
    // is emitted in two steps and recorded and sent as built, or not at all (AERE-PQC-E-04): the seal-less fallback below
    // (multicastRoundChange(round, cert)) is not taken from H_e. Below H_e the code that follows, unchanged
    if (AerePqEcdsaFree.active(qbftRoundNew.getRoundIdentifier().getSequenceNumber())) {
      aereRoundChangeFromHe(qbftRoundNew.getRoundIdentifier());
      return;
    }

    RoundChange localRoundChange = null;
    try {
      final Optional<org.hyperledger.besu.consensus.common.bft.FalconSeal> roundChangeSeal =
          roundChangeSealFor(qbftRoundNew.getRoundIdentifier(), latestPreparedCertificate);
      localRoundChange =
          roundChangeSeal.isPresent()
              ? messageFactory.createRoundChange(
                  qbftRoundNew.getRoundIdentifier(), latestPreparedCertificate, roundChangeSeal)
              : messageFactory.createRoundChange(
                  qbftRoundNew.getRoundIdentifier(), latestPreparedCertificate);

      // Its possible the locally created RoundChange triggers the transmission of a NewRound
      // message - so it must be handled accordingly.
      handleRoundChangePayload(localRoundChange);
    } catch (final SecurityModuleException e) {
      LOG.warn("Failed to create signed RoundChange message.", e);
    }

    // THE SAME seal object goes on the wire. The transmitter re-creates the round-change, so
    // without this the local copy would be sealed and the wire copy not - the exact defect F84
    // measured on the PROPOSAL. And it must be the SAME object, not a second signing: Falcon
    // signatures are randomised, so a re-signed wire copy would differ from the local one byte for
    // byte. With the gate closed the OLD call is taken, call for call, so a node that emits
    // nothing new goes through the same calls as upstream.
    if (localRoundChange != null
        && localRoundChange.getSignedPayload().getPayload().getFalconSeal().isPresent()) {
      transmitter.multicastRoundChange(localRoundChange);
    } else {
      transmitter.multicastRoundChange(
          qbftRoundNew.getRoundIdentifier(), latestPreparedCertificate);
    }
  }

  /**
   * This node's own post-quantum seal for a ROUND-CHANGE it is about to emit, or empty on every
   * node where the emission gate ({@code aere.pq.roundChangePq.attachBlock}) is shut - which is
   * every node today. The prepared metadata goes INTO the signed message, so a seal from a bare
   * round-change cannot be replayed onto one that claims a prepared block.
   */
  Optional<org.hyperledger.besu.consensus.common.bft.FalconSeal> roundChangeSealFor(
      final ConsensusRoundIdentifier roundIdentifier,
      final Optional<PreparedCertificate> preparedCertificate) {
    final long height = roundIdentifier.getSequenceNumber();
    final long chainId =
        org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.config().chainId();
    final org.apache.tuweni.bytes.Bytes32 message =
        preparedCertificate.isPresent()
            ? org.hyperledger.besu.consensus.common.bft.PqAnchor.roundChangeMessage(
                chainId,
                height,
                roundIdentifier.getRoundNumber(),
                preparedCertificate.get().getRound(),
                preparedCertificate.get().getBlock().getHash().getBytes())
            : org.hyperledger.besu.consensus.common.bft.PqAnchor.roundChangeMessage(
                chainId, height, roundIdentifier.getRoundNumber());
    return org.hyperledger.besu.consensus.common.bft.FalconSealSupport.instance()
        .signRoundChange(height, message);
  }

  /**
   * AERE stage E (b), E09 (written 2026-11-09; AIP-22 10.7): this node's round change from H_e. Its ROUNDCHANGE-1 seal, then the
   * two steps (MessageFactory.emitRoundChange: empty slot, E, WIRE-1 signed once, the slot, the object decoded from the bytes);
   * only then is it recorded (handleRoundChangePayload, as today: it may start the round) and sent, as built. Without a seal its
   * height requires: neither recorded (no RoundChangeManager entry) nor sent, and AERE-PQC-E-04 once per height and type.
   * Package-private seal method ({@link #roundChangeSealFor}) so the E09 probe can inject a signer that returns nothing or throws.
   */
  private void aereRoundChangeFromHe(final ConsensusRoundIdentifier roundIdentifier) {
    final long h = roundIdentifier.getSequenceNumber();
    Optional<org.hyperledger.besu.consensus.common.bft.FalconSeal> seal;
    String failed = "this node holds no ROUNDCHANGE-1 (Falcon-512) seal for it";
    try {
      seal = roundChangeSealFor(roundIdentifier, latestPreparedCertificate);
    } catch (final RuntimeException e) {
      seal = Optional.empty();
      failed = "its ROUNDCHANGE-1 (Falcon-512) signing threw " + e;
    }
    final MessageFactory.StageEMessage<RoundChange> built =
        seal.isPresent()
            ? messageFactory.emitRoundChange(roundIdentifier, latestPreparedCertificate, seal.get())
            : MessageFactory.StageEMessage.notSent(failed);
    if (AerePqEcdsaFree.withholdUnsealed(
        h, AerePqEcdsaFree.MessageKind.ROUND_CHANGE, built.message().isPresent(), built.refusal())) {
      return;
    }
    final RoundChange own = built.message().get();
    // Its possible the locally created RoundChange triggers the transmission of a proposal - so it is handled first, as today
    handleRoundChangePayload(own);
    transmitter.multicastRoundChange(own);
  }

  @Override
  public void handleProposalPayload(final Proposal proposal) {
    LOG.trace("Received a Proposal Payload.");
    final MessageAge messageAge =
        determineAgeOfPayload(proposal.getRoundIdentifier().getRoundNumber());

    if (messageAge == MessageAge.PRIOR_ROUND) {
      LOG.trace("Received Proposal Payload for a prior round={}", proposal.getRoundIdentifier());
    } else {
      if (messageAge == MessageAge.FUTURE_ROUND) {
        if (!futureRoundProposalMessageValidator.validateProposalMessage(proposal)) {
          LOG.info("Received future Proposal which is illegal, no round change triggered.");
          return;
        }
        startNewRound(proposal.getRoundIdentifier().getRoundNumber());
      }
      currentRound.ifPresent(r -> r.handleProposalMessage(proposal));
    }
  }

  @Override
  public void handlePreparePayload(final Prepare prepare) {
    LOG.trace("Received a Prepare Payload.");
    actionOrBufferMessage(
        prepare,
        currentRound.isPresent() ? currentRound.get()::handlePrepareMessage : (ignore) -> {},
        RoundState::addPrepareMessage);
  }

  @Override
  public void handleCommitPayload(final Commit commit) {
    LOG.trace("Received a Commit Payload.");
    actionOrBufferMessage(
        commit,
        currentRound.isPresent() ? currentRound.get()::handleCommitMessage : (ignore) -> {},
        RoundState::addCommitMessage);
  }

  private <P extends Payload, M extends BftMessage<P>> void actionOrBufferMessage(
      final M qbftMessage,
      final Consumer<M> inRoundHandler,
      final BiConsumer<RoundState, M> buffer) {
    final MessageAge messageAge =
        determineAgeOfPayload(qbftMessage.getRoundIdentifier().getRoundNumber());
    if (messageAge == MessageAge.CURRENT_ROUND) {
      inRoundHandler.accept(qbftMessage);
    } else if (messageAge == MessageAge.FUTURE_ROUND) {
      final ConsensusRoundIdentifier msgRoundId = qbftMessage.getRoundIdentifier();
      final RoundState roundstate =
          futureRoundStateBuffer.computeIfAbsent(
              msgRoundId.getRoundNumber(), k -> roundStateCreator.apply(msgRoundId));
      buffer.accept(roundstate, qbftMessage);
    }
  }

  @Override
  public void handleRoundChangePayload(final RoundChange message) {
    final ConsensusRoundIdentifier targetRound = message.getRoundIdentifier();

    LOG.debug(
        "Round change from {}: block {}, round {}",
        message.getAuthor(),
        message.getRoundIdentifier().getSequenceNumber(),
        message.getRoundIdentifier().getRoundNumber());

    // The age check runs first, matching IbftBlockHeightManager. storeAndLogRoundChangeSummary
    // validates the message - which for a RoundChange carrying a block means executing every
    // transaction in it - so running it ahead of this early return spent a full block execution on
    // a message the node is about to discard, purely to feed a diagnostic that by its own comment
    // only logs anything once the chain has stalled.
    final MessageAge messageAge =
        determineAgeOfPayload(message.getRoundIdentifier().getRoundNumber());
    if (messageAge == MessageAge.PRIOR_ROUND) {
      LOG.debug("Received RoundChange Payload for a prior round. targetRound={}", targetRound);
      return;
    }

    // Validate exactly once. Both the diagnostic summary and the append below used to validate
    // independently, with nothing cached between them, so an accepted RoundChange carrying a block
    // cost two full block executions rather than one.
    if (!roundChangeManager.isMessageValid(message)) {
      LOG.info("RoundChange message was invalid.");
      return;
    }

    // Diagnostic logging (only logs anything if the chain has stalled)
    roundChangeManager.storeAndLogValidatedRoundChangeSummary(message);

    final Optional<Collection<RoundChange>> result =
        roundChangeManager.appendValidatedRoundChangeMessage(message);

    if (!isEarlyRoundChangeEnabled) {
      if (result.isPresent()) {
        LOG.debug(
            "Received sufficient RoundChange messages to change round to targetRound={}",
            targetRound);
        if (messageAge == MessageAge.FUTURE_ROUND) {
          startNewRound(targetRound.getRoundNumber());
        }

        final RoundChangeArtifacts roundChangeMetadata = RoundChangeArtifacts.create(result.get());

        if (finalState.isLocalNodeProposerForRound(targetRound)) {
          if (currentRound.isEmpty()) {
            startNewRound(0);
          }
          currentRound
              .get()
              .startRoundWith(roundChangeMetadata, TimeUnit.MILLISECONDS.toSeconds(clock.millis()));
        }
      }
    } else {

      if (currentRound.isEmpty()) {
        startNewRound(0);
      }
      int currentRoundNumber = currentRound.get().getRoundIdentifier().getRoundNumber();
      // If this node is proposer for the current round, check if quorum is achieved for RC messages
      // aiming this round
      if (targetRound.getRoundNumber() == currentRoundNumber
          && finalState.isLocalNodeProposerForRound(targetRound)
          && result.isPresent()) {

        final RoundChangeArtifacts roundChangeMetadata = RoundChangeArtifacts.create(result.get());

        currentRound
            .get()
            .startRoundWith(roundChangeMetadata, TimeUnit.MILLISECONDS.toSeconds(clock.millis()));
      }

      // check if f+1 RC messages for future rounds are received
      QbftRound qbftRound = currentRound.get();
      Optional<Integer> nextHigherRound =
          roundChangeManager.futureRCQuorumReceived(qbftRound.getRoundIdentifier());
      if (nextHigherRound.isPresent()) {
        LOG.info(
            "Received sufficient RoundChange messages to change round to targetRound={}",
            nextHigherRound.get());
        doRoundChange(nextHigherRound.get());
      }
    }
  }

  private void startNewRound(final int roundNumber) {
    LOG.debug("Starting new round {}", roundNumber);

    // Latch the outgoing round's prepared certificate before currentRound is replaced below.
    //
    // This capture used to live solely in doRoundChange, but startNewRound is also reached from
    // the future-round-proposal path and the round-change-quorum path (the latter being the
    // default, as --Xqbft-enable-early-round-change defaults to false). Neither passes through
    // doRoundChange, so a validator that had prepared a block and then advanced by either route
    // discarded the RoundState holding that fact and reported no prepared certificate in its next
    // RoundChange.
    //
    // That matters beyond under-reporting: QBFT's safety argument requires that any 2f+1
    // round-change set intersects the 2f+1 set that prepared a block in at least one honest
    // member, whose report binds the next proposer to re-propose that block. An honest node that
    // has forgotten its certificate fills its slot in that intersection while contributing
    // nothing - the exact case the argument exists to exclude.
    //
    // Rounds advance monotonically, so an outgoing round's certificate is never older than the
    // one already latched and overwriting is correct.
    currentRound
        .flatMap(QbftRound::constructPreparedCertificate)
        .ifPresent(certificate -> latestPreparedCertificate = Optional.of(certificate));

    // validate the current round
    if (futureRoundStateBuffer.containsKey(roundNumber)) {
      currentRound =
          Optional.of(
              roundFactory.createNewRoundWithState(
                  parentHeader, futureRoundStateBuffer.get(roundNumber)));
      futureRoundStateBuffer.keySet().removeIf(k -> k <= roundNumber);
    } else {
      currentRound = Optional.of(roundFactory.createNewRound(parentHeader, roundNumber));
    }
    // discard roundChange messages from the current and previous rounds
    roundChangeManager.discardRoundsPriorTo(currentRound.get().getRoundIdentifier());
  }

  @Override
  public long getChainHeight() {
    return parentHeader.getNumber() + 1;
  }

  @Override
  public QbftBlockHeader getParentBlockHeader() {
    return parentHeader;
  }

  private MessageAge determineAgeOfPayload(final int messageRoundNumber) {
    final int currentRoundNumber =
        currentRound.map(r -> r.getRoundIdentifier().getRoundNumber()).orElse(-1);
    if (messageRoundNumber > currentRoundNumber) {
      return MessageAge.FUTURE_ROUND;
    } else if (messageRoundNumber == currentRoundNumber) {
      return MessageAge.CURRENT_ROUND;
    }
    return MessageAge.PRIOR_ROUND;
  }

  @Override
  public Optional<QbftRound> getCurrentRound() {
    return currentRound;
  }

  @Override
  public Optional<RoundChangeManager> getRoundChangeManager() {
    return Optional.of(roundChangeManager);
  }

  /** The enum Message age. */
  public enum MessageAge {
    /** Prior round message age. */
    PRIOR_ROUND,
    /** Current round message age. */
    CURRENT_ROUND,
    /** Future round message age. */
    FUTURE_ROUND
  }
}
