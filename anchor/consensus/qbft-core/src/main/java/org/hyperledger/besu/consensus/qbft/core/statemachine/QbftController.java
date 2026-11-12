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
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0003-aere-pq-anchor.patch.
 */
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.hyperledger.besu.consensus.qbft.core.validation.ValidatorUtil.isMsgForCurrentHeight;
import static org.hyperledger.besu.consensus.qbft.core.validation.ValidatorUtil.isMsgForFutureChainHeight;
import static org.hyperledger.besu.consensus.qbft.core.validation.ValidatorUtil.isMsgFromKnownValidator;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.events.BlockTimerExpiry;
import org.hyperledger.besu.consensus.common.bft.events.RoundExpiry;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.statemachine.FutureMessageBuffer;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.QbftMessageDecoder;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftEventHandler;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftNewChainHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidator;
import org.hyperledger.besu.consensus.qbft.core.validation.RoundChangeMessageValidator;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** The Qbft controller. */
public class QbftController implements QbftEventHandler {

  private static final Logger LOG = LoggerFactory.getLogger(QbftController.class);
  private final QbftBlockchain blockchain;
  private final QbftFinalState finalState;
  private final FutureMessageBuffer<QbftMessage> futureMessageBuffer;
  private final QbftGossiper gossiper;
  private final MessageTracker duplicateMessageTracker;
  private final AtomicBoolean started = new AtomicBoolean(false);
  private final QbftBlockCodec blockEncoder;
  private final QbftMessageDecoder messageDecoder = new QbftMessageDecoder();
  private BaseQbftBlockHeightManager currentHeightManager;
  private final QbftBlockHeightManagerFactory qbftBlockHeightManagerFactory;
  // AERE D-611 (2026-11-07): heights started on the head because an event of the current height (a discarded timer of it,
  // or a message of a later height) found that height already on the chain
  private final AtomicLong aereHeadRestarts = new AtomicLong();

  /**
   * Instantiates a new Qbft controller.
   *
   * @param blockchain the blockchain
   * @param finalState the qbft final state
   * @param qbftBlockHeightManagerFactory the qbft block height manager factory
   * @param gossiper the gossiper
   * @param duplicateMessageTracker the duplicate message tracker
   * @param futureMessageBuffer the future message buffer
   * @param blockEncoder the block encoder
   */
  public QbftController(
      final QbftBlockchain blockchain,
      final QbftFinalState finalState,
      final QbftBlockHeightManagerFactory qbftBlockHeightManagerFactory,
      final QbftGossiper gossiper,
      final MessageTracker duplicateMessageTracker,
      final FutureMessageBuffer<QbftMessage> futureMessageBuffer,
      final QbftBlockCodec blockEncoder) {

    this.blockchain = blockchain;
    this.finalState = finalState;
    this.futureMessageBuffer = futureMessageBuffer;
    this.gossiper = gossiper;
    this.duplicateMessageTracker = duplicateMessageTracker;
    this.qbftBlockHeightManagerFactory = qbftBlockHeightManagerFactory;
    this.blockEncoder = blockEncoder;
  }

  private void handleMessage(final QbftMessage message, final boolean isReplayed) {
    final BftMessage<?> bftMessage = messageDecoder.decode(message, blockEncoder);
    // AERE D-611: a message of a height above the current one, while the current height is already on the chain (a full queue
    // also drops the height's timers); before the switch, so the message is handed to the height manager started here
    if (started.get() && bftMessage.getRoundIdentifier().getSequenceNumber() > getCurrentChainHeight()) {
      aereStartOnHeadIfBehind("message of a later height");
    }
    switch (bftMessage) {
      case Proposal proposal ->
          consumeMessage(
              message, proposal, currentHeightManager::handleProposalPayload, isReplayed);
      case Prepare prepare ->
          consumeMessage(message, prepare, currentHeightManager::handlePreparePayload, isReplayed);
      case Commit commit ->
          consumeMessage(message, commit, currentHeightManager::handleCommitPayload, isReplayed);
      case RoundChange roundChange ->
          consumeMessage(
              message, roundChange, currentHeightManager::handleRoundChangePayload, isReplayed);
      default ->
          throw new IllegalArgumentException(
              String.format(
                  "Received message with messageCode=%d does not conform to any recognised QBFT message structure",
                  message.getData().getCode()));
    }
  }

  private void createNewHeightManager(final QbftBlockHeader parentHeader) {
    currentHeightManager = qbftBlockHeightManagerFactory.create(parentHeader);
  }

  private BaseQbftBlockHeightManager getCurrentHeightManager() {
    return currentHeightManager;
  }

  /**
   * Get the current chain height.
   *
   * @return the current chain height
   */
  public long getCurrentChainHeight() {
    return getCurrentHeightManager().getChainHeight();
  }

  /**
   * Get the current message validator.
   *
   * @return the current message validator, or empty if no round is active
   */
  public Optional<MessageValidator> getCurrentMessageValidator() {
    return getCurrentHeightManager()
        .getCurrentRound()
        .map(QbftRound::getRoundState)
        .map(RoundState::getValidator);
  }

  /**
   * Get the current round change message validator.
   *
   * @return the current round change message validator, or empty if not available
   */
  public Optional<RoundChangeMessageValidator> getCurrentRoundChangeMessageValidator() {
    return getCurrentHeightManager()
        .getRoundChangeManager()
        .map(RoundChangeManager::getRoundChangeMessageValidator);
  }

  /* Replace the current height manager with a no-op height manager. */
  private void stopCurrentHeightManager(final QbftBlockHeader parentHeader) {
    currentHeightManager = qbftBlockHeightManagerFactory.createNoOpBlockHeightManager(parentHeader);
  }

  @Override
  public void start() {
    if (started.compareAndSet(false, true)) {
      startNewHeightManager(blockchain.getChainHeadHeader());
    } else {
      // In normal circumstances the height manager should only be started once. If the caller
      // has stopped the height manager (e.g. while sync completes) they must call stop() before
      // starting the height manager again.
      throw new IllegalStateException(
          "Attempt to start new height manager without stopping previous manager");
    }
  }

  @Override
  public void stop() {
    if (started.compareAndSet(true, false)) {
      stopCurrentHeightManager(blockchain.getChainHeadHeader());
      LOG.debug("QBFT height manager stop");
    }
  }

  @Override
  public void handleMessageEvent(final QbftReceivedMessageEvent msg) {
    final MessageData data = msg.getMessage().getData();
    if (!duplicateMessageTracker.hasSeenMessage(data)) {
      duplicateMessageTracker.addSeenMessage(data);
      handleMessage(msg.getMessage(), false);
    } else {
      LOG.trace("Discarded duplicate message");
    }
  }

  /**
   * Consume message.
   *
   * @param <P> the type parameter of BftMessage
   * @param message the message
   * @param bftMessage the bft message
   * @param handleMessage the handle message
   * @param isReplayed the message is being replayed
   */
  protected <P extends BftMessage<?>> void consumeMessage(
      final QbftMessage message,
      final P bftMessage,
      final Consumer<P> handleMessage,
      final boolean isReplayed) {
    LOG.trace("Received BFT {} message", bftMessage.getClass().getSimpleName());
    // AERE D-412 rule D (step 3): the decision-evidence collector sees every message of the window
    // (D, D+W] BEFORE the height guard and the round filters below, so it also holds commits of old
    // rounds and messages beyond the future-message buffer. Inert below H_ev and without rule D.
    AereDecidedHook.current().observe(bftMessage, message);

    // Discard all messages which target the BLOCKCHAIN height (which SHOULD be 1 less than
    // the currentHeightManager, but CAN be the same directly following import).
    if (bftMessage.getRoundIdentifier().getSequenceNumber()
        <= blockchain.getChainHeadBlockNumber()) {
      // AERE D-227: before the message dies here, keep its Falcon seal if it is still useful.
      pqSalvageLateSeal(bftMessage);
      // AERE D-412 rule D: a RoundChange for a height this node already decided is answered with the
      // raw commits of that decision (the echo), so validators that missed them can decide too.
      AereDecidedHook.current().echoIfRoundChange(bftMessage);
      LOG.debug(
          "Discarding a message which targets a height {} not above current chain height {}.",
          bftMessage.getRoundIdentifier().getSequenceNumber(),
          blockchain.getChainHeadBlockNumber());
      return;
    }

    if (processMessage(bftMessage, message)) {
      gossiper.send(message, isReplayed);
      handleMessage.accept(bftMessage);
    }
  }

  /**
   * AERE D-227 (2026-08-14): keep the Falcon seal of a Commit that arrives AFTER its block was
   * imported, instead of discarding it with the message.
   *
   * <p>Why this exists, measured on chain 2800: a block imports on the quorum-th Commit, and the
   * Commits of the slowest validators consistently arrive tens of milliseconds later - after the
   * height gate above starts discarding them. Their Falcon seals never reached the seal cache, so
   * the proposer of the NEXT block (which reads the cache roughly half a block-period later, plenty
   * of time) could never carry them. Seal circulation measured per signer: the two slowest-disk
   * nodes appeared in 3% and 14% of other proposers' certificates while appearing in 100% of their
   * own. The ECDSA path is unaffected either way - by the time a Commit reaches this branch its
   * block is already imported.
   *
   * <p>What is deliberately NOT relaxed: the message itself still dies. Only the seal is copied
   * out, and only when ALL of the following hold: the message is a Commit carrying a seal, its
   * height is EXACTLY the chain head (an older seal can never be asked for again), its digest is
   * the head's own hash (a losing round or a fork sibling is not ours to keep), and its author is
   * a known validator (so a non-validator peer cannot write into the cache). A seal that lies
   * about its signer index still cannot reach a header: the producer Falcon-verifies every cached
   * seal against the anchored registry before carrying it.
   */
  private void pqSalvageLateSeal(final BftMessage<?> bftMessage) {
    if (!(bftMessage instanceof Commit commit)) {
      return;
    }
    final Optional<FalconSeal> seal = commit.getFalconSeal();
    if (seal.isEmpty()) {
      return;
    }
    final long head = blockchain.getChainHeadBlockNumber();
    if (commit.getRoundIdentifier().getSequenceNumber() != head) {
      return;
    }
    final QbftBlockHeader headHeader = blockchain.getChainHeadHeader();
    final int round = commit.getRoundIdentifier().getRoundNumber();
    final List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> extras =
        commit.getExtraSeals();
    // AERE 1(b) (2026-10-01, section 3.1 F): from H_r - 1 the salvage keeps the late Commit of ANY round. Round 0's
    // digest is the head's on-chain hash and goes straight under (n, hash, 0); a round r > 0 names the head's digest
    // AT r, which this controller cannot rebuild from a header, so its seals are held aside under that digest and
    // moved under (n, hash, r) by the producer of the next block, which rebuilds the digest of each round from the
    // header (PqAnchorProducer, resolvePending), before it reads the rounds. Below H_r: the salvage of before, round
    // 0 only, call by call (J17).
    if (PqAnchorProducer.commitSealFormAt(PqAnchorProducer.config(), head)
        == PqAnchorProducer.CommitSealForm.ROUND_BOUND) {
      if (!finalState.getValidators().contains(commit.getAuthor())) {
        return;
      }
      if (round == 0 && commit.getDigest().equals(headHeader.getHash())) {
        PqSealCache.instance().record(head, headHeader.getHash(), 0, List.of(seal.get()));
        if (!extras.isEmpty()) {
          PqSealCache.instance().recordExtras(head, headHeader.getHash(), 0, extras);
        }
      } else if (round > 0) {
        PqSealCache.instance()
            .recordPendingRound(head, commit.getDigest(), round, commit.getAuthor(), List.of(seal.get()), extras);
      }
      LOG.trace("AERE D-227: salvaged a late Falcon seal of round {} for imported block {}", round, head);
      return;
    }
    if (!commit.getDigest().equals(headHeader.getHash())) {
      return;
    }
    if (!finalState.getValidators().contains(commit.getAuthor())) {
      return;
    }
    PqSealCache.instance().record(head, headHeader.getHash(), round, List.of(seal.get()));
    // D-339 (2026-09-04): the hybrid extras ride the SAME late commits, and until today this path
    // dropped them. The anchor needs K seals of EVERY scheme, so a salvaged Falcon seal without its
    // SLH-DSA twin still left the proposer short and the anchor still lost its round.
    if (!extras.isEmpty()) {
      PqSealCache.instance().recordExtras(head, headHeader.getHash(), round, extras);
    }
    LOG.trace("AERE D-227: salvaged a late Falcon seal for imported block {}", head);
  }

  @Override
  public void handleNewBlockEvent(final QbftNewChainHead newChainHead) {
    final QbftBlockHeader newBlockHeader = newChainHead.newChainHeadHeader();
    // AERE D-412 rule D: from H_ev only the decided head D starts a height; a canonical head above D
    // is provisional (it may be a block one key forged) and must not move this node's consensus.
    if (AereDecidedHook.current().ignoresNewHead(newBlockHeader)) {
      LOG.debug(
          "AERE D-412: new chain head {} ({}) is not the decided head; consensus stays where it is",
          newBlockHeader.getNumber(),
          newBlockHeader.getHash());
      return;
    }
    final QbftBlockHeader currentMiningParent = getCurrentHeightManager().getParentBlockHeader();
    LOG.debug(
        "New chain head detected (block number={})," + " currently mining on top of {}.",
        newBlockHeader.getNumber(),
        currentMiningParent.getNumber());
    if (newBlockHeader.getNumber() < currentMiningParent.getNumber()) {
      LOG.trace(
          "Discarding NewChainHead event, was for previous block height. chainHeight={} eventHeight={}",
          currentMiningParent.getNumber(),
          newBlockHeader.getNumber());
      return;
    }

    if (newBlockHeader.getNumber() == currentMiningParent.getNumber()) {
      if (newBlockHeader.getHash().equals(currentMiningParent.getHash())) {
        LOG.trace(
            "Discarding duplicate NewChainHead event. chainHeight={} newBlockHash={} parentBlockHash={}",
            newBlockHeader.getNumber(),
            newBlockHeader.getHash(),
            currentMiningParent.getHash());
      } else {
        LOG.error(
            "Subsequent NewChainHead event at same block height indicates chain fork. chainHeight={}",
            currentMiningParent.getNumber());
      }
      return;
    }
    startNewHeightManager(newBlockHeader);
  }

  @Override
  public void handleBlockTimerExpiry(final BlockTimerExpiry blockTimerExpiry) {
    final ConsensusRoundIdentifier roundIdentifier = blockTimerExpiry.getRoundIdentifier();
    // Discard block timer events that target a height already on the blockchain (e.g., block
    // was imported via peer sync while the timer was pending). Same guard as handleRoundExpiry.
    if (roundIdentifier.getSequenceNumber() <= blockchain.getChainHeadBlockNumber()) {
      LOG.debug("Discarding a block-timer which targets a height not above current chain height.");
      // AERE D-611: if the CURRENT height is the one already on the chain, the height on the head is started
      aereStartOnHeadIfBehind("block timer");
      return;
    }
    if (isMsgForCurrentHeight(roundIdentifier, getCurrentChainHeight())) {
      getCurrentHeightManager().handleBlockTimerExpiry(roundIdentifier);
    } else {
      LOG.trace(
          "Block timer event discarded as it is not for current block height chainHeight={} eventHeight={}",
          getCurrentHeightManager().getChainHeight(),
          roundIdentifier.getSequenceNumber());
    }
  }

  @Override
  public void handleRoundExpiry(final RoundExpiry roundExpiry) {
    // Discard all messages which target the BLOCKCHAIN height (which SHOULD be 1 less than
    // the currentHeightManager, but CAN be the same directly following import).
    if (roundExpiry.getView().getSequenceNumber() <= blockchain.getChainHeadBlockNumber()) {
      LOG.debug("Discarding a round-expiry which targets a height not above current chain height.");
      // AERE D-611: if the CURRENT height is the one already on the chain, the height on the head is started
      aereStartOnHeadIfBehind("round expiry");
      return;
    }

    if (isMsgForCurrentHeight(roundExpiry.getView(), getCurrentChainHeight())) {
      getCurrentHeightManager().roundExpired(roundExpiry);
    } else {
      LOG.trace(
          "Round expiry event discarded as it is not for current block height chainHeight={} eventHeight={}",
          getCurrentHeightManager().getChainHeight(),
          roundExpiry.getView().getSequenceNumber());
    }
  }

  /**
   * AERE D-611 (2026-11-07): an event of the current height (a discarded timer of it, or a message of a later height) found that
   * height already on the chain; the height on the head is started now, through the path a new chain head takes.
   *
   * <p>Measured on 28099 (2026-11-07, D-609 rehearsal, DEBUG on this class): after a sync the mining coordinator restarts this
   * controller on the old decided head D, and its event loop starts the event queue only a few milliseconds later; until then the
   * queue drops every event but a block timer (BftEventQueue.add). D moved in exactly that window (the import that ended the sync
   * also gave Q1 its stored block), its new chain head was dropped, the height's block timer was then discarded as "not above
   * current chain height", and with an exact quorum nothing ever started a round again.
   *
   * <p>Called from the two places a timer of the current height is discarded and for every message of a height above the current
   * one: a dead height is found at the first such event after the head moved. What it does not cover, written so it is not read
   * as more: a full queue (BftEventQueue.add, "Queue size exceeded") drops timers and messages alike, so a dead height whose timers
   * were all dropped is started only by the next message of a later height that the queue takes; while no such message arrives
   * (no other validator above the dead height) it stays dead, as before.
   *
   * <p>A height is never started twice, nor below the head: nothing happens unless the current height's parent is strictly below
   * the head, and the head is handed to {@link #handleNewBlockEvent}, with its guards (under rule D only D starts a height; a head
   * at or below the current parent starts nothing). The head is the one the height guards measure: under rule D, D.
   *
   * @param what the event that found the height on the chain, for the log
   */
  private void aereStartOnHeadIfBehind(final String what) {
    if (!started.get()) {
      return;
    }
    final QbftBlockHeader head = blockchain.getChainHeadHeader();
    // the parent through the chain height (parent + 1), not getParentBlockHeader: called for every message of a later height, the
    // check asks the height manager nothing the controller does not already ask it (the upstream QbftControllerTest verifies that)
    final long parent = getCurrentChainHeight() - 1;
    if (parent >= head.getNumber()) {
      return;
    }
    handleNewBlockEvent(new QbftNewChainHead(head));
    if (getCurrentHeightManager().getParentBlockHeader().getNumber() == head.getNumber()) {
      aereHeadRestarts.incrementAndGet();
      LOG.info(
          "AERE D-611: a {} found height {} already on the chain (head {}); the height on the head is started",
          what,
          parent + 1,
          head.getNumber());
    }
  }

  /**
   * AERE D-611: heights started on the head because an event of the current height (a discarded timer of it, or a message of a
   * later height) found that height already on the chain.
   *
   * @return the count
   */
  public long aereHeadRestarts() {
    return aereHeadRestarts.get();
  }

  private void startNewHeightManager(final QbftBlockHeader parentHeader) {
    createNewHeightManager(parentHeader);
    final long newChainHeight = getCurrentHeightManager().getChainHeight();
    final List<QbftMessage> aereBuffered =
        futureMessageBuffer.retrieveMessagesForHeight(newChainHeight);
    aereBuffered.forEach(msg -> handleMessage(msg, true));
    // AERE D-412 rule D: the future-message buffer keeps only futureMessagesMaxDistance heights; the
    // messages of this height it did not keep are replayed from the collector's raw store.
    AereDecidedHook.current().replay(newChainHeight, aereBuffered).forEach(msg -> handleMessage(msg, true));
  }

  private boolean processMessage(final BftMessage<?> msg, final QbftMessage rawMsg) {
    final ConsensusRoundIdentifier msgRoundIdentifier = msg.getRoundIdentifier();
    if (isMsgForCurrentHeight(msg, getCurrentChainHeight())) {
      return isMsgFromKnownValidator(msg, finalState.getValidators())
          && finalState.isLocalNodeValidator();
    } else if (isMsgForFutureChainHeight(msg, getCurrentChainHeight())) {
      LOG.trace("Received message for future block height round={}", msgRoundIdentifier);
      futureMessageBuffer.addMessage(msgRoundIdentifier.getSequenceNumber(), rawMsg);
    } else {
      LOG.trace(
          "BFT message discarded as it is from a previous block height messageType={} chainHeight={} eventHeight={}",
          msg.getMessageType(),
          getCurrentHeightManager().getChainHeight(),
          msgRoundIdentifier.getSequenceNumber());
    }
    return false;
  }
}
