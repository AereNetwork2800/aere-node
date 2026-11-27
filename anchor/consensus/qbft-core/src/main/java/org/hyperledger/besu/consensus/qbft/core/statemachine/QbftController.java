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

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqSealed;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.events.BlockTimerExpiry;
import org.hyperledger.besu.consensus.common.bft.events.RoundExpiry;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.statemachine.FutureMessageBuffer;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.AereStageEMessages;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.QbftMessageDecoder;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftEventHandler;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftNewChainHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.consensus.qbft.core.validation.AerePreparedBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidator;
import org.hyperledger.besu.consensus.qbft.core.validation.RoundChangeMessageValidator;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;

import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;

import org.apache.tuweni.bytes.Bytes32;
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
  // AERE E04 (2026-11-04, AIP-22 10.6 entry 10): the refusals that depend on the bytes alone, in a set of their own (bounded, so a
  // flood of garbage flushes only this set, never the keys of admitted frames)
  static final int AERE_REFUSED_BYTES_LIMIT = 1024;
  private static final long AERE_LINE_INTERVAL_MILLIS = 60_000L;
  private final MessageTracker aereRefusedBytes = new MessageTracker(AERE_REFUSED_BYTES_LIMIT);
  private final Map<String, Long> aereLastLine = new HashMap<>();
  private final Map<String, Long> aereSilent = new HashMap<>();
  private long aereRoundRefused;
  private long aerePreparedRefused;
  private long aerePastDropped;
  private long aereQuotaRefused;
  private long aereCollectorQuotaRefused;
  private long aereBufferQuotaRefused;
  private long aereLateSealRefused;
  private long aereStateRepeats;
  // set by consumeMessage for the message in hand (the controller runs on the single BFT event thread)
  private boolean aereCollectorQuota;
  // AERE E04, the repair of finding R1-1 of the review of 2026-11-04 (AIP-22 10.6 entry 10): the frames judged and NOT admitted for
  // a reason that depends on state (a quota, the window, the set, a handler that threw), each with the state generation it was judged
  // in. A copy of such a frame is judged again only once the generation moved (a new head, room freed behind the hook or in the
  // buffer, another set); until then it is dropped before decoding, as -2f dropped every copy. Bounded: a flood of distinct refused
  // frames evicts only this set's oldest entries (each such copy is then judged again, as before this repair).
  static final int AERE_REFUSED_STATE_LIMIT = 4096;
  private final LinkedHashMap<Hash, AereJudged> aereRefusedState = new LinkedHashMap<>();
  private long aereHeads;
  // AERE D-606 (2026-11-07): the blocks of the height in progress this controller knows (the validated proposal of a round of it),
  // the set after each of them read through aereSetAfter (the vote tally after the block), and a generation that grows whenever
  // what is known changes (read by the R1-1 state); bounded per height
  static final int AERE_KNOWN_BLOCKS_LIMIT = 8;
  private Function<QbftBlockHeader, Collection<Address>> aereSetAfter;
  private final LinkedHashMap<Hash, QbftBlockHeader> aereKnownBlocks = new LinkedHashMap<>();
  private long aereKnownHeight = Long.MIN_VALUE;
  private long aereKnown;
  private long aereJoiningAt = -1L;
  private Set<Address> aereJoiningSet = Set.of();
  // what the frame in hand became (0 nothing, 1 admitted, 2 refused on its bytes); read by handleMessageEvent
  private int aereSettled;
  private long aereLastSummary;
  private String aereLastSummaryText = "";
  // AERE stage E (b), E11 (2026-11-11; AIP-22 10.8): the receive path from H_e. A RoundChange round outside [1, 1000] is refused at
  // the gate (step 2; below H_e at validation, D-434); the record of admitted messages per verified author and the relay gate per
  // author (10.8 "The relay", "The record of admitted messages"); the refusals counted under the fixed set of named reasons and
  // logged once per reason per interval (never one line per message, D-366); the memo of positive verdicts (installed by the
  // builder, pruned here). The H_e message in hand (decoded, outer author verified) is read by aereAdmitted; the controller runs on
  // the single BFT event thread.
  static final int AERE_ROUND_CHANGE_MAX = 1000;
  // the union of the windows of 10.8 step 1 below the chain head: the echo window [D - W, D], W = 256, and the LIVE heights
  static final long AERE_WINDOWS_BELOW = 258L;
  private static final QbftGossiper AERE_SILENT =
      new QbftGossiper() {
        @Override
        public void send(final QbftMessage message, final boolean isReplay) {}

        @Override
        public void send(final QbftMessage message, final boolean isReplay, final Address author) {}
      };
  // AERE stage E (b), E13 (2026-11-22; AIP-22 10.8 "The relay", its last paragraph): charging repetitions to a peer needs the
  // relay deduplication sized, per author, at the relay bound per author, not at what an honest author relays (else a Byzantine
  // author rotates its own entries and has honest peers relay its old messages again, charged to them as repetitions): 2 claims x
  // (3 x 1,025 rounds for Proposal, Prepare and Commit, and 1,000 for RoundChange) = 8,150 for the height in progress, the only
  // height this client relays (the Besu form)
  static final int AERE_RELAY_PER_AUTHOR =
      AereRelayGate.CLAIMS_PER_ROUND * (3 * (AereRoundGate.MAX_ROUND + 1) + AERE_ROUND_CHANGE_MAX);
  private final AereRelayGate aereRelayGate = new AereRelayGate(AERE_RELAY_PER_AUTHOR);
  private final AereAdmittedRecord aereAdmittedRecord = new AereAdmittedRecord();
  private final long[] aereE11Refused = new long[AereRelayGate.Reason.values().length];
  private final Map<AereRelayGate.Reason, Long> aereE11LastLine = new EnumMap<>(AereRelayGate.Reason.class);
  private final Map<AereRelayGate.Reason, Long> aereE11Silent = new EnumMap<>(AereRelayGate.Reason.class);
  private AereVerificationMemo aereMemo;
  private long aereRefusedBytesHits;
  private BftMessage<?> aereInHand;
  // AERE stage E (b), E13 (2026-11-22; AIP-22 10.8 "A per-peer rate bound", "Charged to the author", "Before H_e"): the bound on
  // what one peer, and from H_e one author, may cost this node per interval (AerePeerBound). The connection of the frame in hand
  // (null for a frame of no peer, and at every replay: a replayed message was counted when it arrived); the clock (the proofs
  // set it); whether the registry of this node is PENDING (D-358) and whether this node is far behind (the builder wires both):
  // while either holds this node judges nothing, and its state refusals are counted and charged to nobody.
  private AerePeerBound aereBound = new AerePeerBound();
  private Object aerePeerInHand;
  private LongSupplier aereClock = System::currentTimeMillis;
  private BooleanSupplier aereRegistryPending = () -> false;
  private BooleanSupplier aereNodeBehind = () -> false;
  private long aereBoundLastLine;
  private long aereBoundLastActivity = -1L;

  /** The state a frame was judged in: the generation and the identity of the validator set. */
  private record AereJudged(long generation, int set) {}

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
    // AERE stage E (b), E04 (2026-11-04; AIP-22 10.6 entries 15 and 10, 10.11 (11) (b)): read before decoding, so before any
    // ECDSA recovery. A Proposal, Prepare or Commit of a round outside [0, 1024] is dropped here, not relayed, and its bytes are
    // remembered in the set of byte refusals (it depends on the bytes alone); a message of a height below the chain head that no
    // consumer wants (outside the rule-D windows) is dropped before it costs a verification. Both act at every height, from the
    // delivery of the binary (no honest message carries such a round; a past height outside every window is never asked again).
    final AereRoundGate.View view = AereRoundGate.peek(message);
    if (view != null && AereRoundGate.roundOutOfRange(view)) {
      aereRefuseBytes(message, "dropped, not relayed: round " + view.round + " of a " + AereRoundGate.typeName(view.code) + " is outside [0, " + AereRoundGate.MAX_ROUND + "]", false);
      aereCharge(AereRelayGate.Reason.ROUND, false, AerePqEcdsaFree.active(view.height));
      return;
    }
    if (view != null
        && !isReplayed
        && view.height < blockchain.getChainHeadBlockNumber()
        && !AereDecidedHook.current().wantsPastHeight(view.code, view.height)) {
      aerePastDropped++;
      LOG.trace("AERE E04: a message of past height {} outside every window dropped before decoding", view.height);
      aereCharge(AereRelayGate.Reason.WINDOW, false, AerePqEcdsaFree.active(view.height));
      return;
    }
    // AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 steps 1 and 2, before any Falcon-512 verification and before any relay): a
    // message of height H_e or above outside every window of the consumers is dropped undecoded (a refusal of state: not
    // remembered), and a RoundChange of a round outside [1, 1000] is refused on its bytes. Below H_e (and with H_e unset) neither
    // runs: the binary judges as the one with group (i).
    final boolean aereHe = view != null && AerePqEcdsaFree.active(view.height);
    if (aereHe && aereOutsideEveryWindow(view)) {
      aereE11Refuse(AereRelayGate.Reason.WINDOW, "a message of height " + view.height + " outside every window, dropped undecoded");
      aereCharge(AereRelayGate.Reason.WINDOW, false, true);
      return;
    }
    // AERE stage E (b), review of E11 (finding 2, written 2026-11-12; AIP-22 10.8 step 1): a Proposal or a Prepare of the chain head
    // (D under rule D) enters no window either: (d) admits only Commits, the echo only RoundChanges, the collector only heights above
    // D, and E04 above drops the heights below the head. From H_e it is dropped here, undecoded and before any verification (a refusal
    // of state, not remembered); a Commit or a RoundChange of the head goes on to its window (the salvage of D-227, the echo)
    if (aereHe
        && (view.code == QbftV1.PROPOSAL || view.code == QbftV1.PREPARE)
        && view.height <= blockchain.getChainHeadBlockNumber()) {
      aereE11Refuse(
          AereRelayGate.Reason.WINDOW,
          "a " + AereRoundGate.typeName(view.code) + " of height " + view.height + " at or below the chain head, dropped undecoded");
      aereCharge(AereRelayGate.Reason.WINDOW, false, true);
      return;
    }
    if (aereHe && view.code == QbftV1.ROUND_CHANGE && (view.round < 1 || view.round > AERE_ROUND_CHANGE_MAX)) {
      aereRememberRefusedBytes(message);
      aereE11Refuse(AereRelayGate.Reason.ROUND, "a round change of round " + view.round + " is outside [1, " + AERE_ROUND_CHANGE_MAX + "]");
      aereCharge(AereRelayGate.Reason.ROUND, false, true);
      return;
    }
    final BftMessage<?> bftMessage;
    try {
      // E11: from H_e the decoder checks the form only; the row (step 3), the nested lists (step 4) and the outer seals (step 5)
      // follow in aereDecodeFromHe, nested seals only for the engine of the height in progress (consumeMessage)
      // AERE D-620 g5j7 (adapted): below H_e the certificate lists are capped at the bound N of the height (aereCapBelowHe)
      bftMessage =
          aereHe
              ? aereDecodeFromHe(message, isReplayed)
              : messageDecoder.decode(message, blockEncoder, aereCapBelowHe(message, view));
    } catch (final RuntimeException e) {
      // a frame the decoder refuses depends on its bytes alone: remembered apart from the admitted keys (10.6 entry 10)
      // AERE stage E (b), E07 (2026-11-08; AIP-22 10.3): except a refusal of stage E that depends on a seal verification (the
      // wire seal, PREPARE-1, PROPOSAL-1, ROUNDCHANGE-1): that is a refusal of state, which the set of byte refusals does not hold
      if (!AereWireSeal.ofState(e)) {
        aereRememberRefusedBytes(message);
      }
      // E11 (10.8, "Refusals are counted per named reason from a fixed set"): from H_e a refusal of the decoder is counted under
      // its reason (a stage-E code, else OTHER: structural RLP and today's checks) and logged once per reason per interval, not
      // thrown to the processor's loop (an ERROR with a stack per message)
      if (aereHe) {
        final AereRelayGate.Reason aereReason =
            e instanceof AereWireSeal.Refused refused
                ? AereRelayGate.Reason.ofCode(refused.code())
                : AereRelayGate.Reason.OTHER;
        aereE11Refuse(aereReason, String.valueOf(e.getMessage()));
        // E13 (2026-11-22; AIP-22 10.8 "A per-peer rate bound"): charged to the peer by the class of its reason: the bytes alone
        // (its garbage threshold), a seal that does not verify (the same threshold, under the counter of the verifier generation),
        // or this node's state (the allowance of state refusals)
        aereCharge(aereReason, AereWireSeal.ofState(e), true);
        return;
      }
      throw e;
    }
    // E04 (AIP-22 10.6 entry 16): a RoundChange whose carried block its metadata does not name (no metadata, or another hash at
    // the header's own round) reaches no store and is not relayed; it depends on the bytes alone. Every height, from delivery.
    if (bftMessage instanceof RoundChange rc && !AerePreparedBlock.namesItsBlock(rc)) {
      aereRefuseBytes(message, "dropped, not relayed: the prepared block of a RoundChange at " + rc.getRoundIdentifier().getSequenceNumber() + " is not the block its metadata names", true);
      aereCharge(AereRelayGate.Reason.NESTED, false, aereHe);
      return;
    }
    final BftMessage<?> aereOuter = aereInHand;
    aereInHand = aereHe ? bftMessage : null;
    try {
      aereDispatch(message, bftMessage, isReplayed);
    } finally {
      aereInHand = aereOuter;
    }
  }

  /** The dispatch of a decoded message to its consumer (the switch of upstream's handleMessage, unchanged). */
  private void aereDispatch(final QbftMessage message, final BftMessage<?> bftMessage, final boolean isReplayed) {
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

  /**
   * AERE stage E (b), E04 (2026-11-04; AIP-22 10.6 entry 10, 10.11 (11) (a) and (c)): the duplicate tracker is LOOKED UP at arrival
   * and its key WRITTEN only once the frame was admitted (decoded, its author in the set, and handed to every consumer whose window
   * admits it with no consumer refusing it by a quota: {@link #aereAdmitted}). Until this date the key was written before any
   * judgement, so 100 distinct frames (the default {@code duplicatemessagelimit}) let any honest message be decoded and verified
   * again, and a copy refused by a quota could never reach that consumer later. Refusals that depend only on the bytes (the decoder
   * refuses the frame; a round outside [0, 1024]) go into a SEPARATE bounded set, which cannot evict an admitted key. A refusal that
   * depends on state (not in the set yet, a registry still PENDING) is remembered nowhere, so the same bytes are judged again later.
   * A local policy with no activation height: it acts from the delivery of the binary.
   */
  @Override
  public void handleMessageEvent(final QbftReceivedMessageEvent msg) {
    // AERE stage E (b), E13 (2026-11-22; AIP-22 10.8 "A per-peer rate bound"): the connection of the frame is in hand while the
    // frame is judged, so every refusal below is charged to the peer that sent it
    final Object aerePeerOuter = aerePeerInHand;
    aerePeerInHand = msg.getMessage() instanceof AerePeerBound.Framed framed ? framed.aereConnection() : null;
    try {
      aereHandleMessageEvent(msg);
    } finally {
      aerePeerInHand = aerePeerOuter;
    }
  }

  private void aereHandleMessageEvent(final QbftReceivedMessageEvent msg) {
    final MessageData data = msg.getMessage().getData();
    // E13: every frame of a peer is counted, before any lookup; a peer over its garbage threshold or its allowance of state
    // refusals is dropped here for the rest of the interval: before the lookups, the decoding and any verification
    final long aereNow = aereClock.getAsLong();
    final AerePeerBound.Arrival aereArrival = aereBound.arrive(aerePeerInHand, aereNow, aereBoundGeneration());
    aereBoundLine(aereNow);
    if (aereArrival != AerePeerBound.Arrival.PASS) {
      aereE11Refuse(
          aereArrival == AerePeerBound.Arrival.DROP_GARBAGE ? AereRelayGate.Reason.PEER_GARBAGE : AereRelayGate.Reason.PEER_STATE,
          "a frame of a peer over its limit of this interval, dropped before any lookup");
      return;
    }
    // AERE D-620 g5j7 (upstream 47d11ed9a669, the duplicate tracker on sha256): the key hashed once, with the Bytes32 forms
    // of MessageTracker, as the upstream controller does (the MessageData forms compute the same sha256 of getData())
    // (a frame without bytes, only a test double, has no key: the tracker never holds it, as before nothing hashed it)
    final Bytes32 messageHash =
        data.getData() == null ? null : org.hyperledger.besu.crypto.Hash.sha256(data.getData());
    if (duplicateMessageTracker.hasSeenMessage(messageHash)) {
      LOG.trace("Discarded duplicate message");
      return;
    }
    if (aereRefusedBytesSeen(data)) {
      // E13: bytes refused on themselves before, sent again: the same byte refusal, charged from H_e (below H_e this set holds
      // the refusals of this client's gate alone, which 10.8 "Before H_e" does not charge)
      aereCharge(AereRelayGate.Reason.REFUSED_AGAIN, false, aereFromHe(AereRoundGate.peek(msg.getMessage())));
      LOG.trace("Discarded duplicate message");
      return;
    }
    final Hash key = data.getData() == null ? null : Hash.hash(data.getData());
    // AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 "The deduplication on exact bytes"): from H_e the admitted frames are held
    // per verified author (AereAdmittedRecord), not in the global tracker of 100 keys; the lookup on exact bytes at arrival is safe
    if (key != null && aereAdmittedRecord.contains(key)) {
      // E13 (10.8, the state (peer, message)): the first copy of a peer is charged to nobody; a repetition on the same connection is
      // counted in the echo allowance when it may be the rule-D echo (a Commit or a Proposal, at most (|set| + 1) x |set| per
      // interval), else in the margin of repetitions, and beyond the margin it is charged to the peer as "duplicate"
      final AereRoundGate.View aereView = AereRoundGate.peek(msg.getMessage());
      final int aereSet = finalState.getValidators().size();
      final AerePeerBound.Copy aereCopy =
          aereBound.copy(
              aerePeerInHand,
              key,
              aereAdmittedRecord.heightOf(key),
              true,
              aereView != null && (aereView.code == QbftV1.COMMIT || aereView.code == QbftV1.PROPOSAL),
              (aereSet + 1) * aereSet,
              aereNow);
      if (aereCopy == AerePeerBound.Copy.CHARGED) {
        aereE11Refuse(
            AereRelayGate.Reason.PEER_REPEAT,
            "a repetition of an admitted message on one connection beyond the margin, charged to the peer");
      }
      aereE11Refuse(AereRelayGate.Reason.DUPLICATE, "the exact bytes of an admitted message, dropped before decoding");
      return;
    }
    aereSummaryLine();
    // R1-1 (review of 2026-11-04): a copy of a frame refused in the SAME state is dropped before decoding (see aereRefusedState)
    final AereJudged now = key == null ? null : aereJudgedNow();
    if (key != null && now.equals(aereRefusedState.get(key))) {
      aereStateRepeats++;
      // E13: a state refusal again (10.8: counted in the peer's allowance of state refusals, never in its garbage threshold)
      aereCharge(AereRelayGate.Reason.STATE_REPEAT, false, aereFromHe(AereRoundGate.peek(msg.getMessage())));
      LOG.trace("Discarded a copy of a frame refused in the same state");
      return;
    }
    final int outer = aereSettled;
    aereSettled = 0;
    try {
      handleMessage(msg.getMessage(), false);
    } finally {
      if (key != null) {
        if (aereSettled == 0) {
          aereRefusedState.remove(key);
          aereRefusedState.put(key, now);
          if (aereRefusedState.size() > AERE_REFUSED_STATE_LIMIT) {
            final Iterator<Hash> eldest = aereRefusedState.keySet().iterator();
            eldest.next();
            eldest.remove();
          }
        } else {
          aereRefusedState.remove(key);
        }
      }
      aereSettled = outer;
    }
  }

  /** E13: whether a frame is of height H_e or above; one whose height cannot be read is judged by the height in progress. */
  private boolean aereFromHe(final AereRoundGate.View view) {
    if (view != null) {
      return AerePqEcdsaFree.active(view.height);
    }
    return currentHeightManager != null && AerePqEcdsaFree.active(getCurrentChainHeight());
  }

  /** E13 (10.8): false while this node itself judges nothing: its registry PENDING (D-358), or the node far behind. */
  private boolean aereJudges() {
    return !aereRegistryPending.getAsBoolean() && !aereNodeBehind.getAsBoolean();
  }

  /**
   * E13 (10.8): the generation the bound's counter of seal refusals is tied to: the verifier generation and the key epoch (the v3
   * epoch) of the height in progress. Either one moving resets that counter and opens a transition.
   */
  private long aereBoundGeneration() {
    final long epoch =
        currentHeightManager == null
            ? -1L
            : AerePqIdentity.epochAt(getCurrentChainHeight()).map(PqRegistryV3.Registry::bindHeight).orElse(-1L);
    return AerePqFinality.verifierGeneration() * 1_000_003L + epoch;
  }

  /**
   * E13 (2026-11-22; AIP-22 10.8 "A per-peer rate bound"): charges a refusal of the receive path to the peer in hand, by the class
   * of its named reason. The refusals this node's state decides go to the allowance of state refusals; a seal that does not
   * verify to the garbage threshold under the counter of the verifier generation; every refusal that depends on the bytes alone
   * to the garbage threshold. Copies and admitted messages are not refusals at the gate and are charged where they are judged.
   *
   * @param reason the named reason
   * @param sealVerification whether the refusal is a seal that did not verify (not the form of the seal)
   * @param fromHe whether the frame is of height H_e or above
   */
  private void aereCharge(final AereRelayGate.Reason reason, final boolean sealVerification, final boolean fromHe) {
    final long now = aereClock.getAsLong();
    switch (reason) {
      case WINDOW, ROW, BOUND_N, NOT_IN_SET, AUTHOR_BUDGET, STATE_REPEAT ->
          aereBound.stateRefusal(aerePeerInHand, reason, fromHe, aereJudges(), now);
      case WIRE, SEAL -> {
        if (sealVerification) {
          aereBound.falseSeal(aerePeerInHand, aereRegistryPending.getAsBoolean(), now);
        } else {
          aereBound.garbage(aerePeerInHand, reason, fromHe, now);
        }
      }
      case DUPLICATE, CLAIM_RELAYED, CLAIMS_EXCEEDED, PEER_GARBAGE, PEER_STATE, PEER_REPEAT -> {
        // not refusals at the gate
      }
      default -> aereBound.garbage(aerePeerInHand, reason, fromHe, now);
    }
  }

  /**
   * E13: the counters of the bound on the fleet without a debugger: one INFO line a minute at most, only when a peer or an author
   * was dropped or charged since the last line; not enforced (the measurement), one line every ten minutes with the peaks.
   */
  private void aereBoundLine(final long now) {
    final boolean measuring = !aereBound.limits().enforce();
    if (now - aereBoundLastLine < (measuring ? 10 * AERE_LINE_INTERVAL_MILLIS : AERE_LINE_INTERVAL_MILLIS)) {
      return;
    }
    final long activity = aereBound.activity();
    if (!measuring && activity == aereBoundLastActivity) {
      return;
    }
    aereBoundLastLine = now;
    aereBoundLastActivity = activity;
    LOG.info("AERE-E13 bound: {}", aereBound.summary());
  }

  /**
   * R1-1: the state a refusal depends on. The generation grows with every new head this controller hears and every height it starts
   * (the window, the chain head and the set move), and with the room generations of the rule-D hook and of the QBFT buffer (an entry
   * removed, the decided head moved): a refused frame may become admissible only when one of them moved. The identity of the set is
   * read too, as a set may change without a new height (the proofs change it in place). The state of the read is taken BEFORE the
   * frame is judged, so a judgement that itself moved the state leaves the next copy free to be judged again.
   */
  private AereJudged aereJudgedNow() {
    long generation = aereHeads + AereDecidedHook.current().roomGeneration();
    if (futureMessageBuffer instanceof AereFutureMessageBuffer aere) {
      generation += aere.roomGeneration();
    }
    // D-606: a block of the height in progress learnt (a joining author may now be named); the round's block is read here as well
    // (2026-11-07), as this node's own proposal, or its re-proposal of a prepared block, never passes the message path
    if (aereSetAfter != null) {
      aereRememberRoundBlock();
    }
    generation += aereKnown;
    return new AereJudged(generation, finalState.getValidators().hashCode());
  }

  /**
   * AERE D-606 (2026-11-07): the set after a block (the validator provider's: the vote tally after it), so the future buffer can
   * tell an author voted in by a block of the height in progress from an outsider ({@link AereFutureMessageBuffer}, the joiners
   * place). A block's set comes from the votes the chain holds, so whoever proposed the block cannot name an author without them.
   * Unset (the tests, IBFT-shaped wiring), nobody is named joining, as before this repair.
   *
   * @param setAfter the set after a block header
   */
  public void aereSetAfter(final Function<QbftBlockHeader, Collection<Address>> setAfter) {
    this.aereSetAfter = setAfter;
  }

  /** D-606: remembers the block of the current round of the height in progress, when it has one (a validated proposal). */
  private void aereRememberRoundBlock() {
    if (getCurrentHeightManager() == null) {
      return;
    }
    final long height = getCurrentChainHeight();
    if (height != aereKnownHeight) {
      aereKnownHeight = height;
      if (!aereKnownBlocks.isEmpty()) {
        aereKnownBlocks.clear();
        aereKnown++;
      }
    }
    final Optional<QbftBlock> block =
        getCurrentHeightManager()
            .getCurrentRound()
            .map(QbftRound::getRoundState)
            .flatMap(RoundState::getProposedBlock);
    if (block.isEmpty() || block.get().getHeader().getNumber() != height) {
      return;
    }
    final QbftBlockHeader header = block.get().getHeader();
    if (aereKnownBlocks.containsKey(header.getHash())) {
      return;
    }
    if (aereKnownBlocks.size() >= AERE_KNOWN_BLOCKS_LIMIT) {
      final Iterator<Hash> eldest = aereKnownBlocks.keySet().iterator();
      eldest.next();
      eldest.remove();
    }
    aereKnownBlocks.put(header.getHash(), header);
    aereKnown++;
  }

  /**
   * D-606: the authors of the sets after the known blocks of the height in progress; the buffer asks only for an author outside the
   * set of that height, so a member of the next height voted in by such a block is named, and nobody else can be.
   */
  private Collection<Address> aereJoining() {
    if (aereSetAfter == null) {
      return Set.of();
    }
    aereRememberRoundBlock();
    if (aereJoiningAt != aereKnown) {
      final Set<Address> out = new HashSet<>();
      for (final QbftBlockHeader header : aereKnownBlocks.values()) {
        try {
          out.addAll(aereSetAfter.apply(header));
        } catch (final RuntimeException e) {
          LOG.debug("AERE D-606: the set after block {} could not be read: {}", header.getNumber(), e.getMessage());
        }
      }
      aereJoiningSet = out;
      aereJoiningAt = aereKnown;
    }
    return aereJoiningSet;
  }

  /**
   * D-606: the joining authors the buffer would name now (proofs and diagnostics).
   *
   * @return the authors
   */
  public Collection<Address> aereJoiningNow() {
    return aereJoining();
  }

  /** E04 entry 10: the frame was admitted; its key is written now, and only now. */
  private void aereAdmitted(final QbftMessage message) {
    final BftMessage<?> inHand = aereInHand;
    if (inHand != null && message.getData().getData() != null) {
      // E11 (2026-11-11; AIP-22 10.8 "The record of admitted messages"): from H_e per verified author, never a global eviction
      aereAdmittedRecord.record(
          Hash.hash(message.getData().getData()), inHand.getAuthor(), inHand.getRoundIdentifier().getSequenceNumber());
    } else {
      // AERE D-620 g5j7: the Bytes32 form, the same sha256 key as the look in handleMessageEvent
      duplicateMessageTracker.addSeenMessage(
          message.getData().getData() == null
              ? null
              : org.hyperledger.besu.crypto.Hash.sha256(message.getData().getData()));
    }
    aereSettled = 1;
  }

  /** E04 entry 10: a refusal that depends on the bytes alone, remembered apart from the admitted keys. */
  private void aereRememberRefusedBytes(final QbftMessage message) {
    if (message.getData().getData() != null) {
      aereRefusedBytes.addSeenMessage(message.getData());
    }
    aereSettled = 2;
  }

  /** E04 entry 10: the lookup in the set of byte refusals (a frame without bytes, as upstream's mocked proofs send, is in none). */
  private boolean aereRefusedBytesSeen(final MessageData data) {
    final boolean seen = data.getData() != null && aereRefusedBytes.hasSeenMessage(data);
    // E11 (2026-11-11; AIP-22 10.11 (5) and (11)): the lookup hits are counted, so "remembered on its exact bytes" is read from a
    // counter and not from "zero verifications", which a refusal judged again before any verification costs as well
    if (seen) {
      aereRefusedBytesHits++;
    }
    return seen;
  }

  /**
   * E11: the frames dropped at the lookup of the byte refusals since the start (proofs and diagnostics).
   *
   * @return the count
   */
  public long aereRefusedBytesHits() {
    return aereRefusedBytesHits;
  }

  /**
   * E04 entries 15 and 10: a byte refusal with a named reason, logged once per reason per interval. R2-5 (review of 2026-11-04): the
   * round rule (entry 15) and the prepared block (entry 16) are counted apart.
   */
  private void aereRefuseBytes(final QbftMessage message, final String reason, final boolean preparedBlock) {
    aereRememberRefusedBytes(message);
    if (preparedBlock) {
      aerePreparedRefused++;
    } else {
      aereRoundRefused++;
    }
    aereLine(reason);
  }

  /** E04, R2-5: a quota refusal of one consumer, counted apart and logged once per consumer per interval. */
  private void aereRefusedByQuota(final boolean collector, final long height) {
    aereQuotaRefused++;
    if (collector) {
      aereCollectorQuotaRefused++;
    } else {
      aereBufferQuotaRefused++;
    }
    aereLine(
        (collector ? "the rule-D raw store" : "the future buffer")
            + " refused a message of height "
            + height
            + " by a quota (its key stays unwritten; a copy is judged again when room frees)");
  }

  /**
   * E04, R2-5 (review of 2026-11-04): the counters are visible on the fleet without a debugger: one INFO line a minute at most, only
   * when a counter moved since the last line.
   */
  private void aereSummaryLine() {
    final long now = System.currentTimeMillis();
    if (now - aereLastSummary < AERE_LINE_INTERVAL_MILLIS
        || aereRoundRefused + aerePreparedRefused + aerePastDropped + aereQuotaRefused + aereLateSealRefused + aereStateRepeats
            == 0) {
      return;
    }
    final String text =
        "rounds outside [0, "
            + AereRoundGate.MAX_ROUND
            + "] "
            + aereRoundRefused
            + ", prepared blocks not named "
            + aerePreparedRefused
            + ", past heights dropped "
            + aerePastDropped
            + ", quota refusals "
            + aereQuotaRefused
            + " (raw store "
            + aereCollectorQuotaRefused
            + ", future buffer "
            + aereBufferQuotaRefused
            + "), late seals refused "
            + aereLateSealRefused
            + ", copies of refused frames dropped "
            + aereStateRepeats;
    aereLastSummary = now;
    if (!text.equals(aereLastSummaryText)) {
      aereLastSummaryText = text;
      LOG.info("AERE-E04 counters since start: {}", text);
    }
  }

  /** E04: one INFO line per reason per interval, with the count of the silent ones. */
  private void aereLine(final String reason) {
    final long now = System.currentTimeMillis();
    final String key = reason.replaceAll("[0-9]+", "N");
    final Long last = aereLastLine.get(key);
    final long silent = aereSilent.getOrDefault(key, 0L);
    if (last == null || now - last >= AERE_LINE_INTERVAL_MILLIS) {
      aereLastLine.put(key, now);
      aereSilent.put(key, 0L);
      LOG.info("AERE-E04: {} ({} more of this reason since the last line)", reason, silent);
    } else {
      aereSilent.put(key, silent + 1);
    }
  }

  /**
   * E04: frames dropped by the round rule of entry 15 since the start (proofs and diagnostics).
   *
   * @return the count
   */
  public long aereRoundRefused() {
    return aereRoundRefused;
  }

  /**
   * E04, R2-5: RoundChanges dropped because their prepared block is not the block their metadata names (entry 16), apart from the
   * round rule.
   *
   * @return the count
   */
  public long aerePreparedRefused() {
    return aerePreparedRefused;
  }

  /**
   * E04, R1-1: copies of a frame refused in the same state, dropped before decoding.
   *
   * @return the count
   */
  public long aereStateRepeats() {
    return aereStateRepeats;
  }

  /**
   * E04, R2-5: quota refusals of the rule-D raw store.
   *
   * @return the count
   */
  public long aereCollectorQuotaRefused() {
    return aereCollectorQuotaRefused;
  }

  /**
   * E04, R2-5: quota refusals of the QBFT future buffer.
   *
   * @return the count
   */
  public long aereBufferQuotaRefused() {
    return aereBufferQuotaRefused;
  }

  /**
   * E04: frames of a past height dropped before decoding since the start (proofs and diagnostics).
   *
   * @return the count
   */
  public long aerePastDropped() {
    return aerePastDropped;
  }

  /**
   * E04: messages a consumer refused by a quota since the start (their keys were not written).
   *
   * @return the count
   */
  public long aereQuotaRefused() {
    return aereQuotaRefused;
  }

  /**
   * E04: late Falcon seals of round > 0 that did not verify at their round and took no pending place (D-227).
   *
   * @return the count
   */
  public long aereLateSealRefused() {
    return aereLateSealRefused;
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
    // AERE stage E (b), E13 (2026-11-22; AIP-22 10.8 "Charged to the author"): a message that reached a consumer met 10.3 (from
    // H_e its outer seals verified at decoding), so it is an admitted message whatever follows (handed over, refused by a quota,
    // failed at validation): its author is charged once, at this first admission, however many peers bring it, and its bytes
    // become a first copy of the connection in hand. Below H_e nobody is charged (10.8 "Before H_e").
    final long aereHeight = bftMessage.getRoundIdentifier().getSequenceNumber();
    if (AerePqEcdsaFree.active(aereHeight) && message.getData().getData() != null) {
      aereBound.admitted(
          aerePeerInHand, Hash.hash(message.getData().getData()), aereHeight, bftMessage.getAuthor(), true, aereClock.getAsLong());
    }
    // AERE D-412 rule D (step 3): the decision-evidence collector sees every message of the window
    // (D, D+W] BEFORE the height guard and the round filters below, so it also holds commits of old
    // rounds and messages beyond the future-message buffer. Inert below H_ev and without rule D.
    // AERE E04 (2026-11-04, AIP-22 10.6 entry 10): a consumer that refuses the message by a quota keeps its key unwritten, so a
    // later copy can still reach it (here the rule-D raw store, whose refusals the hook counts)
    // (the hook call below stays literally as the d412d patch requires it, exactly once)
    final long aereQuota0 = AereDecidedHook.current().quotaRefusals();
    AereDecidedHook.current().observe(bftMessage, message);
    aereCollectorQuota = AereDecidedHook.current().quotaRefusals() != aereQuota0;
    if (aereCollectorQuota) {
      aereRefusedByQuota(true, bftMessage.getRoundIdentifier().getSequenceNumber());
    }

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
      // E04 entry 10: handed to every consumer of a past height (collector, salvage, echo)
      if (!aereCollectorQuota) {
        aereAdmitted(message);
      }
      return;
    }

    if (processMessage(bftMessage, message)) {
      // AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 step 5 and "The relay"): from H_e the nested seals are verified here, once,
      // for the engine of the height in progress (the carrier's author verified and in the set: processMessage); and the relay
      // gate is asked first: a copy of a relayed claim, or a third claim of one author, type, height and round, is handled and not
      // relayed. The local gossiper is the gate's choice (the field, or a silent one), so the E07 branch below stays as written.
      // (below H_e the message is not read at all: the binary judges as the one with group (i); measured 2026-11-11 18:30Z, the first
      // form read the signed payload at every height and upstream's probes, whose mocked messages carry none, fell on it)
      final P aereFull =
          AerePqEcdsaFree.active(bftMessage.getRoundIdentifier().getSequenceNumber())
              ? AereStageEMessages.verifyNested(bftMessage, blockEncoder)
              : bftMessage;
      final QbftGossiper gossiper = aereWithhold(aereFull) ? AERE_SILENT : this.gossiper;
      // AERE stage E (b), E07 (2026-11-08; AIP-22 10.5, "QbftGossiperImpl.send"): from H_e the gossiper receives the author this
      // controller verified and decodes nothing again (on the replay path too, which comes through here); below H_e as today
      if (AerePqEcdsaFree.active(bftMessage.getRoundIdentifier().getSequenceNumber())) {
        gossiper.send(message, isReplayed, bftMessage.getAuthor());
      } else {
        gossiper.send(message, isReplayed);
      }
      handleMessage.accept(aereFull);
      // D-606: a proposal the round accepted is a block of this height the controller now knows
      if (aereSetAfter != null && bftMessage instanceof Proposal) {
        aereRememberRoundBlock();
      }
      if (!aereCollectorQuota) {
        aereAdmitted(message);
      }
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
        // AERE E04 (2026-11-04; AIP-22 10.6 entry 13, the D-227 pending store, from H_r, the author from the commit seal from
        // H_fin): the payload's round is under no seal verified at arrival, so 16 copies of A's late commit with other rounds
        // pushed A's honest keys out of its quota (the cache's comment "only ever displaces its OWN" no longer held from H_fin),
        // and a copy with garbage Falcon-512 bytes heard first took A's slot. The seal is now verified at the payload's round over
        // the head block (M_r) BEFORE it may take a pending place; a seal that does not verify takes none.
        if (!AerePqFinality.lateCommitSealVerifies(head, headHeader.getHash(), round, seal.get())) {
          aereLateSealRefused++;
          LOG.trace("AERE E04: a late Falcon seal of round {} for block {} does not verify at its round; not kept", round, head);
          return;
        }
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
    // R1-1: any new head moves the state a refusal was judged in (the chain head the past-height rule reads, even a provisional one)
    aereHeads++;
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
    // AERE stage E (b), E13 (2026-11-22): the replays below belong to no peer in hand (each held message was counted, and its
    // author charged, when it arrived)
    final Object aerePeerOuter = aerePeerInHand;
    aerePeerInHand = null;
    try {
      aereStartNewHeightManager(parentHeader);
    } finally {
      aerePeerInHand = aerePeerOuter;
    }
  }

  private void aereStartNewHeightManager(final QbftBlockHeader parentHeader) {
    aereHeads++;
    createNewHeightManager(parentHeader);
    final long newChainHeight = getCurrentHeightManager().getChainHeight();
    // AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 step 3, "A held message is not verified twice"): the held messages come back
    // with their decoded form and verifier generation (from H_e), so the replay redoes only the cheap steps (aereReplay)
    final List<AereHeldMessage> aereHeld;
    final List<QbftMessage> aereBuffered = new ArrayList<>();
    if (futureMessageBuffer instanceof AereFutureMessageBuffer aere) {
      aereHeld = aere.retrieveHeldForHeight(newChainHeight);
      aereHeld.forEach(m -> aereBuffered.add(m.raw()));
    } else {
      aereBuffered.addAll(futureMessageBuffer.retrieveMessagesForHeight(newChainHeight));
      aereHeld = new ArrayList<>();
      aereBuffered.forEach(m -> aereHeld.add(AereHeldMessage.rawOnly(m)));
    }
    aereHeld.forEach(this::aereReplaySafe);
    aerePrune(newChainHeight);
    // AERE D-412 rule D: the future-message buffer keeps only futureMessagesMaxDistance heights; the
    // messages of this height it did not keep are replayed from the collector's raw store (from H_e with their decoded form).
    if (AerePqEcdsaFree.active(newChainHeight)) {
      AereDecidedHook.current().replayHeld(newChainHeight, aereBuffered).forEach(this::aereReplaySafe);
    } else {
      AereDecidedHook.current()
          .replay(newChainHeight, aereBuffered)
          .forEach(msg -> aereReplaySafe(AereHeldMessage.rawOnly(msg)));
    }
  }

  /**
   * AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 steps 3-5): the decoding of a message of height H_e or above. The decoder checks
   * the FORM only (10.5); then the row (step 3: the index its seal names is a row of the v3 epoch of the height, in the admission
   * set), the nested lists (step 4: the bound N, a repeated index, the relations), and only then the outer seals (step 5: the wire
   * seal, then the message's own seal). Nothing is verified before step 5, and no nested seal here.
   *
   * @param message the frame
   * @return the message with its verified outer author
   */
  private BftMessage<?> aereDecodeFromHe(final QbftMessage message, final boolean isReplayed) {
    final BftMessage<?> formed = AereStageEMessages.formOnly(() -> messageDecoder.decode(message, blockEncoder));
    final long h = formed.getRoundIdentifier().getSequenceNumber();
    final Optional<Address> row =
        AereStageEMessages.claimedIndex(formed).flatMap(i -> AerePqIdentity.v3IdAt(h, i));
    if (row.isEmpty() || !aereAdmissionSet(formed, h).contains(row.get())) {
      throw AereWireSeal.verification(
          AereWireSeal.CODE_ROW,
          "a message at height " + h + " names no row of the admission set (index "
              + AereStageEMessages.claimedIndex(formed).map(String::valueOf).orElse("none") + ")");
    }
    // AERE stage E (b), E13 (2026-11-22; AIP-22 10.8 "Charged to the author"): the budget of the author this frame names is
    // consumed for this interval: dropped here, before any verification, holding nothing under the claimed index (a drop-only
    // filter; the budget is counted only on the author's verified messages, so nobody else can consume it). A replayed message
    // was admitted when it arrived and is not filtered.
    if (!isReplayed && aereBound.authorExhausted(row.get(), aereClock.getAsLong())) {
      throw AereWireSeal.verification(
          AereWireSeal.CODE_BUDGET, "a message at height " + h + " names an author whose budget of this interval is consumed");
    }
    // AERE stage E (b), review of E11 (finding 9 (a), written 2026-11-12; AIP-22 10.8 step 4, E04 entry 16): a RoundChange whose
    // carried block its metadata does not name is refused on its bytes alone, so it is judged here, before any verification, and
    // returned unverified to handleMessage, whose very next check (the same predicate, AerePreparedBlock.namesItsBlock) refuses it on
    // its bytes and does not relay it; it never reaches a consumer
    if (formed instanceof RoundChange rc && !AerePreparedBlock.namesItsBlock(rc)) {
      return formed;
    }
    AereStageEMessages.nestedRelations(formed, aereBoundN(h));
    return AereStageEMessages.verifyOuter(formed, message.getData().getData(), blockEncoder);
  }

  /**
   * E11 (10.8 step 1): whether a message above the height in progress is outside every window: the buffer window (the height in
   * progress to futureMessagesMaxDistance above it) and the rule-D collector's windows ((D, D + W] and the LIVE heights). The past
   * windows were judged before (E04: wantsPastHeight; the salvage of D-227 at the head).
   */
  private boolean aereOutsideEveryWindow(final AereRoundGate.View view) {
    final long current = getCurrentChainHeight();
    if (view.height <= current || !(futureMessageBuffer instanceof AereFutureMessageBuffer aere)) {
      return false;
    }
    return view.height > current + aere.maxDistance()
        && !AereDecidedHook.current().wantsFutureHeight(view.code, view.height);
  }

  /**
   * E11 (10.8 step 3): the admission set of a message's height: for a RoundChange of the echo window (at or below the chain head)
   * the set that decides that height, read from the chain; otherwise the set of the height in progress, the joining members
   * (D-606) and the collector's admission set (the set at head with the set after the decided head).
   */
  private Collection<Address> aereAdmissionSet(final BftMessage<?> message, final long h) {
    if (message instanceof RoundChange && h <= blockchain.getChainHeadBlockNumber()) {
      final Optional<Collection<Address>> deciding = AereDecidedHook.current().gateDecidingSet(h);
      if (deciding.isPresent()) {
        return deciding.get();
      }
    }
    final Set<Address> union = new HashSet<>(finalState.getValidators());
    union.addAll(aereJoining());
    union.addAll(AereDecidedHook.current().gateAdmissionSet());
    return union;
  }

  /**
   * E11 (10.8 step 4): the bound N of a carrier's height: for a carrier above the height in progress, the size of the set plus the
   * heights between (a block changes the set by at most one member), at most futureMessagesMaxDistance of them; at or below it,
   * the size of the set of its height (the deciding set when the chain knows it). The exact bound is applied again at the replay.
   */
  private int aereBoundN(final long h) {
    final int set = finalState.getValidators().size();
    final long current = getCurrentChainHeight();
    if (h <= blockchain.getChainHeadBlockNumber()) {
      return Math.max(set, AereDecidedHook.current().gateDecidingSet(h).map(Collection::size).orElse(0));
    }
    final long ahead = Math.max(0L, h - current);
    final long distance = futureMessageBuffer instanceof AereFutureMessageBuffer aere ? aere.maxDistance() : ahead;
    return (int) Math.min(Integer.MAX_VALUE, set + Math.min(ahead, distance));
  }

  /**
   * E11 (10.8 step 3): the replay of a held message. One held from H_e with its decoded form, under the verifier generation of
   * now, redoes only the cheap steps (the exact bound N with the set of the height that started; the membership and the window
   * are judged by processMessage) and is not verified again; any other is judged again from its bytes, as today.
   */
  private void aereReplay(final AereHeldMessage held) {
    final BftMessage<?> m = held.decoded();
    if (m == null || held.generation() != AerePqFinality.verifierGeneration()) {
      handleMessage(held.raw(), true);
      return;
    }
    try {
      AereStageEMessages.nestedRelations(m, finalState.getValidators().size());
    } catch (final AereWireSeal.Refused refused) {
      aereE11Refuse(AereRelayGate.Reason.ofCode(refused.code()), refused.getMessage());
      return;
    }
    final BftMessage<?> outer = aereInHand;
    aereInHand = m;
    try {
      aereDispatch(held.raw(), m, true);
    } finally {
      aereInHand = outer;
    }
  }

  /**
   * AERE D-620 g5j7 (GHSA-g5j7-4r2x-rx9j, adapted; 2026-11-20): the cap on the certificate lists of a message decoded below
   * H_e (from H_e the form decoder and step 4 of E11 bound them). The height is read without recovering any signature (the
   * view of E04, else the sequence alone); the cap is the bound N of that height (the set; for a future height the set plus
   * the heights between), so an honest message, whose lists name distinct members of the set, is never refused, and a
   * longer list is refused by the RLP reader after counting its headers, before any secp256k1 recovery. A frame whose
   * height cannot be read gets the set of the height in progress.
   */
  private int aereCapBelowHe(final QbftMessage message, final AereRoundGate.View view) {
    if (view != null) {
      return aereBoundN(view.height);
    }
    try {
      return aereBoundN(messageDecoder.decodeSequence(message.getData()));
    } catch (final RuntimeException e) {
      return finalState.getValidators().size();
    }
  }

  /**
   * AERE D-620 g5j7 (adapted; 2026-11-20): a replayed message that throws (a refusal of the decoder, or a cap at its own
   * height tighter than when it was held) does not stop the replay of the others, the pruning and the replay of rule D.
   */
  private void aereReplaySafe(final AereHeldMessage held) {
    try {
      aereReplay(held);
    } catch (final RuntimeException e) {
      LOG.debug("AERE g5j7: a replayed message was refused, the replay goes on", e);
    }
  }

  /** E11: the relay window, the record and the memo pruned when a height starts (10.8: never emptied whole). */
  private void aerePrune(final long newChainHeight) {
    aereRelayGate.prune(newChainHeight);
    final long below = blockchain.getChainHeadBlockNumber() - AERE_WINDOWS_BELOW;
    aereAdmittedRecord.prune(below);
    aereBound.prune(below);
    if (aereMemo != null) {
      aereMemo.prune(below);
    }
  }

  /**
   * E11 (10.8 "The relay"): whether an admitted message of the relay window is withheld by the relay gate (from H_e only).
   *
   * @param m the message, its author verified
   * @return true when it is handled and not relayed
   */
  private boolean aereWithhold(final BftMessage<?> m) {
    final long h = m.getRoundIdentifier().getSequenceNumber();
    if (!AerePqEcdsaFree.active(h)) {
      return false;
    }
    final AereRelayGate.Verdict v =
        aereRelayGate.ask(m.getAuthor(), aereCode(m), h, m.getRoundIdentifier().getRoundNumber(), aereClaim(m));
    switch (v) {
      case CLAIM_RELAYED -> {
        aereE11Refuse(AereRelayGate.Reason.CLAIM_RELAYED, "a copy of a relayed claim at height " + h + ", handled and not relayed");
        return true;
      }
      case CLAIMS_EXCEEDED -> {
        aereE11Refuse(
            AereRelayGate.Reason.CLAIMS_EXCEEDED, "a third claim of one author, type and round at height " + h + ", not relayed");
        return true;
      }
      default -> {
        return false;
      }
    }
  }

  private static int aereCode(final BftMessage<?> m) {
    if (m instanceof Proposal) {
      return QbftV1.PROPOSAL;
    }
    if (m instanceof Prepare) {
      return QbftV1.PREPARE;
    }
    if (m instanceof Commit) {
      return QbftV1.COMMIT;
    }
    return QbftV1.ROUND_CHANGE;
  }

  /**
   * E11 (10.8 "The relay"): the sealed claim of a message, without seal bytes or envelope: what its own seal binds (the PROPOSAL-1,
   * PREPARE-1 or ROUNDCHANGE-1 preimage); for a Commit, its digest (its COMMIT-2 is judged at counting).
   */
  private static Hash aereClaim(final BftMessage<?> m) {
    if (m instanceof Commit c) {
      return Hash.hash(c.getDigest().getBytes());
    }
    if (m.getSignedPayload().getPayload() instanceof PqSealed sealed) {
      final Optional<Bytes32> pre = sealed.pqSealMessage(AerePqFinality.chainId());
      if (pre.isPresent()) {
        return Hash.hash(pre.get());
      }
    }
    return Hash.hash(m.getSignedPayload().getPayload().encoded());
  }

  /** E11 (10.8): a refusal of the receive path from H_e, counted under its named reason, one INFO line per reason per interval. */
  private void aereE11Refuse(final AereRelayGate.Reason reason, final String detail) {
    aereE11Refused[reason.ordinal()]++;
    final long now = System.currentTimeMillis();
    final Long last = aereE11LastLine.get(reason);
    if (last == null || now - last >= AERE_LINE_INTERVAL_MILLIS) {
      final long silent = aereE11Silent.getOrDefault(reason, 0L);
      aereE11LastLine.put(reason, now);
      aereE11Silent.put(reason, 0L);
      LOG.info("AERE-E11 {}: {} ({} more of this reason since the last line)", reason, detail, silent);
    } else {
      aereE11Silent.merge(reason, 1L, Long::sum);
    }
  }

  /**
   * E11: the refusals of the receive path from H_e under one named reason since the start (proofs and diagnostics).
   *
   * @param reason the reason
   * @return the count
   */
  public long aereE11RefusedCount(final AereRelayGate.Reason reason) {
    return aereE11Refused[reason.ordinal()];
  }

  /**
   * E11: the relay gate (proofs).
   *
   * @return the gate
   */
  AereRelayGate aereRelayGate() {
    return aereRelayGate;
  }

  /**
   * E11: the record of admitted messages (proofs).
   *
   * @return the record
   */
  AereAdmittedRecord aereAdmittedRecord() {
    return aereAdmittedRecord;
  }

  /**
   * E11 (2026-11-11; AIP-22 10.8 "The verification memo"): the memo the builder installed in AerePqFinality, pruned here with the
   * windows when a height starts.
   *
   * @param memo the memo, or null
   */
  public void aereUseMemo(final AereVerificationMemo memo) {
    this.aereMemo = memo;
  }

  /**
   * AERE stage E (b), E13 (2026-11-22; AIP-22 10.8 "A per-peer rate bound"): the bound of this controller (proofs and diagnostics).
   *
   * @return the bound
   */
  public AerePeerBound aereBound() {
    return aereBound;
  }

  /**
   * E13: replaces the bound (the proofs give one with small limits).
   *
   * @param bound the bound
   */
  public void aereUseBound(final AerePeerBound bound) {
    this.aereBound = bound;
  }

  /**
   * E13: the clock of the bound (the proofs give their own, so no proof straddles an interval by chance).
   *
   * @param clock the time in milliseconds
   */
  public void aereUseClock(final LongSupplier clock) {
    this.aereClock = clock;
  }

  /**
   * E13 (10.8, "While the node itself judges nothing"): what the builder knows and the controller does not: whether the registry
   * of this node is PENDING (D-358: nothing is verified, nothing is charged) and whether this node is far behind the network
   * (everything it receives is outside its windows). While either holds, state refusals are counted and charged to nobody.
   *
   * @param registryPending true while the registry is PENDING
   * @param nodeBehind true while the node is out of sync
   */
  public void aereJudgesUnless(final BooleanSupplier registryPending, final BooleanSupplier nodeBehind) {
    this.aereRegistryPending = registryPending;
    this.aereNodeBehind = nodeBehind;
  }

  private boolean processMessage(final BftMessage<?> msg, final QbftMessage rawMsg) {
    final ConsensusRoundIdentifier msgRoundIdentifier = msg.getRoundIdentifier();
    if (isMsgForCurrentHeight(msg, getCurrentChainHeight())) {
      final boolean known = isMsgFromKnownValidator(msg, finalState.getValidators());
      // E04 entry 10: a frame of a known author is admitted whether or not this node validates (a follower must not decode
      // every copy again); an unknown author is a refusal that depends on state, remembered nowhere
      if (known && !finalState.isLocalNodeValidator() && !aereCollectorQuota) {
        aereAdmitted(rawMsg);
      }
      // AERE stage E (b), review of E11 (finding 5, written 2026-11-12; AIP-22 10.8 "Refusals are counted per named reason"): from
      // H_e the author was verified at decoding (no author is a refusal of the decoder), so an author outside the set of the height
      // in progress (a joining member or one of the collector's admission set, both admitted by step 3) is counted as NOT_IN_SET,
      // apart from "no author", for the per-peer limit (E13) to read; below H_e nothing is counted, as today
      if (!known && AerePqEcdsaFree.active(msgRoundIdentifier.getSequenceNumber())) {
        aereE11Refuse(
            AereRelayGate.Reason.NOT_IN_SET,
            "an author verified at height " + msgRoundIdentifier.getSequenceNumber() + " is not in the set of the height in progress");
        aereCharge(AereRelayGate.Reason.NOT_IN_SET, false, true);
      }
      return known && finalState.isLocalNodeValidator();
    } else if (isMsgForFutureChainHeight(msg, getCurrentChainHeight())) {
      LOG.trace("Received message for future block height round={}", msgRoundIdentifier);
      if (futureMessageBuffer instanceof AereFutureMessageBuffer aere) {
        // AERE E04 (2026-11-04, AIP-22 10.6 entry 9): the QBFT buffer judges the author's places per envelope class and the pools
        // for the members of the set of the height in progress, and holds the others in a place of their own (R1-3, review of
        // 2026-11-04: the set of a future height is not known yet), judged at the replay by the check above; a refusal by a quota
        // leaves the key unwritten (entry 10), so the same bytes can be held once room frees
        // D-606 (2026-11-07): an outsider the controller names as joining (a member of the set after a known block of the height
        // in progress) waits in the joiners place, out of reach of a flood of outsiders
        // E11 (2026-11-11; AIP-22 10.8 step 3): from H_e the buffer keeps the decoded message and the verifier generation
        final AereFutureMessageBuffer.Outcome fate =
            AerePqEcdsaFree.active(msgRoundIdentifier.getSequenceNumber())
                ? aere.offerDecoded(
                    msg, rawMsg, finalState.getValidators(), this::aereJoining, AerePqFinality.verifierGeneration())
                : aere.offer(msg, rawMsg, finalState.getValidators(), this::aereJoining);
        switch (fate) {
          case HELD, VARIANT_HELD, OUTSIDER_HELD, JOINER_HELD, DUPLICATE -> {
            if (!aereCollectorQuota) {
              aereAdmitted(rawMsg);
            }
          }
          case REFUSED_QUOTA -> aereRefusedByQuota(false, msgRoundIdentifier.getSequenceNumber());
          default -> LOG.trace("AERE E04: future message not held ({})", fate);
        }
      } else {
        // upstream's buffer (tests, IBFT-shaped wiring): it reports no refusal, so the frame counts as handed over
        futureMessageBuffer.addMessage(msgRoundIdentifier.getSequenceNumber(), rawMsg);
        if (!aereCollectorQuota) {
          aereAdmitted(rawMsg);
        }
      }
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
