/*
 * Copyright contributors to Besu / AERE Network.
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
 */
package org.hyperledger.besu.consensus.qbft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereDecidedBlockChoiceRule;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BftEventQueue;
import org.hyperledger.besu.consensus.common.bft.BftExecutors;
import org.hyperledger.besu.consensus.common.bft.BftProcessor;
import org.hyperledger.besu.consensus.common.bft.EventMultiplexer;
import org.hyperledger.besu.consensus.common.bft.blockcreation.BftBlockCreatorFactory;
import org.hyperledger.besu.consensus.common.bft.blockcreation.BftMiningCoordinator;
import org.hyperledger.besu.consensus.common.bft.events.NewChainHead;
import org.hyperledger.besu.consensus.qbft.adaptor.BftEventHandlerAdaptor;
import org.hyperledger.besu.consensus.common.bft.BlockTimer;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.RoundTimer;
import org.hyperledger.besu.consensus.common.bft.blockcreation.ProposerSelector;
import org.hyperledger.besu.consensus.common.bft.events.BftEvents;
import org.hyperledger.besu.consensus.common.bft.events.BlockTimerExpiry;
import org.hyperledger.besu.consensus.common.bft.events.RoundExpiry;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.common.bft.statemachine.FutureMessageBuffer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.adaptor.AdaptorUtil;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockCodecAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockHeaderAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockInterfaceAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockchainAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftFinalStateImpl;
import org.hyperledger.besu.consensus.qbft.core.messagedata.CommitMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.PrepareMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.ProposalMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.RoundChangeMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedConsensus;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedHook;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecisionEvidence;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecisionJournal;
import org.hyperledger.besu.consensus.qbft.core.statemachine.BaseQbftBlockHeightManager;
import org.hyperledger.besu.consensus.qbft.core.statemachine.QbftBlockHeightManagerFactory;
import org.hyperledger.besu.consensus.qbft.core.statemachine.QbftController;
import org.hyperledger.besu.consensus.qbft.core.statemachine.QbftRound;
import org.hyperledger.besu.consensus.qbft.core.statemachine.RoundChangeManager;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCreatorFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftNewChainHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.RLP;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.function.LongPredicate;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 3, proof P3 of PROIECT-CAP-DECIS-2026-09-29.md: the
 * UPSTREAM {@link QbftController} with the patched adaptor ({@link QbftBlockchainAdaptor} with D), the
 * patched final state ({@link QbftFinalStateImpl} with D) and the wiring ({@link AereDecidedConsensus}
 * through {@link AereDecidedChainView#install}, exactly what the builder calls), over a REAL in-memory
 * DefaultBlockchain carrying real QBFT extra data, with the decided head's block choice rule installed.
 * Commits, proposals, prepares and round changes are signed by real node keys with the upstream
 * MessageFactory. Only the height managers are recorded stand-ins (what the controller hands them is
 * the measurement), and the wiring's executor is a queue the proof drains, so "not on the QBFT thread"
 * is visible.
 *
 * <p>Four validators: Q = 3, f = 1, f + 1 = 2. H_ev = 3, so the PROOF height is H_ev - 1 = 2 (the
 * second review of step 3, 2026-10-01: the parent of H_ev must be a proved block): with the chain at
 * 1 or above, the decided head is block 1 (Q5 stops below the proof height) and the node runs height
 * 2 over it, the way rule D runs every later height (one proof builds its wiring far below H_ev =
 * 300). Until 2026-10-01 these proofs ran with H_ev = 2 and Q5 up to H_ev - 1 = 1: the same heights,
 * with the boundary one height lower.
 *
 * <p>Four proofs answer the adversarial review of step 3 (2026-09-30): the collector's D from one
 * source across H_ev, a validator more than W behind coming back on a live quorum with Q3 off, only
 * the committing round's own commit as a vote, and a proof retained when the collector already
 * follows its height. Four answer the second review (2026-10-01): a one-key sibling at the proof
 * height neither starts H_ev nor splits the nodes, a proof at the proof height overrides an unproved
 * line below it, and the durable floor (no vote below it; a proof against it is a conflict).
 *
 * <p>Teza Q3 (D-470, 2026-10-01): the wiring hands Q3 the answer of ONE function, AereCertifiedDecision
 * (the block a certified anchor's certificate decides), not a Keff; the proof of Q3 here measures the
 * WIRING (the view moves D onto exactly what that function answers), and AereCertifiedDecisionTest
 * measures the function.
 */
public class QbftControllerDecidedHeadTest {

  private static final long H_EV = 3L;

  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();
  private final QbftBlockInterface blockInterface =
      new QbftBlockInterfaceAdaptor(new BftBlockInterface(codec));
  private final QbftBlockCodec blockCodec = new QbftBlockCodecAdaptor(codec);
  private final List<NodeKey> keys = new ArrayList<>();
  private final List<Address> validators = new ArrayList<>();
  private NodeKey outsider;
  private long tag;

  @TempDir Path tmp;

  @BeforeEach
  public void setUp() {
    AereDecidedHook.reset();
    for (int i = 0; i < 4; i++) {
      final NodeKey k = NodeKeyUtils.generate();
      keys.add(k);
      validators.add(Util.publicKeyToAddress(k.getPublicKey()));
    }
    outsider = NodeKeyUtils.generate();
  }

  @AfterEach
  public void tearDown() {
    AereDecidedHook.reset();
  }

  // ------------------------------------------------------------------------------------------
  // P3 (a): a provisional head does not start the next height; D does, posted off the QBFT thread
  // ------------------------------------------------------------------------------------------

  @Test
  public void aProvisionalHeadDoesNotStartTheNextHeightTheDecidedHeadDoes() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World w = new World(g, List.of(b1, b2), H_EV, true);
    assertThat(w.head.decided().hash()).as("D is block 1 (Q5)").isEqualTo(b1.getHash());
    assertThat(w.chain.getChainHeadHeader().getHash())
        .as("the canonical head is the provisional block 2")
        .isEqualTo(b2.getHash());
    assertThat(w.createdParents()).as("start() runs on D, not on the canonical head").containsExactly(1L);

    w.controller.handleNewBlockEvent(newHead(b2.getHeader()));
    assertThat(w.createdParents())
        .as("a new chain head that is not D starts nothing")
        .containsExactly(1L);

    w.wiring.ownRoundDecided(new QbftBlockAdaptor(b2), 0);
    assertThat(w.head.decided().hash())
        .as("the own-round decision is handed to the wiring's executor, not done on this thread")
        .isEqualTo(b1.getHash());
    w.drain();
    assertThat(w.head.decided().hash()).as("Q1 of the own round moved D").isEqualTo(b2.getHash());
    assertThat(w.posted)
        .as("the move of D posts exactly one new chain head, D's")
        .extracting(BlockHeader::getHash)
        .containsExactly(b2.getHash());

    w.controller.handleNewBlockEvent(newHead(w.posted.get(0)));
    assertThat(w.createdParents()).as("D starts the next height").containsExactly(1L, 2L);
  }

  // ------------------------------------------------------------------------------------------
  // P3 (b): the height guard runs on D, so messages of D+1 are handled while the canonical head is ahead
  // ------------------------------------------------------------------------------------------

  @Test
  public void messagesOfTheNextHeightAreHandledWhileTheCanonicalHeadIsAhead() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World w = new World(g, List.of(b1, b2), H_EV, true);
    w.deliver(prepare(1, 2, b2.getHash()));
    w.deliver(commit(2, b2, 0));
    assertThat(w.handled())
        .as("a prepare and a commit of height 2 reach the height manager of height 2")
        .contains("prepare 2/0 " + validators.get(1), "commit 2/0 " + validators.get(2));
  }

  // ------------------------------------------------------------------------------------------
  // P3 (c): the echo
  // ------------------------------------------------------------------------------------------

  @Test
  public void aRoundChangeForADecidedHeightIsEchoedOnceAndTheLaggardAdvancesOnTheEcho() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final Block b3 = block(b2, 1);
    final World decider = new World(g, List.of(b1, b2, b3), H_EV, true);
    for (int i = 1; i <= 3; i++) {
      decider.deliver(commit(i, b2, 0));
    }
    decider.drain();
    assertThat(decider.head.decided().hash())
        .as("the decider decided block 2 by Q1 from the commits it heard")
        .isEqualTo(b2.getHash());
    for (int i = 1; i <= 3; i++) {
      decider.deliver(commit(i, b3, 0));
    }
    decider.drain();
    assertThat(decider.head.decided().hash()).as("and then block 3").isEqualTo(b3.getHash());
    assertThat(decider.wiring.evidence().retainedProof(2)).as("the proofs are retained for the echo").isPresent();
    assertThat(decider.wiring.evidence().retainedProof(3)).isPresent();

    decider.deliver(roundChange(keys.get(3), 2, 1));
    assertThat(decider.echoed)
        .as("a RoundChange at a decided height from a member of its set: the three commits, once")
        .hasSize(3);
    decider.deliver(roundChange(keys.get(3), 2, 2));
    assertThat(decider.echoed).as("the same author again within 10 s: no second echo").hasSize(3);
    decider.deliver(roundChange(keys.get(3), 3, 1));
    assertThat(decider.echoed)
        .as("the same author within 10 s at ANOTHER decided height: no echo either (one per author)")
        .hasSize(3);
    decider.deliver(roundChange(outsider, 2, 1));
    assertThat(decider.echoed).as("an author outside the set: no echo").hasSize(3);
    decider.deliver(roundChange(keys.get(2), 3, 1));
    assertThat(decider.echoed).as("another member: its own echo").hasSize(6);
    decider.time.set(decider.time.get() + AereDecidedConsensus.ECHO_INTERVAL_MILLIS + 1);
    decider.deliver(roundChange(keys.get(3), 2, 3));
    assertThat(decider.echoed).as("the first author after 10 s: echoed again").hasSize(9);
    assertThat(decider.wiring.echoes()).isEqualTo(3);

    final World laggard = new World(g, List.of(b1, b2), H_EV, false);
    assertThat(laggard.head.decided().hash()).as("control: the laggard is still at 1").isEqualTo(b1.getHash());
    for (final MessageData m : decider.echoed.subList(0, 3)) {
      final Commit c = CommitMessageData.fromMessageData(m).decode();
      laggard.wiring.observe(c, () -> m);
    }
    laggard.drain();
    assertThat(laggard.head.decided().hash())
        .as("the laggard decided block 2 on the echoed commits alone")
        .isEqualTo(b2.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // P3 (d): replay from the collector beyond the future-message buffer
  // ------------------------------------------------------------------------------------------

  @Test
  public void startingAHeightReplaysTheMessagesTheFutureBufferCouldNotKeep() {
    final Block g = block(null, 1);
    final List<Block> line = new ArrayList<>();
    Block p = g;
    for (int i = 1; i <= 24; i++) {
      p = block(p, 1);
      line.add(p);
    }
    final World w = new World(g, line, H_EV, true);
    assertThat(w.createdParents()).containsExactly(1L);
    w.deliver(prepare(1, 25, Hash.hash(Bytes.of(25))));
    assertThat(w.log).as("height 25 is beyond the future buffer (10): nothing reaches a manager").isEmpty();
    assertThat(w.wiring.rawAt(25)).as("the collector keeps it (window 256)").isEqualTo(1);

    assertThat(w.head.advance(line.get(23).getHash(), AereDecidedHead.Proof.Q3))
        .isEqualTo(AereDecidedHead.Outcome.ADVANCED);
    assertThat(w.posted).extracting(BlockHeader::getNumber).containsExactly(24L);
    w.controller.handleNewBlockEvent(newHead(w.posted.get(0)));
    assertThat(w.createdParents()).containsExactly(1L, 24L);
    assertThat(w.handled())
        .as("the manager of height 25 receives the kept prepare exactly once")
        .containsExactly("prepare 25/0 " + validators.get(1));
  }

  // ------------------------------------------------------------------------------------------
  // the raw store for the replay: validators only, bounded per (height, author)
  // ------------------------------------------------------------------------------------------

  @Test
  public void theRawStoreKeepsValidatorsOnlyAndBoundsEachAuthor() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final World w = new World(g, List.of(b1), H_EV, true);
    w.deliver(prepareBy(outsider, 20, Hash.hash(Bytes.of(1))));
    assertThat(w.wiring.rawAt(20)).as("a non-validator's message is not kept").isZero();
    for (int i = 0; i < 100; i++) {
      w.deliver(prepare(1, 20, Hash.hash(Bytes.ofUnsignedInt(1000 + i))));
    }
    assertThat(w.wiring.rawAt(20))
        .as("one validator floods height 20: it keeps its quota")
        .isEqualTo(AereDecidedConsensus.MAX_RAW_PER_AUTHOR_HEIGHT);
    w.deliver(prepare(2, 20, Hash.hash(Bytes.of(2))));
    assertThat(w.wiring.rawAt(20))
        .as("and another validator's message at the same height is still kept")
        .isEqualTo(AereDecidedConsensus.MAX_RAW_PER_AUTHOR_HEIGHT + 1);
    assertThat(w.wiring.rawRefused()).isEqualTo(100L - AereDecidedConsensus.MAX_RAW_PER_AUTHOR_HEIGHT);
    assertThat(w.wiring.rawBytesOf(validators.get(1))).isPositive();
  }

  // ------------------------------------------------------------------------------------------
  // observe-first: a laggard (D-419) leaves its height on f+1 commits of the next height
  // ------------------------------------------------------------------------------------------

  @Test
  public void aLaggardLeavesItsHeightOnFPlusOneCommitsOfTheNextHeight() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final Block c3 = block(b2, 1);
    final World w = new World(g, List.of(b1, b2), H_EV, true);
    w.deliver(proposal(1, c3));
    w.deliver(commit(1, c3, 0));
    w.deliver(commit(2, c3, 0));
    w.drain();
    assertThat(w.head.decided().hash())
        .as("Q2: f+1 = 2 commits of height 3 on a child of block 2 decide block 2")
        .isEqualTo(b2.getHash());
    w.controller.handleNewBlockEvent(newHead(w.posted.get(0)));
    assertThat(w.createdParents()).containsExactly(1L, 2L);
    assertThat(w.handled())
        .as("the buffered messages of height 3 reach its manager once each, not twice")
        .containsExactly(
            "proposal 3/0 " + validators.get(1),
            "commit 3/0 " + validators.get(1),
            "commit 3/0 " + validators.get(2));
  }

  // ------------------------------------------------------------------------------------------
  // the final state: the set after D
  // ------------------------------------------------------------------------------------------

  @Test
  public void theValidatorSetIsTheSetAfterTheDecidedHead() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final List<Address> atHead = List.of(validators.get(1), validators.get(2), validators.get(3), outsiderAddress());
    final ValidatorProvider vp = mock(ValidatorProvider.class);
    when(vp.getValidatorsAtHead()).thenReturn(atHead);
    when(vp.getValidatorsAfterBlock(any())).thenReturn(validators);
    when(vp.getValidatorsForBlock(any())).thenReturn(validators);
    final MutableBlockchain chain = chain(g, List.of(b1, b2));
    final AereDecidedHead head = new AereDecidedHead(chain, H_EV, tmp.resolve("fs-head"), 256, m -> {});
    head.restore(List.of());
    final QbftFinalStateImpl fs = finalState(vp, head);
    assertThat(fs.getValidators()).as("the set after D (block 1), not the set at the provisional head").isEqualTo(validators);
    assertThat(fs.isLocalNodeValidator()).isTrue();
    assertThat(fs.getQuorum()).isEqualTo(3);
    final QbftFinalStateImpl upstream = finalState(vp, null);
    assertThat(upstream.getValidators()).as("control: without D the set at the head").isEqualTo(atHead);
    assertThat(upstream.isLocalNodeValidator()).isFalse();
  }

  /**
   * D-571: isLocalNodeValidator looks for this node in the set of getValidators() as AerePqIdentity.local
   * names it at the height that set seals: D + 1 under rule D, the head + 1 otherwise (the builder hands the
   * final state the head's number), the latest epoch's naming with neither. Epoch A (bind 1, H_id = 2) links
   * id X to this node's key; epoch B (bind 3) moves that link to another key; epoch C (bind 5) moves it to a
   * third. With D = block 1 the set seals height 2 (epoch A: this node is X, a voter); with the head at 2 and
   * no D it seals height 3 (epoch B: this node's key is no longer X, the second key is); with neither, epoch C
   * names X. The earlier form took no height and accepted the link of any installed epoch. An epoch at
   * bind 4 (X to a fourth key) fixes the head + 1 from above as well (the review of the branch: with
   * epochs at 1, 3 and 5 only, head + 2 fell in epoch B too and passed).
   */
  @Test
  public void theLocalNodeIsLookedForAtTheHeightTheSetSeals() {
    final Address idX = Address.fromHexString("0x00000000000000000000000000000000000000d1");
    final Address moved = Address.fromHexString("0x00000000000000000000000000000000000000c1");
    final java.util.TreeMap<Long, PqRegistryV3.Registry> epochs = new java.util.TreeMap<>();
    epochs.put(1L, epochLinking(1L, idX, validators.get(0)));
    epochs.put(3L, epochLinking(3L, idX, moved));
    epochs.put(
        4L, epochLinking(4L, idX, Address.fromHexString("0x00000000000000000000000000000000000000c3")));
    final Address third = Address.fromHexString("0x00000000000000000000000000000000000000c2");
    epochs.put(5L, epochLinking(5L, idX, third));
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final List<Address> set = List.of(idX, validators.get(1), validators.get(2), validators.get(3));
    final ValidatorProvider vp = mock(ValidatorProvider.class);
    when(vp.getValidatorsAtHead()).thenReturn(set);
    when(vp.getValidatorsAfterBlock(any())).thenReturn(set);
    when(vp.getValidatorsForBlock(any())).thenReturn(set);
    final MutableBlockchain chain = chain(g, List.of(b1, b2));
    final AereDecidedHead head = new AereDecidedHead(chain, H_EV, tmp.resolve("fs-d571"), 256, m -> {});
    head.restore(List.of());
    assertThat(head.decided().number()).as("the fixture: D is block 1").isEqualTo(1L);
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(2L, epochs));
    try {
      assertThat(finalState(vp, head, keys.get(0), validators.get(0), chain::getChainHeadBlockNumber).isLocalNodeValidator())
          .as("under rule D the set seals D + 1 = 2, where epoch A links this node's key to X")
          .isTrue();
      assertThat(finalState(vp, null, keys.get(0), validators.get(0), chain::getChainHeadBlockNumber).isLocalNodeValidator())
          .as("without D the set at the head (2) seals 3, where epoch B moved X to another key")
          .isFalse();
      assertThat(finalState(vp, null, keys.get(0), validators.get(0), null).isLocalNodeValidator())
          .as("with neither, the latest epoch's naming")
          .isFalse();
      assertThat(finalState(vp, head, outsider, moved, chain::getChainHeadBlockNumber).isLocalNodeValidator())
          .as("a node on the new key is not X at D + 1 = 2, before epoch B")
          .isFalse();
      assertThat(finalState(vp, null, outsider, moved, chain::getChainHeadBlockNumber).isLocalNodeValidator())
          .as("and is X at the head + 1 = 3")
          .isTrue();
      assertThat(finalState(vp, null, outsider, third, null).isLocalNodeValidator())
          .as("with neither, the latest epoch's naming: epoch C links X to the third key")
          .isTrue();
    } finally {
      AerePqIdentity.uninstall();
    }
  }

  /**
   * D-571 (the review of the branch): the set and the height it seals go together, and a missing header
   * of D sends both to the head. Two rows: in epoch A (bind 1, H_id = 2) this node's key is row X and
   * the key `moved` is no row; in epoch B (bind 3) this node's key is row Y and `moved` is row X. The set
   * after D (block 1) holds X, the set at the head (2) holds Y. Under rule D the set after D seals 2,
   * where this node is X; without D the set at the head seals 3, where it is Y; with D's header missing
   * from the chain (provable, but not held) getValidators falls to the set at the head, and so must the
   * height, to 3. A height that left D + 1 while the set stayed, or the reverse, answers false here.
   */
  @Test
  public void theSetAndTheHeightItSealsGoTogetherAndAMissingHeaderOfDFallsToTheHead() {
    final Address idX = Address.fromHexString("0x00000000000000000000000000000000000000d1");
    final Address idY = Address.fromHexString("0x00000000000000000000000000000000000000d2");
    final Address moved = Address.fromHexString("0x00000000000000000000000000000000000000c1");
    final Address free = Address.fromHexString("0x00000000000000000000000000000000000000c9");
    final java.util.TreeMap<Long, PqRegistryV3.Registry> epochs = new java.util.TreeMap<>();
    epochs.put(1L, epochLinking(1L, idX, validators.get(0), idY, free));
    epochs.put(3L, epochLinking(3L, idX, moved, idY, validators.get(0)));
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final List<Address> afterD = List.of(idX, validators.get(1), validators.get(2), validators.get(3));
    final List<Address> atHead = List.of(idY, validators.get(1), validators.get(2), validators.get(3));
    final ValidatorProvider vp = mock(ValidatorProvider.class);
    when(vp.getValidatorsAtHead()).thenReturn(atHead);
    when(vp.getValidatorsAfterBlock(any())).thenReturn(afterD);
    when(vp.getValidatorsForBlock(any())).thenReturn(afterD);
    final MutableBlockchain chain = chain(g, List.of(b1, b2));
    final AereDecidedHead head = new AereDecidedHead(chain, H_EV, tmp.resolve("fs-d571-pair"), 256, m -> {});
    head.restore(List.of());
    assertThat(head.decided().number()).as("the fixture: D is block 1").isEqualTo(1L);
    final MutableBlockchain lost = org.mockito.Mockito.spy(chain);
    org.mockito.Mockito.doReturn(Optional.empty()).when(lost).getBlockHeader(b1.getHash());
    final AereDecidedHead headLost =
        new AereDecidedHead(lost, H_EV, tmp.resolve("fs-d571-lost"), 256, m -> {});
    headLost.restore(List.of());
    assertThat(headLost.decided().number()).as("the fixture: D is block 1 there too").isEqualTo(1L);
    assertThat(headLost.decidedHeader()).as("the fixture: D's header is not held").isEmpty();
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(2L, epochs));
    try {
      assertThat(finalState(vp, head, keys.get(0), validators.get(0), chain::getChainHeadBlockNumber).isLocalNodeValidator())
          .as("under rule D the set after D seals D + 1 = 2, where this node is X")
          .isTrue();
      assertThat(finalState(vp, null, keys.get(0), validators.get(0), chain::getChainHeadBlockNumber).isLocalNodeValidator())
          .as("without D the set at the head seals 3, where this node is Y")
          .isTrue();
      assertThat(finalState(vp, headLost, keys.get(0), validators.get(0), lost::getChainHeadBlockNumber).isLocalNodeValidator())
          .as("with the header of D missing the set and the height both fall to the head: Y at 3")
          .isTrue();
      assertThat(finalState(vp, head, outsider, moved, chain::getChainHeadBlockNumber).isLocalNodeValidator())
          .as("a node on the key epoch B gives X is not X at D + 1 = 2")
          .isFalse();
    } finally {
      AerePqIdentity.uninstall();
    }
  }

  private QbftFinalStateImpl finalState(
      final ValidatorProvider vp,
      final AereDecidedHead head,
      final NodeKey key,
      final Address local,
      final java.util.function.LongSupplier headNumber) {
    return new QbftFinalStateImpl(
        vp,
        key,
        local,
        mock(ProposerSelector.class),
        mock(ValidatorMulticaster.class),
        mock(RoundTimer.class),
        mock(BlockTimer.class),
        mock(QbftBlockCreatorFactory.class),
        Clock.systemUTC(),
        head,
        headNumber);
  }

  /** One row (id, ECDSA link), built from the records: only the link rule is under test. */
  private static PqRegistryV3.Registry epochLinking(
      final long bindHeight, final Address id, final Address link) {
    final PqRegistryV3.Row row =
        new PqRegistryV3.Row(
            0,
            id.getBytes().toArrayUnsafe(),
            new java.util.TreeMap<>(),
            null,
            java.util.Map.of(),
            link.getBytes().toArrayUnsafe(),
            null);
    return new PqRegistryV3.Registry(
        2800L, bindHeight, 1, List.of(row), List.of(Bytes32.ZERO), Bytes32.ZERO, Bytes32.ZERO);
  }

  /** Two rows (id, ECDSA link) each, built from the records: only the link rule is under test. */
  private static PqRegistryV3.Registry epochLinking(
      final long bindHeight,
      final Address id0,
      final Address link0,
      final Address id1,
      final Address link1) {
    final List<PqRegistryV3.Row> rows = new ArrayList<>();
    int i = 0;
    for (final Address[] r : List.of(new Address[] {id0, link0}, new Address[] {id1, link1})) {
      rows.add(
          new PqRegistryV3.Row(
              i++,
              r[0].getBytes().toArrayUnsafe(),
              new java.util.TreeMap<>(),
              null,
              java.util.Map.of(),
              r[1].getBytes().toArrayUnsafe(),
              null));
    }
    return new PqRegistryV3.Registry(
        2800L, bindHeight, 2, rows, List.of(Bytes32.ZERO, Bytes32.ZERO), Bytes32.ZERO, Bytes32.ZERO);
  }

  // ------------------------------------------------------------------------------------------
  // below H_ev: the controller with rule D wired behaves exactly as upstream
  // ------------------------------------------------------------------------------------------

  @Test
  public void belowTheActivationHeightTheControllerBehavesAsUpstreamOnRandomScripts() throws Exception {
    final int scripts = 300;
    long events = 0;
    long entries = 0;
    long starts = 0;
    int divergent = 0;
    for (int s = 0; s < scripts; s++) {
      final Random rnd = new Random(0xD412L * 1000 + s);
      final Block g = block(null, 1);
      final List<Block> base = new ArrayList<>();
      Block p = g;
      for (int i = 0; i < 3; i++) {
        p = block(p, 1);
        base.add(p);
      }
      final List<Object> script = script(rnd, base);
      events += script.size();
      AereDecidedHook.reset();
      final World a = new World(g, base, AereDecidedHead.DEFAULT_MAX_WALK, false, true);
      final List<String> la = a.run(script);
      final World b = new World(g, base, 1_000_000L, true, false);
      final List<String> lb = b.run(script);
      AereDecidedHook.reset();
      entries += la.size();
      starts += la.stream().filter(x -> x.startsWith("start ")).count();
      if (!la.equals(lb)) {
        divergent++;
      }
    }
    System.out.println(
        "AERE D-412 step3 differential below H_ev: scripts="
            + scripts
            + " events="
            + events
            + " recorded="
            + entries
            + " heightStarts="
            + starts
            + " divergent="
            + divergent);
    assertThat(starts).as("control: the scripts start new heights").isGreaterThan(scripts);
    assertThat(divergent).as("scripts whose recorded behaviour differs").isZero();
  }

  // ------------------------------------------------------------------------------------------
  // the own round: Q1, the own commit only at the decision, the proof retained with it
  // ------------------------------------------------------------------------------------------

  @Test
  public void theOwnRoundDecidesWithTheOwnCommitCountedOnlyAtTheDecision() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World w = new World(g, List.of(b1, b2), H_EV, true);
    final QbftBlock qb2 = new QbftBlockAdaptor(b2);
    final Hash digest = blockInterface.replaceRoundForCommitBlock(qb2, 0).getHash();
    final Commit own =
        new MessageFactory(keys.get(0), blockCodec)
            .createCommit(new ConsensusRoundIdentifier(2, 0), digest, seal(0, digest));
    w.wiring.ownCommit(own);
    w.deliver(commit(1, b2, 0));
    w.deliver(commit(2, b2, 0));
    w.drain();
    assertThat(w.wiring.evidence().countedAuthors(2))
        .as("before its round commits, the own commit is not counted (2 of Q = 3)")
        .containsExactlyInAnyOrder(validators.get(1), validators.get(2));
    assertThat(w.head.decided().hash()).isEqualTo(b1.getHash());
    w.wiring.ownRoundDecided(qb2, 0);
    w.drain();
    assertThat(w.head.decided().hash()).as("Q1 of the own round").isEqualTo(b2.getHash());
    final Optional<AereDecisionEvidence.Proof> proof = w.wiring.evidence().retainedProof(2);
    assertThat(proof).as("the echo proof is retained").isPresent();
    assertThat(proof.get().authors())
        .as("with the own commit in it")
        .containsExactlyInAnyOrder(validators.get(0), validators.get(1), validators.get(2));
  }

  // ------------------------------------------------------------------------------------------
  // Q3 wired: a stored certified anchor moves D onto exactly the block its certificate decides
  // (renamed 2026-10-01 from aStoredCertifiedAnchorDecidesItsParentOnlyWithKeffAtLeastFPlusOne, teza Q3:
  // the view no longer reads a Keff; what the certificate decides is AereCertifiedDecision's)
  // ------------------------------------------------------------------------------------------

  @Test
  public void aStoredCertifiedAnchorMovesDOntoTheBlockItsCertificateDecides() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final Block b3 = block(b2, 1);
    final Block b4 = block(b3, 1);
    // the certificate of the anchor at 4 decides its GRANDPARENT 2 (the form from H_hdr)
    final World on =
        new World(
            g,
            List.of(b1),
            H_EV,
            true,
            h -> h % 4 == 0,
            h ->
                h.getNumber() == 4L
                    ? Optional.of(new AereDecidedHead.Decided(2L, b2.getHash()))
                    : Optional.empty());
    on.appendAll(List.of(b2, b3, b4));
    on.drain();
    assertThat(on.head.decided().hash())
        .as("anchor 4 moves D onto 2, the block its certificate decides, and not onto its parent 3")
        .isEqualTo(b2.getHash());
    AereDecidedHook.reset();
    final World off = new World(g, List.of(b1), H_EV, true, h -> h % 4 == 0, h -> Optional.empty());
    off.appendAll(List.of(b2, b3, b4));
    off.drain();
    assertThat(off.head.decided().hash())
        .as("control: a certificate that decides nothing moves nothing")
        .isEqualTo(b1.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // review of step 3 (2026-09-30), BLOCKING 1: the collector's D comes from the chain, one source
  // ------------------------------------------------------------------------------------------

  /**
   * A validator whose wiring is built with the chain far below H_ev - W (the activation path planned
   * for 28001 and 2800): below the proof height H_ev - 1 its D is moved by the canonical head (Q5),
   * never by the wiring. Above it the collector must work above THAT D, or it drops every commit of
   * H_ev. The decider decides H_ev on commits it HEARD (no own round) and retains the proof; the
   * laggard, whose canonical head is already ten blocks past H_ev (so H_ev is not a live height for
   * it), decides H_ev on the echo. (2026-10-01: Q5 now stops at H_ev - 2, so the proof of H_ev also
   * decides H_ev - 1 as its ancestor.)
   */
  @Test
  public void aCollectorBuiltFarBelowHevFollowsTheDecidedHeadAcrossHev() {
    final long hEv = 300L;
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final List<Block> line = new ArrayList<>();
    Block p = b1;
    for (long n = 2; n <= hEv + 10; n++) {
      p = block(p, 1);
      line.add(p);
    }
    final Block atHev = line.get((int) (hEv - 2));
    assertThat(atHev.getHeader().getNumber()).isEqualTo(hEv);

    final World decider = new World(g, List.of(b1), hEv, true);
    assertThat(decider.wiring.evidence().decidedHeight())
        .as("control: the collector is built at D = 1, more than W below H_ev")
        .isEqualTo(1L);
    decider.appendAll(line.subList(0, (int) (hEv - 1)));
    decider.drain();
    assertThat(decider.head.decided().number())
        .as("control: D = H_ev - 2, moved by the canonical head (Q5, which stops below the proof height), not by the wiring")
        .isEqualTo(hEv - 2);
    for (int i = 1; i <= 3; i++) {
      decider.deliver(commit(i, atHev, 0));
    }
    decider.drain();
    assertThat(decider.head.decided().hash())
        .as("Q1 of H_ev from the commits the decider heard (no own round)")
        .isEqualTo(atHev.getHash());
    final Optional<AereDecisionEvidence.Proof> proof =
        decider.wiring.evidence().retainedProof(hEv);
    assertThat(proof).as("the proof of H_ev is retained for the echo").isPresent();
    assertThat(proof.get().authors())
        .containsExactlyInAnyOrder(validators.get(1), validators.get(2), validators.get(3));
    decider.deliver(roundChange(keys.get(3), hEv, 1));
    assertThat(decider.echoed).as("a RoundChange at H_ev is answered with the three commits").hasSize(3);

    final World laggard = new World(g, List.of(b1), hEv, false);
    laggard.appendAll(line);
    laggard.drain();
    assertThat(laggard.head.decided().number()).as("control: the laggard's D is H_ev - 2 (Q5)").isEqualTo(hEv - 2);
    assertThat(laggard.chain.getChainHeadBlockNumber())
        .as("control: its canonical head is past the live heights of H_ev")
        .isEqualTo(hEv + 10);
    for (final MessageData m : decider.echoed) {
      final Commit c = CommitMessageData.fromMessageData(m).decode();
      laggard.wiring.observe(c, () -> m);
    }
    laggard.drain();
    assertThat(laggard.head.decided().hash())
        .as("the laggard decided H_ev on the echoed commits")
        .isEqualTo(atHev.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // review of step 3, MAJOR: a validator more than W behind comes back on a LIVE quorum, Q3 off
  // ------------------------------------------------------------------------------------------

  @Test
  public void aValidatorMoreThanWBehindComesBackOnALiveQuorumWithQ3Off() {
    final Block g = block(null, 1);
    final List<Block> line = new ArrayList<>();
    Block p = g;
    for (int i = 1; i <= AereDecidedHead.DEFAULT_MAX_WALK + 51; i++) {
      p = block(p, 1);
      line.add(p);
    }
    final World w = new World(g, line, H_EV, true, h -> h % 4 == 0, h -> Optional.empty());
    w.wiring.evaluate();
    w.drain();
    assertThat(w.head.decided().number())
        .as("control: Q3 is OFF (the certificates decide nothing), the anchors of the window move nothing")
        .isEqualTo(1L);
    assertThat(w.chain.getChainHeadBlockNumber() - w.head.decided().number())
        .as("control: D is more than W behind the canonical head")
        .isGreaterThan(AereDecidedHead.DEFAULT_MAX_WALK);
    final Block live = block(line.get(line.size() - 1), 1);
    w.deliver(proposal(1, live));
    for (int i = 1; i <= 3; i++) {
      w.deliver(commit(i, live, 0));
    }
    w.appendAll(List.of(live));
    w.drain();
    assertThat(w.head.decided().hash())
        .as("a full quorum of the live height moves D over the gap, on the canonical line")
        .isEqualTo(live.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // review of step 3, MAJOR: only the committing round's own commit is a vote
  // ------------------------------------------------------------------------------------------

  /**
   * The node accepted b0 at round 0 but never got prepared (its round-0 commit was created at the
   * proposal and never sent); round 0 still gathered Q - 1 = 2 real commits on b0. Round 1 committed b.
   * If the unsent round-0 commit became a vote, the collector would hold a quorum on b0 that never
   * existed on the network, and the evaluation would move D onto b0 when the advance onto b fails (a
   * full disk, D-388): here every durable write fails, so D cannot move and the collector is read.
   */
  @Test
  public void theOwnCommitOfARoundThatDidNotCommitIsNeverAVote() throws IOException {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b = block(b1, 1);
    final Block b0 = block(b1, 1);
    final World w = new World(g, List.of(b1, b), H_EV, true);
    w.appendAll(List.of(b0));
    assertThat(w.chain.getChainHeadHeader().getHash())
        .as("control: b is the head, b0 a stored fork")
        .isEqualTo(b.getHash());
    assertThat(w.chain.getBlockHeader(b0.getHash())).isPresent();
    Files.createDirectories(w.head.file().resolve("blocked"));
    final QbftBlock qb = new QbftBlockAdaptor(b);
    final QbftBlock qb0 = new QbftBlockAdaptor(b0);
    w.deliver(commit(1, b0, 0));
    w.deliver(commit(2, b0, 0));
    w.wiring.ownCommit(ownCommit(b0, 0));
    w.wiring.ownCommit(ownCommit(b, 1));
    w.deliver(commit(2, b, 1));
    w.deliver(commit(3, b, 1));
    w.wiring.ownRoundDecided(qb, 1);
    w.drain();
    assertThat(w.head.notDurableCount())
        .as("control: the advance was asked for and could not be written")
        .isPositive();
    assertThat(w.head.decided().hash()).isEqualTo(b1.getHash());
    assertThat(w.wiring.evidence().quorumFor(qb0))
        .as("no quorum on b0: its 2 real commits and the UNSENT own commit of round 0 are not Q = 3")
        .isEmpty();
    final Optional<AereDecisionEvidence.Proof> onB = w.wiring.evidence().quorumFor(qb);
    assertThat(onB)
        .as("control: the own commit of the committing round IS a vote (Q on b at round 1)")
        .isPresent();
    assertThat(onB.get().round()).isEqualTo(1);
    assertThat(onB.get().authors()).contains(validators.get(0));
    assertThat(w.wiring.ownCommitsNotCounted())
        .as("the own commit of round 0 was dropped at the decision")
        .isEqualTo(1L);
  }

  // ------------------------------------------------------------------------------------------
  // review of step 3: the proof is retained when the collector already follows D at its height
  // ------------------------------------------------------------------------------------------

  /**
   * The interleaving of production: the wiring's executor moves D on the chain, and before it tells
   * the collector, the QBFT thread handles a message and brings the collector up to the chain's D. The
   * proof must still be retained for the echo.
   */
  @Test
  public void aProofIsRetainedEvenWhenTheCollectorAlreadyFollowsItsHeight() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World w = new World(g, List.of(b1, b2), H_EV, true);
    for (int i = 1; i <= 3; i++) {
      w.deliver(commit(i, b2, 0));
    }
    final MessageData next = prepare(1, 3, Hash.hash(Bytes.of(3)));
    w.head.onAdvanced(
        d -> {
          w.chain.getBlockHeader(d.hash()).ifPresent(w.posted::add);
          w.wiring.observe(PrepareMessageData.fromMessageData(next).decode(), () -> next);
        });
    w.drain();
    assertThat(w.head.decided().hash()).isEqualTo(b2.getHash());
    assertThat(w.wiring.rawAt(3))
        .as("control: the QBFT-thread message was handled between the move of D and the collector")
        .isEqualTo(1);
    assertThat(w.wiring.evidence().retainedProof(2))
        .as("the proof of 2 is retained for the echo all the same")
        .isPresent();
  }

  // ------------------------------------------------------------------------------------------
  // second review of step 3 (2026-10-01), MAJOR: the boundary. The parent of H_ev must be PROVED
  // ------------------------------------------------------------------------------------------

  /**
   * Below H_ev a single key can still make a node adopt a sibling of the block the fleet decides at
   * H_ev - 1 (C1 is upstream behaviour there). If the canonical block at H_ev - 1 were D (Q5), node A
   * would start H_ev over the forged sibling, its comparator would then hold the honest chain as a
   * fork for good and every proof of it would be a CONFLICT: the honest nodes split, for ever. Rule D
   * asks a PROOF for H_ev - 1 instead: A keeps running height 2 over block 1, the forged sibling does
   * not start H_ev, A takes the messages of height 2, and on the quorum it hears it decides B* (the
   * chain rewound onto it) and starts H_ev over B*. Control: B, whose canonical block at 2 was B*,
   * decides the same block.
   */
  @Test
  public void aOneKeySiblingAtTheProofHeightNeitherStartsHevNorSplitsTheNodes() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block bStar = block(b1, 1);
    final Block bForged = block(b1, 1);
    final World a = new World(g, List.of(b1, bForged), H_EV, true);
    assertThat(a.chain.getChainHeadHeader().getHash())
        .as("control: A adopted the forged sibling at H_ev - 1 = 2")
        .isEqualTo(bForged.getHash());
    assertThat(a.head.decided().hash())
        .as("D is block 1: Q5 stops below the proof height, the canonical block at 2 is no proof")
        .isEqualTo(b1.getHash());
    assertThat(a.createdParents()).as("A runs height 2 over block 1").containsExactly(1L);
    a.controller.handleNewBlockEvent(newHead(bForged.getHeader()));
    assertThat(a.createdParents())
        .as("the forged sibling at H_ev - 1 does not start H_ev")
        .containsExactly(1L);
    a.deliver(prepare(1, 2, bStar.getHash()));
    assertThat(a.handled())
        .as("A still takes the messages of height 2")
        .containsExactly("prepare 2/0 " + validators.get(1));
    assertThat(a.wiring.rawAt(2))
        .as("the raw store keeps nothing below H_ev: the replay runs only from H_ev")
        .isZero();
    a.appendAll(List.of(bStar));
    assertThat(a.chain.getChainHeadHeader().getHash())
        .as("control: B* is stored as a fork, the forged sibling stays canonical")
        .isEqualTo(bForged.getHash());
    for (int i = 1; i <= 3; i++) {
      a.deliver(commit(i, bStar, 0));
    }
    a.drain();
    assertThat(a.head.decided().hash()).as("A decides B* on the quorum it heard").isEqualTo(bStar.getHash());
    assertThat(a.chain.getBlockHashByNumber(2L)).as("and the chain is rewound onto B*").contains(bStar.getHash());
    assertThat(a.posted).extracting(BlockHeader::getHash).containsExactly(bStar.getHash());
    a.controller.handleNewBlockEvent(newHead(a.posted.get(0)));
    assertThat(a.created.get(a.created.size() - 1).getHash())
        .as("H_ev starts over B*, the proved parent")
        .isEqualTo(bStar.getHash());
    AereDecidedHook.reset();
    final World b = new World(g, List.of(b1, bStar), H_EV, true);
    for (int i = 1; i <= 3; i++) {
      b.deliver(commit(i, bStar, 0));
    }
    b.drain();
    assertThat(b.head.decided().hash())
        .as("control: B, whose canonical block at 2 was B*, decides the same block: no split")
        .isEqualTo(a.head.decided().hash());
  }

  /**
   * Q5 is no proof: a node whose canonical line below the proof height went through a forged block 1
   * (and a forged block 2 above it) has a Q5 D that a single key chose. A quorum at the proof height
   * on B* (over the honest block 1) moves D onto B* all the same, rewinding the chain, and raises no
   * conflict. Once a proof has moved D, a block off its line is a CONFLICT again (step 2's proofs).
   */
  @Test
  public void aProofAtTheProofHeightOverridesAnUnprovedLineBelowIt() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b1Forged = block(g, 1);
    final Block b2Forged = block(b1Forged, 1);
    final Block bStar = block(b1, 1);
    final World c = new World(g, List.of(b1Forged, b2Forged), H_EV, true);
    c.appendAll(List.of(b1, bStar));
    assertThat(c.chain.getBlockHashByNumber(1L))
        .as("control: the canonical line below the proof height is the forged one")
        .contains(b1Forged.getHash());
    assertThat(c.head.decided().hash())
        .as("control: so the Q5 D is the forged block 1")
        .isEqualTo(b1Forged.getHash());
    for (int i = 1; i <= 3; i++) {
      c.deliver(commit(i, bStar, 0));
    }
    c.drain();
    assertThat(c.head.decided().hash())
        .as("a quorum on B* at the proof height moves D off the unproved line")
        .isEqualTo(bStar.getHash());
    assertThat(c.chain.getBlockHashByNumber(1L))
        .as("and the chain is rewound onto B*'s line")
        .contains(b1.getHash());
    assertThat(c.head.conflicts()).isZero();
  }

  // ------------------------------------------------------------------------------------------
  // second review of step 3 (2026-10-01), MAJOR: the durable floor
  // ------------------------------------------------------------------------------------------

  /**
   * The durable D names block 3, and the chain lost the tail (a power cut): the node holds blocks 1
   * and 2 only. Dropping the file would let it run heights 2 and 3 again; with enough such nodes a
   * height already decided would get a second block. The file stays a FLOOR instead: announced on the
   * alarm path, the node is no voter (no proposal, no vote, no message of its height handled) until D
   * reaches the floor, which it does as soon as block 3 is stored again; then it votes again and the
   * alarm path is told so.
   */
  @Test
  public void belowItsDurableFloorTheNodeNeitherProposesNorVotesUntilTheBlockIsStoredAgain() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final Block b3 = block(b2, 1);
    final AereDecidedHead.Decided recorded = new AereDecidedHead.Decided(3L, b3.getHash());
    final World w = new World(g, List.of(b1, b2), H_EV, true, recorded);
    assertThat(w.head.floor())
        .as("the durable D names block 3, which the chain lost: it stays a floor")
        .contains(recorded);
    assertThat(w.alarms).as("announced on the path a human reads").hasSize(1);
    assertThat(w.alarms.get(0)).startsWith("CRIT " + AereDecidedHead.CODE_FLOOR);
    final QbftFinalStateImpl fs = finalState(w.vp, w.head);
    assertThat(fs.isLocalNodeValidator()).as("below its floor the node is no voter").isFalse();
    w.deliver(prepare(1, 2, b2.getHash()));
    assertThat(w.handled())
        .as("and its controller handles no message of the height it may already have decided")
        .isEmpty();
    w.appendAll(List.of(b3));
    w.drain();
    assertThat(w.head.decided())
        .as("block 3 is stored again: D is the floor's block")
        .isEqualTo(recorded);
    assertThat(w.head.floor()).isEmpty();
    assertThat(fs.isLocalNodeValidator()).as("at its floor the node votes again").isTrue();
    assertThat(w.alarms.get(w.alarms.size() - 1))
        .as("and the alarm path is told it is over")
        .contains(AereDecidedHead.CODE_FLOOR + " RESOLVED");
  }

  /**
   * A quorum on a block 3 other than the one this node wrote durably as decided (more than f faulty,
   * or a corrupted record) must not move D: it is a CONFLICT. What lies below it still moves D (Q2 of
   * block 2, on f + 1 commits of its child), and the recorded block, once stored, becomes D.
   */
  @Test
  public void aProofAgainstTheBlockTheNodeRecordedAsDecidedIsAConflict() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final Block b3 = block(b2, 1);
    final Block b3Other = block(b2, 1);
    final World w =
        new World(g, List.of(b1, b2), H_EV, true, new AereDecidedHead.Decided(3L, b3.getHash()));
    w.appendAll(List.of(b3Other));
    for (int i = 1; i <= 3; i++) {
      w.deliver(commit(i, b3Other, 0));
    }
    w.drain();
    assertThat(w.head.decided().number())
        .as("control: Q2 of block 2 (f + 1 commits of its child) moved D, below the floor")
        .isEqualTo(2L);
    assertThat(w.head.conflicts())
        .as("the quorum on another block 3 than the recorded one is a conflict")
        .isPositive();
    w.appendAll(List.of(b3));
    w.drain();
    assertThat(w.head.decided().hash())
        .as("the recorded block, once stored, is D (the chain rewound onto it)")
        .isEqualTo(b3.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // D-412, project 2(c): the journal of decisions. Each
  // probe has its plant, set at run time in AereDecidedConsensus.restoreFromJournal by the harness:
  //  J3 "numai-podea" (the journaled block is not re-imported) -> RED; J2 "jurnal-fara-q1" (a record
  //  moves D without the collector's Q1) -> RED; J4 "fara-maxim" (records at or below D are used) -> RED.
  // ------------------------------------------------------------------------------------------

  /**
   * J3: the process dies after the decision was journaled and before the block reached the chain (D
   * still the previous block on disk). At the restart the journaled block is re-imported through the
   * importer, the LIVE collector judges the journaled commits, and D moves onto it on Q1, with the
   * proof retained; J5: a laggard's RoundChange for that height is then answered from it.
   */
  @Test
  public void aDecisionJournaledBeforeACrashIsReimportedAndDecidedAtTheRestart() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World a = new World(g, List.of(b1), H_EV, true);
    attachJournal(a, true);
    assertThat(a.head.decided().hash()).isEqualTo(b1.getHash());
    a.wiring.beforeOwnImport(
        new QbftBlockAdaptor(b2),
        0,
        List.of(
            commitBy(keys.get(0), b2, 0),
            commitBy(keys.get(1), b2, 0),
            commitBy(keys.get(2), b2, 0)));
    assertThat(a.wiring.journalWrites()).as("the decision is journaled").isEqualTo(1);
    assertThat(a.wiring.journalFailures()).isZero();
    // the process dies here: b2 never reached the chain, and D on disk is still b1
    AereDecidedHook.reset();
    final World restarted = new World(g, List.of(b1), H_EV, a.dir);
    attachJournal(restarted, true);
    assertThat(restarted.head.decided().hash()).as("before the restore: the durable D").isEqualTo(b1.getHash());
    restarted.wiring.restoreFromJournal();
    assertThat(restarted.chain.getBlockHeader(b2.getHash()))
        .as("the journaled block was re-imported")
        .isPresent();
    assertThat(restarted.head.decided().hash())
        .as("D is the journaled decision, on the collector's Q1")
        .isEqualTo(b2.getHash());
    assertThat(restarted.wiring.evidence().retainedProof(2))
        .as("the proof is retained for the echo")
        .isPresent();
    restarted.wiring.echoIfRoundChange(
        new MessageFactory(keys.get(3), blockCodec)
            .createRoundChange(new ConsensusRoundIdentifier(2, 1), Optional.empty()));
    assertThat(restarted.echoed)
        .as("J5: a laggard's RoundChange for the decided height is answered with the journaled commits")
        .hasSize(3);
  }

  /**
   * J2: three journaled records, each with ONE thing changed from a real decision: Q - 1 commits;
   * commits of two rounds; an author outside the set. None decides anything at the restart (the block
   * may be re-imported; D does not move onto it).
   */
  @Test
  public void aJournalRecordThatIsNotAQuorumOfOneRoundDecidesNothing() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final List<List<Commit>> variants =
        List.of(
            List.of(commitBy(keys.get(0), b2, 0), commitBy(keys.get(1), b2, 0)),
            List.of(
                commitBy(keys.get(0), b2, 0),
                commitBy(keys.get(1), b2, 0),
                commitBy(keys.get(2), b2, 1)),
            List.of(
                commitBy(keys.get(0), b2, 0),
                commitBy(keys.get(1), b2, 0),
                commitBy(outsider, b2, 0)));
    for (final List<Commit> commits : variants) {
      AereDecidedHook.reset();
      final World a = new World(g, List.of(b1), H_EV, true);
      attachJournal(a, true);
      a.wiring.beforeOwnImport(new QbftBlockAdaptor(b2), 0, commits);
      AereDecidedHook.reset();
      final World restarted = new World(g, List.of(b1), H_EV, a.dir);
      attachJournal(restarted, true);
      restarted.wiring.restoreFromJournal();
      assertThat(restarted.head.decided().hash())
          .as("a record that is not Q commits of one round of members decides nothing")
          .isEqualTo(b1.getHash());
    }
  }

  /**
   * J4: a record at or below D is never used: a stale record for a block the node did not decide (a
   * sibling at an earlier height) is not imported, so a journal cannot inject a fork below D.
   */
  @Test
  public void aRecordAtOrBelowTheDecidedHeadIsNeverImported() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final Block b3 = block(b2, 1);
    final Block b2sibling = block(b1, 1);
    final World a =
        new World(g, List.of(b1, b2, b3), H_EV, true, new AereDecidedHead.Decided(3L, b3.getHash()));
    attachJournal(a, true);
    a.wiring.beforeOwnImport(
        new QbftBlockAdaptor(b2sibling),
        0,
        List.of(
            commitBy(keys.get(0), b2sibling, 0),
            commitBy(keys.get(1), b2sibling, 0),
            commitBy(keys.get(2), b2sibling, 0)));
    AereDecidedHook.reset();
    final World restarted = new World(g, List.of(b1, b2, b3), H_EV, a.dir);
    attachJournal(restarted, true);
    assertThat(restarted.head.decided().hash()).isEqualTo(b3.getHash());
    restarted.wiring.restoreFromJournal();
    assertThat(restarted.chain.getBlockHeader(b2sibling.getHash()))
        .as("the record below D was not imported")
        .isEmpty();
    assertThat(restarted.head.decided().hash()).isEqualTo(b3.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // D-609 (2026-11-07): after a COMMON restart the decided window [D - W, D] answers the echo from the journal (28099, 5 Nov:
  // B0 at D - 1, B1 at D, both restarted, an exact quorum of two, rounds up to 6). Each probe has its plant, set at run time by
  // the D-609 harness: E1 "fereastra-nereluata" (the window pass skipped) -> RED; E2 "fara-margine" (the
  // window's lower bound dropped) -> RED; E3 "fara-canonic" (a journaled sibling retained) -> RED; E4 "fara-predicat" (a record
  // retained without the collector's quorum) -> RED; E5 "peste-D" (the pass reaches above D) -> RED.
  // ------------------------------------------------------------------------------------------

  /**
   * E1: the node decided block 2 (its own decision, journaled; D moved onto it at the first restart, J3). It restarts AGAIN with
   * D = 2 durable and the collector's memory gone, as the node ahead does in a common restart: a laggard's RoundChange for 2 is
   * answered with the journaled commits, the laggard decides 2 on them alone, and the restored node's D and chain do not move.
   */
  @Test
  public void d609E1TheDecidedWindowAnswersTheEchoAfterACommonRestart() throws InterruptedException {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World a = new World(g, List.of(b1), H_EV, true);
    attachJournal(a, true);
    a.wiring.beforeOwnImport(
        new QbftBlockAdaptor(b2),
        0,
        List.of(
            commitBy(keys.get(0), b2, 0),
            commitBy(keys.get(1), b2, 0),
            commitBy(keys.get(2), b2, 0)));
    AereDecidedHook.reset();
    final World first = new World(g, List.of(b1), H_EV, a.dir);
    attachJournal(first, true);
    first.wiring.restoreFromJournal();
    assertThat(first.wiring.awaitEchoWindowRestore(10_000L))
        .as("control: the window pass ended within 10 s")
        .isTrue();
    assertThat(first.head.decided().hash())
        .as("control: the first restart decided the journaled block (J3)")
        .isEqualTo(b2.getHash());
    AereDecidedHook.reset();
    final World again = new World(g, List.of(b1, b2), H_EV, a.dir);
    attachJournal(again, true);
    assertThat(again.head.decided().hash())
        .as("control: before the second restore, D = 2 is durable")
        .isEqualTo(b2.getHash());
    assertThat(again.wiring.evidence().retainedProof(2))
        .as("control: the collector's memory is gone")
        .isEmpty();
    final long head = again.chain.getChainHeadBlockNumber();
    again.wiring.restoreFromJournal();
    assertThat(again.wiring.awaitEchoWindowRestore(10_000L))
        .as("control: the window pass ended within 10 s")
        .isTrue();
    assertThat(again.wiring.evidence().retainedProof(2))
        .as("E1: the proof of the decided height is retained for the echo from the journal")
        .isPresent();
    again.wiring.echoIfRoundChange(
        new MessageFactory(keys.get(3), blockCodec)
            .createRoundChange(new ConsensusRoundIdentifier(2, 1), Optional.empty()));
    assertThat(again.echoed)
        .as("E1: a laggard's RoundChange for D is answered with the journaled commits after a restart")
        .hasSize(3);
    assertThat(again.wiring.echoJournalRetained()).isEqualTo(1);
    assertThat(again.head.decided().hash()).as("E1: D did not move").isEqualTo(b2.getHash());
    assertThat(again.chain.getChainHeadBlockNumber()).as("E1: nothing was imported").isEqualTo(head);
    final World laggard = new World(g, List.of(b1, b2), H_EV, false);
    assertThat(laggard.head.decided().hash()).as("control: the laggard is at 1").isEqualTo(b1.getHash());
    for (final MessageData m : again.echoed) {
      final Commit c = CommitMessageData.fromMessageData(m).decode();
      laggard.wiring.observe(c, () -> m);
    }
    laggard.drain();
    assertThat(laggard.head.decided().hash())
        .as("E1: the laggard decided D on the echoed journaled commits alone")
        .isEqualTo(b2.getHash());
  }

  /**
   * E2: the work is the window's, and only the window's: with D = 2 + W + 1, a journaled decision at D - W is judged and
   * retained (the bound is inclusive, as the echo's), one at D - W - 1 is not even judged, and nothing else is retained.
   */
  @Test
  public void d609E2OnlyTheDecidedWindowIsJudgedAtTheRestart() throws IOException, InterruptedException {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final List<Block> line = new ArrayList<>();
    line.add(b1);
    Block p = b1;
    final long top = 2L + AereDecidedHead.DEFAULT_MAX_WALK + 1;
    while (p.getHeader().getNumber() < top) {
      p = block(p, 1);
      line.add(p);
    }
    final Block b2 = line.get(1);
    final Block b3 = line.get(2);
    final World a = new World(g, List.of(b1), H_EV, true);
    attachJournal(a, true);
    for (final Block b : List.of(b2, b3)) {
      a.wiring.beforeOwnImport(
          new QbftBlockAdaptor(b),
          0,
          List.of(
              commitBy(keys.get(0), b, 0), commitBy(keys.get(1), b, 0), commitBy(keys.get(2), b, 0)));
    }
    AereDecidedHead.writeDurably(
        a.dir.resolve(AereDecidedHead.FILE_NAME),
        new AereDecidedHead.Decided(top, p.getHash()),
        AereDecidedHead.Proof.Q1);
    AereDecidedHook.reset();
    final World restarted = new World(g, line, H_EV, a.dir);
    attachJournal(restarted, true);
    assertThat(restarted.head.decided().number()).as("control: D = 2 + W + 1").isEqualTo(top);
    restarted.wiring.restoreFromJournal();
    assertThat(restarted.wiring.awaitEchoWindowRestore(10_000L))
        .as("control: the window pass ended within 10 s")
        .isTrue();
    assertThat(restarted.wiring.echoJournalJudged())
        .as("E2: only the record at D - W is judged; the one at D - W - 1 is not")
        .isEqualTo(1);
    assertThat(restarted.wiring.evidence().retainedProof(3))
        .as("E2: the record at D - W is retained (the window is inclusive)")
        .isPresent();
    assertThat(restarted.wiring.evidence().retainedProof(2))
        .as("E2: nothing below D - W is retained")
        .isEmpty();
    assertThat(restarted.head.decided().number()).as("E2: D did not move").isEqualTo(top);
  }

  /**
   * E3: a journaled decision on a SIBLING of the canonical block at a height below D (stored as a fork) is never retained: an
   * echo carrying it would hand a laggard a quorum on a fork. The canonical record at D is retained; D and the head do not move.
   */
  @Test
  public void d609E3AJournaledSiblingOfTheCanonicalBlockIsNeverEchoed() throws InterruptedException {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final Block b3 = block(b2, 1);
    final Block b2sibling = block(b1, 1);
    final World a =
        new World(g, List.of(b1, b2, b3), H_EV, true, new AereDecidedHead.Decided(3L, b3.getHash()));
    attachJournal(a, true);
    for (final Block b : List.of(b2sibling, b3)) {
      a.wiring.beforeOwnImport(
          new QbftBlockAdaptor(b),
          0,
          List.of(
              commitBy(keys.get(0), b, 0), commitBy(keys.get(1), b, 0), commitBy(keys.get(2), b, 0)));
    }
    AereDecidedHook.reset();
    final World restarted = new World(g, List.of(b1, b2, b3), H_EV, a.dir);
    restarted.appendAll(List.of(b2sibling));
    attachJournal(restarted, true);
    assertThat(restarted.chain.getBlockHeader(b2sibling.getHash()))
        .as("control: the sibling is stored, as a fork")
        .isPresent();
    assertThat(restarted.chain.getChainHeadHeader().getHash()).isEqualTo(b3.getHash());
    restarted.wiring.restoreFromJournal();
    assertThat(restarted.wiring.awaitEchoWindowRestore(10_000L))
        .as("control: the window pass ended within 10 s")
        .isTrue();
    assertThat(restarted.wiring.evidence().retainedProof(2))
        .as("E3: the journaled sibling of the canonical block is not retained")
        .isEmpty();
    assertThat(restarted.wiring.echoJournalNotCanonical())
        .as("E3: one record refused as not canonical")
        .isEqualTo(1);
    restarted.wiring.echoIfRoundChange(
        new MessageFactory(keys.get(3), blockCodec)
            .createRoundChange(new ConsensusRoundIdentifier(2, 1), Optional.empty()));
    assertThat(restarted.echoed).as("E3: no echo carries the sibling's commits").isEmpty();
    assertThat(restarted.wiring.evidence().retainedProof(3))
        .as("control: the canonical record at D is retained")
        .isPresent();
    restarted.wiring.echoIfRoundChange(
        new MessageFactory(keys.get(2), blockCodec)
            .createRoundChange(new ConsensusRoundIdentifier(3, 1), Optional.empty()));
    assertThat(restarted.echoed).as("control: the echo for D carries the canonical commits").hasSize(3);
    final Hash digest =
        blockInterface.replaceRoundForCommitBlock(new QbftBlockAdaptor(b3), 0).getHash();
    for (final MessageData m : restarted.echoed) {
      assertThat(CommitMessageData.fromMessageData(m).decode().getDigest())
          .as("control: each echoed commit is on the canonical block at D")
          .isEqualTo(digest);
    }
    assertThat(restarted.head.decided().hash()).as("E3: D did not move").isEqualTo(b3.getHash());
    assertThat(restarted.chain.getChainHeadHeader().getHash()).isEqualTo(b3.getHash());
  }

  /**
   * E4: a journaled record at D that is not a quorum of one round of members (J2's three variants) is judged by the collector's
   * predicate and retained for nothing: no echo is sent from it.
   */
  @Test
  public void d609E4AJournaledRecordThatIsNotAQuorumIsNotEchoed() throws InterruptedException {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final List<List<Commit>> variants =
        List.of(
            List.of(commitBy(keys.get(0), b2, 0), commitBy(keys.get(1), b2, 0)),
            List.of(
                commitBy(keys.get(0), b2, 0),
                commitBy(keys.get(1), b2, 0),
                commitBy(keys.get(2), b2, 1)),
            List.of(
                commitBy(keys.get(0), b2, 0),
                commitBy(keys.get(1), b2, 0),
                commitBy(outsider, b2, 0)));
    for (final List<Commit> commits : variants) {
      AereDecidedHook.reset();
      final World a =
          new World(g, List.of(b1, b2), H_EV, true, new AereDecidedHead.Decided(2L, b2.getHash()));
      attachJournal(a, true);
      a.wiring.beforeOwnImport(new QbftBlockAdaptor(b2), 0, commits);
      AereDecidedHook.reset();
      final World restarted = new World(g, List.of(b1, b2), H_EV, a.dir);
      attachJournal(restarted, true);
      restarted.wiring.restoreFromJournal();
      assertThat(restarted.wiring.awaitEchoWindowRestore(10_000L))
          .as("control: the window pass ended within 10 s")
          .isTrue();
      assertThat(restarted.wiring.echoJournalJudged()).as("control: the record was judged").isEqualTo(1);
      assertThat(restarted.wiring.evidence().retainedProof(2))
          .as("E4: a record that is not Q commits of one round of members is not retained")
          .isEmpty();
      restarted.wiring.echoIfRoundChange(
          new MessageFactory(keys.get(3), blockCodec)
              .createRoundChange(new ConsensusRoundIdentifier(2, 1), Optional.empty()));
      assertThat(restarted.echoed).as("E4: nothing is echoed from it").isEmpty();
      assertThat(restarted.head.decided().hash()).isEqualTo(b2.getHash());
    }
  }

  /**
   * E5: a journaled decision ABOVE D stays with the live path of the restore, and when that path cannot make it durable (every
   * write of the decided head fails, D-388) D stays where it is: the window pass, which runs after it, never judges a height
   * above D, so the collector never runs ahead of the durable D.
   */
  @Test
  public void d609E5TheWindowPassNeverReachesAboveTheDecidedHead() throws IOException, InterruptedException {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World a = new World(g, List.of(b1), H_EV, true);
    attachJournal(a, true);
    a.wiring.beforeOwnImport(
        new QbftBlockAdaptor(b2),
        0,
        List.of(
            commitBy(keys.get(0), b2, 0),
            commitBy(keys.get(1), b2, 0),
            commitBy(keys.get(2), b2, 0)));
    AereDecidedHook.reset();
    final World restarted = new World(g, List.of(b1, b2), H_EV, a.dir);
    attachJournal(restarted, true);
    assertThat(restarted.head.decided().hash()).as("control: D = 1 before the restore").isEqualTo(b1.getHash());
    Files.deleteIfExists(restarted.head.file());
    Files.createDirectories(restarted.head.file().resolve("blocked"));
    restarted.wiring.restoreFromJournal();
    assertThat(restarted.wiring.awaitEchoWindowRestore(10_000L))
        .as("control: the window pass ended within 10 s")
        .isTrue();
    assertThat(restarted.head.notDurableCount())
        .as("control: the live path asked to move D onto the journaled decision and could not write it")
        .isPositive();
    assertThat(restarted.head.decided().hash()).as("control: D stayed 1").isEqualTo(b1.getHash());
    assertThat(restarted.wiring.evidence().decidedHeight())
        .as("E5: the collector follows the durable D, not a journaled decision above it")
        .isEqualTo(1L);
    assertThat(restarted.wiring.echoJournalJudged())
        .as("E5: the window pass never judges a height above D")
        .isZero();
  }

  // D-609 form 3 (2026-11-07, after the review): E6 "tally" (the pass asks the vote tally for the set, form 2) -> RED; E7
  // "pe-firul-pornirii" (the pass run on the startup thread, form 1) -> RED.

  /**
   * E6: the window pass reads the set that decides each height the way the echo reads it (written in the canonical block, through
   * the validator provider) and never asks the vote tally: below the ~100 heights the tally caches, every lookup walked back to the
   * epoch block and evicted the head's entries, which the QBFT thread reads (form 2 on 28099: 11.2 s for 257 records).
   */
  @Test
  public void d609E6TheWindowPassNeverAsksTheVoteTally() throws InterruptedException {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World again = restartedWithTheDecisionAtTwo(g, b1, b2);
    final List<String> asked = askedForTheSetOfTwo(again);
    again.wiring.restoreFromJournal();
    assertThat(again.wiring.awaitEchoWindowRestore(10_000L))
        .as("control: the window pass ended within 10 s")
        .isTrue();
    assertThat(again.wiring.echoJournalJudged()).as("E6 control: the record was judged").isEqualTo(1L);
    assertThat(again.wiring.evidence().retainedProof(2)).as("E6 control: and retained").isPresent();
    assertThat(asked)
        .as("E6: the set that decides 2 is never asked from the vote tally")
        .noneMatch(s -> s.startsWith("tally "));
  }

  /**
   * E7: the window is judged on the pass's own thread, never on the thread that restores the journal at startup (form 1 cost 28-29
   * s there on 28099, and the state machine started that much later).
   */
  @Test
  public void d609E7TheWindowIsJudgedOffTheStartupThread() throws InterruptedException {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World again = restartedWithTheDecisionAtTwo(g, b1, b2);
    final List<String> asked = askedForTheSetOfTwo(again);
    again.wiring.restoreFromJournal();
    assertThat(again.wiring.awaitEchoWindowRestore(10_000L))
        .as("control: the window pass ended within 10 s")
        .isTrue();
    assertThat(again.wiring.echoJournalRetained()).as("E7 control: the record was retained").isEqualTo(1L);
    assertThat(asked).as("E7 control: the pass read the set of its record").isNotEmpty();
    assertThat(asked)
        .as("E7: the window is judged off the startup thread")
        .allMatch(s -> s.endsWith(" aere-d609-echo-window"));
  }

  /** E6/E7: the node journaled and decided 2, restarted once (J3), and is restarted again with D = 2 durable. */
  private World restartedWithTheDecisionAtTwo(final Block g, final Block b1, final Block b2)
      throws InterruptedException {
    final World a = new World(g, List.of(b1), H_EV, true);
    attachJournal(a, true);
    a.wiring.beforeOwnImport(
        new QbftBlockAdaptor(b2),
        0,
        List.of(
            commitBy(keys.get(0), b2, 0),
            commitBy(keys.get(1), b2, 0),
            commitBy(keys.get(2), b2, 0)));
    AereDecidedHook.reset();
    final World first = new World(g, List.of(b1), H_EV, a.dir);
    attachJournal(first, true);
    first.wiring.restoreFromJournal();
    assertThat(first.wiring.awaitEchoWindowRestore(10_000L))
        .as("control: the first window pass ended within 10 s")
        .isTrue();
    assertThat(first.head.decided().hash())
        .as("control: the first restart decided the journaled block (J3)")
        .isEqualTo(b2.getHash());
    AereDecidedHook.reset();
    final World again = new World(g, List.of(b1, b2), H_EV, a.dir);
    attachJournal(again, true);
    assertThat(again.wiring.evidence().retainedProof(2))
        .as("control: the collector's memory is gone")
        .isEmpty();
    return again;
  }

  /**
   * E6/E7: who asks for the set that decides height 2, and on which thread: "tally" = the set after block 1 from the vote tally
   * (getValidatorsAfterBlock), "written" = the set written in block 2 (getValidatorsForBlock).
   */
  private List<String> askedForTheSetOfTwo(final World w) {
    final List<String> asked = new CopyOnWriteArrayList<>();
    when(w.vp.getValidatorsAfterBlock(any()))
        .thenAnswer(
            inv -> {
              final BlockHeader h = inv.getArgument(0);
              if (h != null && h.getNumber() == 1L) {
                asked.add("tally " + Thread.currentThread().getName());
              }
              return validators;
            });
    when(w.vp.getValidatorsForBlock(any()))
        .thenAnswer(
            inv -> {
              final BlockHeader h = inv.getArgument(0);
              if (h != null && h.getNumber() == 2L) {
                asked.add("written " + Thread.currentThread().getName());
              }
              return validators;
            });
    return asked;
  }

  /** The journal of a world, with an importer that appends to its chain (or refuses). */
  private AereDecisionJournal attachJournal(final World w, final boolean imports) {
    final AereDecisionJournal journal = AereDecisionJournal.in(w.dir, 2800L);
    w.wiring.attachJournal(
        journal,
        new AereDecidedConsensus.JournalBlocks() {
          @Override
          public Bytes encode(final QbftBlock block) {
            return RLP.encode(out -> blockCodec.writeTo(block, out));
          }

          @Override
          public QbftBlock decode(final Bytes rlp) {
            return new QbftBlockAdaptor(
                Block.readFrom(
                    new BytesValueRLPInput(rlp, false), BftBlockHeaderFunctions.forOnchainBlock(codec)));
          }

          @Override
          public boolean importBlock(final QbftBlock block) {
            if (!imports) {
              return false;
            }
            w.chain.appendBlock(AdaptorUtil.toBesuBlock(block), List.of());
            return true;
          }
        },
        2800L);
    return journal;
  }

  /** A commit by a key on a block at a round, as the round counts it. */
  // ------------------------------------------------------------------------------------------
  // D-611 (2026-11-07): the new chain head of D lost while the BFT event queue is stopped (the mining coordinator's restart after a
  // sync, 28099: until the event loop starts it, the queue drops every event but a block timer); the height's timer is then
  // discarded as "not above current chain height" and nothing starts a round again. Each probe has its plant, set at run time by
  // the D-611 harness: Q1 "fara-vindecare" (nothing that finds the height on the chain starts anything: the
  // form of -2g) -> R1, R2, R3, G1, G2 RED; Q2 "fara-garzi" (a discarded timer starts the head without the guards) -> G1, G3 RED;
  // Q3 "aceeasi-inaltime" (the dead height started again, below D) -> R1, R2, R3, G1, G2 RED; Q4 "capul-provizoriu" (the height
  // started on the last head seen, the provisional one, past the rule-D guard) -> G2 RED; Q5 "fara-mesaj" (form 1 of this patch:
  // a message of a later height starts nothing) -> R3 RED.
  // ------------------------------------------------------------------------------------------

  /**
   * R1: the coordinator restarts after a sync: the controller starts on the old D and the event loop is submitted but not running
   * yet, so the queue is still stopped. D moves in that window and the wiring posts its new chain head, which the stopped queue
   * drops. The loop starts and the height's block timer arrives: the height on D is started.
   */
  @Test
  public void d611R1TheNewHeadOfDDroppedByTheStoppedQueueIsTakenUpByTheHeightTimer() throws InterruptedException {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World w = new World(g, List.of(b1, b2), H_EV, true);
    assertThat(w.createdParents()).as("control: the controller works on D = 1").containsExactly(1L);
    // the coordinator stopped it for the sync (BftMiningCoordinator.stop -> eventHandler.stop)
    w.controller.stop();
    final BftEventQueue queue = new BftEventQueue(1000);
    final BftEventHandlerAdaptor handler = new BftEventHandlerAdaptor(w.controller);
    final BftProcessor processor = new BftProcessor(queue, new EventMultiplexer(handler));
    final BftExecutors executors = mock(BftExecutors.class);
    final List<BftProcessor> submitted = new ArrayList<>();
    doAnswer(
            inv -> {
              submitted.add(inv.getArgument(0));
              return null;
            })
        .when(executors)
        .executeBftProcessor(any());
    final BftMiningCoordinator coordinator =
        new BftMiningCoordinator(
            executors, handler, processor, mock(BftBlockCreatorFactory.class), w.chain, queue);
    coordinator.enable();
    coordinator.start();
    assertThat(w.createdParents())
        .as("control: the restarted controller starts on the old D")
        .containsExactly(1L, 1L);
    assertThat(submitted)
        .as("control: the event loop is submitted and not running yet")
        .containsExactly(processor);
    w.wiring.ownRoundDecided(new QbftBlockAdaptor(b2), 0);
    w.drain();
    assertThat(w.head.decided().hash()).as("control: D moved to 2 in the window").isEqualTo(b2.getHash());
    assertThat(w.posted)
        .as("control: the move of D posts its new chain head")
        .extracting(BlockHeader::getHash)
        .containsExactly(b2.getHash());
    // what AereD412DecidedWiring.installConsensus does with it: h -> eventQueue.add(new NewChainHead(h))
    queue.add(new NewChainHead(w.posted.get(0)));
    assertThat(queue.size()).as("control: the stopped queue dropped the new chain head of D").isZero();
    final Thread loop = new Thread(processor, "d611-bft-loop");
    loop.start();
    try {
      queue.add(new BlockTimerExpiry(new ConsensusRoundIdentifier(2, 0)));
      // a barrier above every height: once it has left the queue, the timer before it has been handled
      queue.add(new BlockTimerExpiry(new ConsensusRoundIdentifier(99, 0)));
      final long until = System.currentTimeMillis() + 10_000L;
      while (!queue.isEmpty() && System.currentTimeMillis() < until) {
        Thread.sleep(10L);
      }
      assertThat(queue.isEmpty()).as("control: the loop took the timer and the barrier").isTrue();
    } finally {
      processor.stop();
      loop.join(10_000L);
    }
    assertThat(loop.isAlive()).as("control: the loop stopped").isFalse();
    assertThat(w.log)
        .as("control: the timer of the decided height reached no height manager")
        .noneMatch(e -> e.startsWith("timer 2/"));
    assertThat(w.createdParents())
        .as("R1: the height on D is started after the new head of D was dropped by the stopped queue")
        .containsExactly(1L, 1L, 2L);
    coordinator.awaitStop();
  }

  /**
   * R2: the block timer of height 2 already started its round; D moves to 2 and its new chain head is lost; the round's timer
   * expires: the height on D is started.
   */
  @Test
  public void d611R2ARoundExpiryOfTheDecidedHeightStartsTheHeightOnD() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World w = new World(g, List.of(b1, b2), H_EV, true);
    w.controller.handleBlockTimerExpiry(new BlockTimerExpiry(new ConsensusRoundIdentifier(2, 0)));
    assertThat(w.log).as("control: the block timer of height 2 reached its manager").contains("timer 2/0");
    w.wiring.ownRoundDecided(new QbftBlockAdaptor(b2), 0);
    w.drain();
    assertThat(w.head.decided().hash()).as("control: D moved to 2").isEqualTo(b2.getHash());
    w.controller.handleRoundExpiry(new RoundExpiry(new ConsensusRoundIdentifier(2, 0)));
    assertThat(w.log).as("control: the expiry reached no height manager").doesNotContain("expiry 2/0");
    assertThat(w.createdParents())
        .as("R2: a round expiry of the decided height starts the height on D")
        .containsExactly(1L, 2L);
    assertThat(w.controller.aereHeadRestarts()).as("R2: one start counted").isEqualTo(1L);
  }

  /**
   * R3 (form 2, note 1 of the review): the queue is FULL when D moves, so it drops the new chain head of D and the height's block
   * timer alike (BftEventQueue.add, "Queue size exceeded"): no timer of the dead height is ever handled. Once the queue has
   * drained, the next message of a later height (another validator's round change for height 3) starts the height on D, and the
   * message itself is handed to the height so started.
   */
  @Test
  public void d611R3AFullQueueDropsTheTimerTooAndAMessageOfALaterHeightStartsTheHeightOnD()
      throws InterruptedException {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World w = new World(g, List.of(b1, b2), H_EV, true);
    assertThat(w.createdParents()).as("control: the controller works on D = 1").containsExactly(1L);
    final BftEventQueue queue = new BftEventQueue(2);
    queue.start();
    // three timers above every height fill it (it takes an event while its size is at most the limit); they reach no height
    for (int i = 0; i < 3; i++) {
      queue.add(new BlockTimerExpiry(new ConsensusRoundIdentifier(99, i)));
    }
    assertThat(queue.size()).as("control: the queue is full").isEqualTo(3);
    w.wiring.ownRoundDecided(new QbftBlockAdaptor(b2), 0);
    w.drain();
    assertThat(w.head.decided().hash()).as("control: D moved to 2").isEqualTo(b2.getHash());
    assertThat(w.posted)
        .as("control: the move of D posts its new chain head")
        .extracting(BlockHeader::getHash)
        .containsExactly(b2.getHash());
    queue.add(new NewChainHead(w.posted.get(0)));
    queue.add(new BlockTimerExpiry(new ConsensusRoundIdentifier(2, 0)));
    assertThat(queue.size())
        .as("control: the full queue dropped the new chain head of D and the height's block timer")
        .isEqualTo(3);
    final BftProcessor processor =
        new BftProcessor(queue, new EventMultiplexer(new BftEventHandlerAdaptor(w.controller)));
    final Thread loop = new Thread(processor, "d611-bft-loop-r3");
    loop.start();
    try {
      final long until = System.currentTimeMillis() + 10_000L;
      while (!queue.isEmpty() && System.currentTimeMillis() < until) {
        Thread.sleep(10L);
      }
      assertThat(queue.isEmpty()).as("control: the loop drained the queue").isTrue();
    } finally {
      processor.stop();
      loop.join(10_000L);
    }
    assertThat(loop.isAlive()).as("control: the loop stopped").isFalse();
    assertThat(w.log)
        .as("control: no timer of the dead height reached a height manager")
        .noneMatch(e -> e.startsWith("timer 2/"));
    assertThat(w.createdParents())
        .as("control: after the drain nothing has started the dead height's successor")
        .containsExactly(1L);
    w.deliver(roundChange(keys.get(1), 3, 0));
    assertThat(w.createdParents())
        .as("R3: a message of a later height starts the height on D after the full queue dropped its timer")
        .containsExactly(1L, 2L);
    assertThat(w.controller.aereHeadRestarts()).as("R3: one start counted").isEqualTo(1L);
    assertThat(w.log)
        .as("R3: the message is handed to the height started on D")
        .contains("roundchange 3/0 " + validators.get(1));
  }

  /** G1: once the height on D is started, more discarded timers and the lost new head arriving late start nothing. */
  @Test
  public void d611G1TheHeightOnDIsStartedOnceOnly() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World w = new World(g, List.of(b1, b2), H_EV, true);
    w.wiring.ownRoundDecided(new QbftBlockAdaptor(b2), 0);
    w.drain();
    assertThat(w.head.decided().hash()).as("control: D moved to 2").isEqualTo(b2.getHash());
    w.controller.handleBlockTimerExpiry(new BlockTimerExpiry(new ConsensusRoundIdentifier(2, 0)));
    assertThat(w.createdParents())
        .as("G1 control: the timer started the height on D")
        .containsExactly(1L, 2L);
    w.controller.handleBlockTimerExpiry(new BlockTimerExpiry(new ConsensusRoundIdentifier(2, 0)));
    w.controller.handleRoundExpiry(new RoundExpiry(new ConsensusRoundIdentifier(2, 1)));
    w.controller.handleNewBlockEvent(newHead(w.posted.get(0)));
    assertThat(w.createdParents()).as("G1: a height is started once only").containsExactly(1L, 2L);
    assertThat(w.controller.aereHeadRestarts()).as("G1: one start counted").isEqualTo(1L);
  }

  /**
   * G2: with the canonical head at the provisional block 3 and D at 2, the discarded timer of height 2 starts the height on D's
   * block: not on the provisional head, not below D. The import of block 3 posted its new chain head, which rule D ignored; the
   * height is still not started on it (plant Q4 starts it on that last head seen).
   */
  @Test
  public void d611G2TheHeightIsStartedOnDNeitherBelowItNorOnAProvisionalHead() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final Block b3 = block(b2, 1);
    final World w = new World(g, List.of(b1, b2, b3), H_EV, true);
    assertThat(w.createdParents()).as("G2 control: the controller works on D = 1").containsExactly(1L);
    assertThat(w.chain.getChainHeadHeader().getHash())
        .as("G2 control: the canonical head is the provisional block 3")
        .isEqualTo(b3.getHash());
    w.controller.handleNewBlockEvent(newHead(b3.getHeader()));
    assertThat(w.createdParents())
        .as("G2 control: the new chain head of the provisional block started nothing")
        .containsExactly(1L);
    w.wiring.ownRoundDecided(new QbftBlockAdaptor(b2), 0);
    w.drain();
    assertThat(w.head.decided().hash()).as("G2 control: D is 2").isEqualTo(b2.getHash());
    w.controller.handleBlockTimerExpiry(new BlockTimerExpiry(new ConsensusRoundIdentifier(2, 0)));
    assertThat(w.createdParents()).as("G2: the height is started on D").containsExactly(1L, 2L);
    assertThat(w.created.get(1).getHash())
        .as("G2: on the block of D, not on the provisional head")
        .isEqualTo(b2.getHash());
  }

  /** G3: a stale timer of an old height, with the controller already on D, starts nothing. */
  @Test
  public void d611G3AStaleTimerOfAnOldHeightStartsNothing() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block b2 = block(b1, 1);
    final World w = new World(g, List.of(b1, b2), H_EV, true);
    w.wiring.ownRoundDecided(new QbftBlockAdaptor(b2), 0);
    w.drain();
    w.controller.handleNewBlockEvent(newHead(w.posted.get(0)));
    assertThat(w.createdParents()).as("G3 control: D started the next height").containsExactly(1L, 2L);
    w.controller.handleBlockTimerExpiry(new BlockTimerExpiry(new ConsensusRoundIdentifier(2, 0)));
    w.controller.handleRoundExpiry(new RoundExpiry(new ConsensusRoundIdentifier(1, 0)));
    assertThat(w.createdParents())
        .as("G3: a stale timer of an old height starts nothing")
        .containsExactly(1L, 2L);
    assertThat(w.controller.aereHeadRestarts()).as("G3: nothing counted").isZero();
  }

  private Commit commitBy(final NodeKey k, final Block b, final int round) {
    final QbftBlock qb = new QbftBlockAdaptor(b);
    final Hash digest = blockInterface.replaceRoundForCommitBlock(qb, round).getHash();
    return new MessageFactory(k, blockCodec)
        .createCommit(
            new ConsensusRoundIdentifier(b.getHeader().getNumber(), round),
            digest,
            k.sign(Bytes32.wrap(digest.getBytes())));
  }

  // ------------------------------------------------------------------------------------------
  // fixtures
  // ------------------------------------------------------------------------------------------

  /** One node: its chain, decided head, wiring, controller and recorded height managers. */
  private final class World {
    private final MutableBlockchain chain;
    private final AereDecidedHead head;
    private final ValidatorProvider vp;
    private final Deque<Runnable> tasks = new ArrayDeque<>();
    private final List<BlockHeader> posted = new ArrayList<>();
    private final List<MessageData> echoed = new ArrayList<>();
    private final AtomicLong time = new AtomicLong(1_000_000L);
    private final List<String> log = new ArrayList<>();
    private final List<QbftBlockHeader> created = new ArrayList<>();
    private final List<String> alarms = new ArrayList<>();
    private final AereDecidedConsensus wiring;
    private final QbftController controller;
    private final Path dir;

    World(final Block genesis, final List<Block> blocks, final long hEv, final boolean install) {
      this(genesis, blocks, hEv, install, h -> false, h -> Optional.empty(), install, false, null, null);
    }

    /** A node whose durable D file already names {@code persisted} when it starts (a restart). */
    World(
        final Block genesis,
        final List<Block> blocks,
        final long hEv,
        final boolean install,
        final AereDecidedHead.Decided persisted) {
      this(genesis, blocks, hEv, install, h -> false, h -> Optional.empty(), install, false, persisted, null);
    }

    /**
     * A RESTART of a node (D-412, project 2(c)): its chain as it was on disk, its durable D file and its
     * journal of decisions in {@code nodeDir}, the wiring built but no controller (the restore runs
     * before the state machine).
     */
    World(
        final Block genesis,
        final List<Block> blocks,
        final long hEv,
        final Path nodeDir) {
      this(genesis, blocks, hEv, true, h -> false, h -> Optional.empty(), false, false, null, nodeDir);
    }

    World(
        final Block genesis,
        final List<Block> blocks,
        final long hEv,
        final boolean install,
        final boolean upstream) {
      this(genesis, blocks, hEv, install, h -> false, h -> Optional.empty(), install, upstream, null, null);
    }

    World(
        final Block genesis,
        final List<Block> blocks,
        final long hEv,
        final boolean install,
        final LongPredicate anchor,
        final Function<BlockHeader, Optional<AereDecidedHead.Decided>> decision) {
      this(genesis, blocks, hEv, install, anchor, decision, install, false, null, null);
    }

    World(
        final Block genesis,
        final List<Block> blocks,
        final long hEv,
        final boolean install,
        final LongPredicate anchor,
        final Function<BlockHeader, Optional<AereDecidedHead.Decided>> decision,
        final boolean withController,
        final boolean upstream,
        final AereDecidedHead.Decided persisted,
        final Path reuseDir) {
      chain = chain(genesis, blocks);
      vp = mock(ValidatorProvider.class);
      when(vp.getValidatorsAtHead()).thenReturn(validators);
      when(vp.getValidatorsAfterBlock(any())).thenReturn(validators);
      when(vp.getValidatorsForBlock(any())).thenReturn(validators);
      try {
        dir = reuseDir != null ? reuseDir : Files.createTempDirectory(tmp, "node");
      } catch (final IOException e) {
        throw new IllegalStateException(e);
      }
      head =
          new AereDecidedHead(chain, hEv, dir.resolve(AereDecidedHead.FILE_NAME), 256, alarms::add);
      if (persisted != null) {
        try {
          AereDecidedHead.writeDurably(head.file(), persisted, AereDecidedHead.Proof.Q1);
        } catch (final IOException e) {
          throw new IllegalStateException(e);
        }
      }
      final Clock clock =
          new Clock() {
            @Override
            public ZoneId getZone() {
              return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(final ZoneId zone) {
              return this;
            }

            @Override
            public Instant instant() {
              return Instant.ofEpochMilli(time.get());
            }
          };
      final ValidatorMulticaster echo =
          new ValidatorMulticaster() {
            @Override
            public void send(final MessageData message) {
              echoed.add(message);
            }

            @Override
            public void send(final MessageData message, final Collection<Address> denylist) {
              echoed.add(message);
            }
          };
      if (upstream) {
        wiring = null;
      } else {
        AereDecidedBlockChoiceRule.install(chain, head);
        head.restore(List.of());
        if (install) {
          wiring =
              AereDecidedChainView.install(
                  chain,
                  head,
                  vp,
                  blockInterface,
                  echo,
                  posted::add,
                  anchor,
                  decision,
                  null,
                  chain::getChainHeadBlockNumber,
                  b -> 100L,
                  tasks::add,
                  clock);
        } else {
          wiring =
              new AereDecidedConsensus(
                  new AereDecidedChainView(chain, head, vp, echo, anchor, decision, clock),
                  blockInterface,
                  null,
                  chain::getChainHeadBlockNumber,
                  b -> 100L,
                  tasks::add,
                  AereDecidedHead.DEFAULT_MAX_WALK);
          head.onAdvanced(
              d -> chain.getBlockHeader(d.hash()).ifPresent(posted::add));
        }
      }
      if (withController || upstream) {
        final QbftBlockHeightManagerFactory factory = mock(QbftBlockHeightManagerFactory.class);
        when(factory.create(any()))
            .thenAnswer(
                inv -> {
                  final QbftBlockHeader parent = inv.getArgument(0);
                  created.add(parent);
                  log.add("start " + parent.getNumber() + " " + parent.getHash());
                  return new RecordingManager(parent, log);
                });
        controller =
            new QbftController(
                upstream ? new QbftBlockchainAdaptor(chain) : new QbftBlockchainAdaptor(chain, head),
                upstream ? finalState(vp, null) : finalState(vp, head),
                factory,
                (message, replay) ->
                    log.add("gossip " + fingerprint(message.getData()) + " " + replay),
                new MessageTracker(10_000),
                new FutureMessageBuffer<>(10, 1000, chain.getChainHeadBlockNumber()),
                blockCodec);
        controller.start();
        // the start is not part of what a script measures
        log.clear();
        final QbftBlockHeader first = created.get(0);
        created.clear();
        created.add(first);
      } else {
        controller = null;
      }
    }

    List<String> handled() {
      final List<String> out = new ArrayList<>();
      for (final String e : log) {
        if (e.startsWith("proposal ")
            || e.startsWith("prepare ")
            || e.startsWith("commit ")
            || e.startsWith("roundchange ")) {
          out.add(e);
        }
      }
      return out;
    }

    List<Long> createdParents() {
      final List<Long> out = new ArrayList<>();
      for (final QbftBlockHeader h : created) {
        out.add(h.getNumber());
      }
      return out;
    }

    void deliver(final MessageData data) {
      controller.handleMessageEvent(
          new QbftReceivedMessageEvent() {
            @Override
            public QbftMessage getMessage() {
              return () -> data;
            }

            @Override
            public BftEvents.Type getType() {
              return BftEvents.Type.MESSAGE;
            }
          });
    }

    void drain() {
      Runnable r;
      while ((r = tasks.poll()) != null) {
        r.run();
      }
    }

    void appendAll(final List<Block> blocks) {
      for (final Block b : blocks) {
        chain.appendBlock(b, List.of());
      }
    }

    /** Apply a script and return what the controller did with it. */
    List<String> run(final List<Object> script) {
      for (final Object e : script) {
        if (e instanceof Block b) {
          final Hash before = chain.getChainHeadHeader().getHash();
          chain.appendBlock(b, List.of());
          final BlockHeader after = chain.getChainHeadHeader();
          if (!after.getHash().equals(before)) {
            // what BftMiningCoordinator.onBlockAdded does for a new canonical head
            controller.handleNewBlockEvent(newHead(after));
          }
        } else if (e instanceof MessageData m) {
          deliver(m);
        } else if (e instanceof BlockTimerExpiry t) {
          controller.handleBlockTimerExpiry(t);
        } else if (e instanceof RoundExpiry r) {
          controller.handleRoundExpiry(r);
        }
      }
      return log;
    }
  }

  /** A height manager that records what the controller hands it. */
  private static final class RecordingManager implements BaseQbftBlockHeightManager {
    private final QbftBlockHeader parent;
    private final List<String> log;

    RecordingManager(final QbftBlockHeader parent, final List<String> log) {
      this.parent = parent;
      this.log = log;
    }

    @Override
    public void handleBlockTimerExpiry(final ConsensusRoundIdentifier roundIdentifier) {
      log.add("timer " + roundIdentifier.getSequenceNumber() + "/" + roundIdentifier.getRoundNumber());
    }

    @Override
    public void roundExpired(final RoundExpiry expire) {
      log.add(
          "expiry "
              + expire.getView().getSequenceNumber()
              + "/"
              + expire.getView().getRoundNumber());
    }

    @Override
    public long getChainHeight() {
      return parent.getNumber() + 1;
    }

    @Override
    public QbftBlockHeader getParentBlockHeader() {
      return parent;
    }

    @Override
    public void handleProposalPayload(final Proposal proposal) {
      log.add(entry("proposal", proposal.getRoundIdentifier(), proposal.getAuthor()));
    }

    @Override
    public void handlePreparePayload(final Prepare prepare) {
      log.add(entry("prepare", prepare.getRoundIdentifier(), prepare.getAuthor()));
    }

    @Override
    public void handleCommitPayload(final Commit commit) {
      log.add(entry("commit", commit.getRoundIdentifier(), commit.getAuthor()));
    }

    @Override
    public void handleRoundChangePayload(final RoundChange roundChange) {
      log.add(entry("roundchange", roundChange.getRoundIdentifier(), roundChange.getAuthor()));
    }

    @Override
    public Optional<QbftRound> getCurrentRound() {
      return Optional.empty();
    }

    @Override
    public Optional<RoundChangeManager> getRoundChangeManager() {
      return Optional.empty();
    }

    private static String entry(
        final String kind, final ConsensusRoundIdentifier id, final Address author) {
      return kind + " " + id.getSequenceNumber() + "/" + id.getRoundNumber() + " " + author;
    }
  }

  /**
   * A random script: blocks (extensions and forks), messages from one height below the head to far
   * beyond the future-message buffer (so that a hook active below H_ev would replay something), and
   * timer events.
   */
  private List<Object> script(final Random rnd, final List<Block> base) {
    final List<Object> out = new ArrayList<>();
    final List<Block> known = new ArrayList<>(base);
    Block tip = base.get(base.size() - 1);
    for (int i = 0; i < 60; i++) {
      final int kind = rnd.nextInt(10);
      final long n = tip.getHeader().getNumber();
      if (kind < 4) {
        final Block b = block(tip, 1);
        known.add(b);
        out.add(b);
        tip = b;
      } else if (kind == 4) {
        final Block parent = known.get(Math.max(0, known.size() - 2));
        final Block b = block(parent, 1 + rnd.nextInt(3));
        known.add(b);
        out.add(b);
        if (b.getHeader().getNumber() > n || rnd.nextBoolean()) {
          tip = b;
        }
      } else if (kind < 9) {
        final long h = Math.max(1, n - 1 + rnd.nextInt(26));
        final int r = rnd.nextInt(3);
        final int who = rnd.nextInt(5);
        final NodeKey k = who == 4 ? outsider : keys.get(who);
        final Hash digest = Hash.hash(Bytes.ofUnsignedLong(rnd.nextLong()));
        final MessageFactory mf = new MessageFactory(k, blockCodec);
        final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(h, r);
        switch (rnd.nextInt(4)) {
          case 0 -> out.add(PrepareMessageData.create(mf.createPrepare(id, digest)));
          case 1 ->
              out.add(
                  CommitMessageData.create(
                      mf.createCommit(id, digest, k.sign(Bytes32.wrap(digest.getBytes())))));
          case 2 -> out.add(RoundChangeMessageData.create(mf.createRoundChange(id, Optional.empty())));
          default -> {
            final Block pb = block(tip, 1);
            out.add(
                ProposalMessageData.create(
                    mf.createProposal(id, new QbftBlockAdaptor(pb), List.of(), List.of())));
          }
        }
      } else if (rnd.nextBoolean()) {
        out.add(new BlockTimerExpiry(new ConsensusRoundIdentifier(n + 1, rnd.nextInt(2))));
      } else {
        out.add(new RoundExpiry(new ConsensusRoundIdentifier(n + rnd.nextInt(2), rnd.nextInt(3))));
      }
    }
    return out;
  }

  private QbftFinalStateImpl finalState(final ValidatorProvider vp, final AereDecidedHead head) {
    return head == null
        ? new QbftFinalStateImpl(
            vp,
            keys.get(0),
            validators.get(0),
            mock(ProposerSelector.class),
            mock(ValidatorMulticaster.class),
            mock(RoundTimer.class),
            mock(BlockTimer.class),
            mock(QbftBlockCreatorFactory.class),
            Clock.systemUTC())
        : new QbftFinalStateImpl(
            vp,
            keys.get(0),
            validators.get(0),
            mock(ProposerSelector.class),
            mock(ValidatorMulticaster.class),
            mock(RoundTimer.class),
            mock(BlockTimer.class),
            mock(QbftBlockCreatorFactory.class),
            Clock.systemUTC(),
            head);
  }

  private MutableBlockchain chain(final Block genesis, final List<Block> blocks) {
    final MutableBlockchain chain =
        InMemoryKeyValueStorageProvider.createInMemoryBlockchain(
            genesis, BftBlockHeaderFunctions.forOnchainBlock(codec));
    for (final Block b : blocks) {
      chain.appendBlock(b, List.of());
    }
    return chain;
  }

  /** A block with real QBFT extra data (the four validators, round 0, a distinct vanity tag). */
  private Block block(final Block parent, final long difficulty) {
    tag++;
    final long number = parent == null ? 0L : parent.getHeader().getNumber() + 1;
    final BftExtraData extra =
        new BftExtraData(
            Bytes32.leftPad(Bytes.ofUnsignedLong(tag)), List.of(), Optional.empty(), 0, validators);
    final BlockHeader header =
        new BlockHeaderTestFixture()
            .number(number)
            .parentHash(parent == null ? Hash.ZERO : parent.getHash())
            .difficulty(Difficulty.of(difficulty))
            .extraData(codec.encode(extra))
            .timestamp(number)
            .coinbase(validators.get(0))
            .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(codec))
            .buildHeader();
    return new Block(header, BlockBody.empty());
  }

  private SECPSignature seal(final int who, final Hash digest) {
    return keys.get(who).sign(Bytes32.wrap(digest.getBytes()));
  }

  /** This node's (key 0) own commit on a block at a round, as QbftRound creates it at the proposal. */
  private Commit ownCommit(final Block b, final int round) {
    final QbftBlock qb = new QbftBlockAdaptor(b);
    final Hash digest = blockInterface.replaceRoundForCommitBlock(qb, round).getHash();
    return new MessageFactory(keys.get(0), blockCodec)
        .createCommit(
            new ConsensusRoundIdentifier(b.getHeader().getNumber(), round), digest, seal(0, digest));
  }

  private MessageData commit(final int who, final Block b, final int round) {
    final QbftBlock qb = new QbftBlockAdaptor(b);
    final Hash digest = blockInterface.replaceRoundForCommitBlock(qb, round).getHash();
    return CommitMessageData.create(
        new MessageFactory(keys.get(who), blockCodec)
            .createCommit(
                new ConsensusRoundIdentifier(b.getHeader().getNumber(), round),
                digest,
                seal(who, digest)));
  }

  private MessageData prepare(final int who, final long height, final Hash digest) {
    return prepareBy(keys.get(who), height, digest);
  }

  private MessageData prepareBy(final NodeKey k, final long height, final Hash digest) {
    return PrepareMessageData.create(
        new MessageFactory(k, blockCodec)
            .createPrepare(new ConsensusRoundIdentifier(height, 0), digest));
  }

  private MessageData proposal(final int who, final Block b) {
    return ProposalMessageData.create(
        new MessageFactory(keys.get(who), blockCodec)
            .createProposal(
                new ConsensusRoundIdentifier(b.getHeader().getNumber(), 0),
                new QbftBlockAdaptor(b),
                List.of(),
                List.of()));
  }

  private MessageData roundChange(final NodeKey k, final long height, final int round) {
    return RoundChangeMessageData.create(
        new MessageFactory(k, blockCodec)
            .createRoundChange(new ConsensusRoundIdentifier(height, round), Optional.empty()));
  }

  private Address outsiderAddress() {
    return Util.publicKeyToAddress(outsider.getPublicKey());
  }

  private static QbftNewChainHead newHead(final BlockHeader header) {
    return new QbftNewChainHead(new QbftBlockHeaderAdaptor(header));
  }

  private static String fingerprint(final MessageData data) {
    return Hash.hash(Bytes.concatenate(Bytes.ofUnsignedInt(data.getCode()), data.getData()))
        .toHexString()
        .substring(0, 18);
  }
}
