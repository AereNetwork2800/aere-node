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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereDecidedBlockChoiceRule;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BlockTimer;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.RoundTimer;
import org.hyperledger.besu.consensus.common.bft.blockcreation.ProposerSelector;
import org.hyperledger.besu.consensus.common.bft.events.BftEvents;
import org.hyperledger.besu.consensus.common.bft.events.BlockTimerExpiry;
import org.hyperledger.besu.consensus.common.bft.events.RoundExpiry;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.common.bft.statemachine.FutureMessageBuffer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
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

    World(final Block genesis, final List<Block> blocks, final long hEv, final boolean install) {
      this(genesis, blocks, hEv, install, h -> false, h -> Optional.empty(), install, false, null);
    }

    /** A node whose durable D file already names {@code persisted} when it starts (a restart). */
    World(
        final Block genesis,
        final List<Block> blocks,
        final long hEv,
        final boolean install,
        final AereDecidedHead.Decided persisted) {
      this(genesis, blocks, hEv, install, h -> false, h -> Optional.empty(), install, false, persisted);
    }

    World(
        final Block genesis,
        final List<Block> blocks,
        final long hEv,
        final boolean install,
        final boolean upstream) {
      this(genesis, blocks, hEv, install, h -> false, h -> Optional.empty(), install, upstream, null);
    }

    World(
        final Block genesis,
        final List<Block> blocks,
        final long hEv,
        final boolean install,
        final LongPredicate anchor,
        final Function<BlockHeader, Optional<AereDecidedHead.Decided>> decision) {
      this(genesis, blocks, hEv, install, anchor, decision, install, false, null);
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
        final AereDecidedHead.Decided persisted) {
      chain = chain(genesis, blocks);
      vp = mock(ValidatorProvider.class);
      when(vp.getValidatorsAtHead()).thenReturn(validators);
      when(vp.getValidatorsAfterBlock(any())).thenReturn(validators);
      when(vp.getValidatorsForBlock(any())).thenReturn(validators);
      final Path dir;
      try {
        dir = Files.createTempDirectory(tmp, "node");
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
