/*
 * Copyright contributors to the Aere Network.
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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.qbft.core.QbftMessageFixture;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagedata.RoundChangeMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftNewChainHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE E04, the repairs of the adversarial review of 2026-11-04 (revizie-2026-11-04/revizor1.json, revizor2.json), on the controller.
 * The vectors V1, V2, V3, V4, V4b, V5, V5b, V6 and V8 are the reviewer's (AereE04RevCinstit2Test, its working notes), taken into the
 * package; the requirement of V1/V3/V4/V6 is the one -2f met by writing the duplicate key at arrival: a copy of a frame already
 * judged is not decoded again. Each property has a planting in an internal planting tool that turns exactly its proofs red.
 *
 * <ul>
 *   <li>R1-1: copies of a frame refused for a reason of state are dropped before decoding until the state moves (V1, V3, V4, V6;
 *       controls V2, V4b), and judged again once it moves (a hook's room, the buffer's room: aQuotaRefusalLeavesTheKeyUnwritten);
 *   <li>R1-2 (a): an honest late seal of round 2 is held aside through the controller (V5), a seal of another key is not (V5b);
 *   <li>R1-2 (b): a commit between the decided head and a provisional head reaches the collector (V8);
 *   <li>R1-2 (c) and R2-5: the controller drops a RoundChange whose prepared block its metadata does not name, before the relay,
 *       the height manager and the collector, counted apart from the round rule;
 *   <li>R1-3: a validator voted in for the next height is not refused by a node still at the previous one.
 * </ul>
 */
public class AereE04ReviewTest {

  private static final long D = 99L;
  private static final long N = D + 1;
  private static final Hash P = Hash.hash(Bytes.of(9));

  @BeforeEach
  @AfterEach
  public void clean() {
    AereD412Fixture.uninstallAll();
    AerePqEcdsaFree.uninstall();
    AereDecidedHook.reset();
    PqSealCache.instance().clear();
  }

  private static AereDecidedConsensus store(final AereD412Fixture fx) {
    final AereDecidedConsensus.Chain chain = mock(AereDecidedConsensus.Chain.class);
    when(chain.active(anyLong())).thenReturn(true);
    when(chain.provable(anyLong())).thenReturn(true);
    when(chain.decided()).thenReturn(new AereDecidedHead.Decided(D, P));
    when(chain.canonicalHeadNumber()).thenReturn(D);
    when(chain.validatorsAtHead()).thenReturn(fx.addresses(0, 1, 2, 3));
    when(chain.validatorsAfter(any())).thenReturn(Optional.of(fx.addresses(0, 1, 2, 3)));
    return new AereDecidedConsensus(chain, fx.blockInterface, fx.armed(), fx::generation, fx::sizeOf, r -> {}, 4);
  }

  /** One node: head {@code head}, consensus at head + 1; its gossiper sends a frame once (UniqueMessageMulticaster). */
  private static final class Node {
    final QbftController controller;
    final BaseQbftBlockHeightManager heightManager = mock(BaseQbftBlockHeightManager.class);
    final QbftGossiper gossiper = mock(QbftGossiper.class);
    final MessageTracker sent = new MessageTracker(1000);
    final List<Bytes> relayed = new ArrayList<>();
    final List<Bytes> handled = new ArrayList<>();
    final List<Bytes> futureSeen = new ArrayList<>();

    Node(final AereD412Fixture fx, final long head, final Hash headHash) {
      final QbftBlockchain blockchain = mock(QbftBlockchain.class);
      final QbftFinalState finalState = mock(QbftFinalState.class);
      final QbftBlockHeader h = mock(QbftBlockHeader.class);
      final QbftBlockHeightManagerFactory managers = mock(QbftBlockHeightManagerFactory.class);
      when(blockchain.getChainHeadHeader()).thenReturn(h);
      when(blockchain.getChainHeadBlockNumber()).thenReturn(head);
      when(h.getNumber()).thenReturn(head);
      when(h.getHash()).thenReturn(headHash);
      when(managers.create(any())).thenReturn(heightManager);
      when(heightManager.getChainHeight()).thenReturn(head + 1);
      when(heightManager.getParentBlockHeader()).thenReturn(h);
      when(finalState.getValidators()).thenReturn(fx.addresses(0, 1, 2, 3));
      when(finalState.isLocalNodeValidator()).thenReturn(true);
      doAnswer(
              inv -> {
                final QbftMessage m = inv.getArgument(0);
                if (!sent.hasSeenMessage(m.getData())) {
                  sent.addSeenMessage(m.getData());
                  relayed.add(m.getData().getData());
                }
                return null;
              })
          .when(gossiper)
          .send(any(), anyBoolean());
      doAnswer(
              inv -> {
                handled.add(((Commit) inv.getArgument(0)).encode());
                return null;
              })
          .when(heightManager)
          .handleCommitPayload(any());
      doAnswer(
              inv -> {
                handled.add(((RoundChange) inv.getArgument(0)).encode());
                return null;
              })
          .when(heightManager)
          .handleRoundChangePayload(any());
      controller =
          new QbftController(
              blockchain,
              finalState,
              managers,
              gossiper,
              new MessageTracker(100),
              new AereFutureMessageBuffer(10, 1000, head, (fh, m) -> futureSeen.add(m.getData().getData())),
              mock(QbftBlockCodec.class));
      controller.start();
    }

    void receive(final int code, final Bytes data) {
      final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
      final RawMessage raw = new RawMessage(code, data);
      final QbftMessage m = () -> raw;
      when(e.getMessage()).thenReturn(m);
      controller.handleMessageEvent(e);
    }

    static int count(final List<Bytes> l, final Bytes data) {
      int n = 0;
      for (final Bytes b : l) {
        if (b.equals(data)) {
          n++;
        }
      }
      return n;
    }
  }

  private record Frame(int code, Bytes data) {}

  /** A's honest sequence at N reaching round 8 (Commit at 0; RoundChange then Commit at 1..8): 17 distinct messages. */
  private static List<Frame> honestSequence(final AereD412Fixture fx) {
    final List<Frame> out = new ArrayList<>();
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    out.add(new Frame(QbftV1.COMMIT, fx.honest(0, b, 0).encode()));
    for (int r = 1; r <= 8; r++) {
      final RoundChange rc =
          fx.nodes
              .getMessageFactory(0)
              .createRoundChange(
                  new ConsensusRoundIdentifier(N, r),
                  Optional.empty(),
                  Optional.of(fx.falconSeal(0, 0, PqAnchor.roundChangeMessage(AereD412Fixture.CHAIN, N, r))));
      out.add(new Frame(QbftV1.ROUND_CHANGE, rc.encode()));
      out.add(new Frame(QbftV1.COMMIT, fx.honest(0, b, r).encode()));
    }
    return out;
  }

  // ------------------------------------------------------------------------------------------ R1-1

  /** V1: A's 17th message, refused by the raw store's quota, then arrives from seven more peers: handled once. */
  @Test
  public void v1QuotaRefusedFrameIsHandledOnceOverEightCopies() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final AereDecidedConsensus st = store(fx);
    AereDecidedHook.install(st);
    final Node x = new Node(fx, D, P);
    final List<Frame> seq = honestSequence(fx);
    for (final Frame f : seq) {
      x.receive(f.code(), f.data());
    }
    final Frame last = seq.get(16);
    for (int copy = 0; copy < 7; copy++) {
      x.receive(last.code(), last.data());
    }
    assertThat(st.rawRefused()).as("precondition: the raw store refused A's 17th by its quota").isGreaterThanOrEqualTo(1L);
    assertThat(x.controller.aereCollectorQuotaRefused()).as("R2-5: counted as the raw store's quota").isEqualTo(1L);
    assertThat(Node.count(x.relayed, last.data())).as("frames of the 17th on the network").isEqualTo(1);
    assertThat(Node.count(x.handled, last.data())).as("handlings of A's 17th after 8 copies (-2f: 1)").isEqualTo(1);
    assertThat(x.controller.aereStateRepeats()).as("the seven copies dropped before decoding").isEqualTo(7L);
  }

  /** V2, control of V1: the same frames with the hook INERT (no quota): one handling. */
  @Test
  public void v2ControlWithoutTheQuotaOneHandling() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final Node x = new Node(fx, D, P);
    final List<Frame> seq = honestSequence(fx);
    for (final Frame f : seq) {
      x.receive(f.code(), f.data());
    }
    final Frame last = seq.get(16);
    for (int copy = 0; copy < 7; copy++) {
      x.receive(last.code(), last.data());
    }
    assertThat(Node.count(x.handled, last.data())).isEqualTo(1);
  }

  /** V3: nine nodes relaying once each: A's 17th is handled once per node, and the network goes quiet. */
  @Test
  public void v3NineNodesHandleTheSeventeenthOncePerNode() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final AereDecidedConsensus st = store(fx);
    AereDecidedHook.install(st);
    final List<Frame> seq = honestSequence(fx);
    final List<Node> nodes = new ArrayList<>();
    for (int i = 0; i < 9; i++) {
      nodes.add(new Node(fx, D, P));
    }
    for (int i = 0; i < 16; i++) {
      for (final Node n : nodes) {
        n.receive(seq.get(i).code(), seq.get(i).data());
      }
    }
    final Frame last = seq.get(16);
    final ArrayDeque<int[]> queue = new ArrayDeque<>();
    queue.add(new int[] {0, -1});
    int deliveries = 0;
    while (!queue.isEmpty() && deliveries < 5000) {
      final int[] d = queue.poll();
      final Node target = nodes.get(d[0]);
      final int before = Node.count(target.relayed, last.data());
      target.receive(last.code(), last.data());
      deliveries++;
      if (Node.count(target.relayed, last.data()) > before) {
        for (int k = 0; k < nodes.size(); k++) {
          if (k != d[0] && k != d[1]) {
            queue.add(new int[] {k, d[0]});
          }
        }
      }
    }
    int total = 0;
    for (final Node n : nodes) {
      total += Node.count(n.handled, last.data());
    }
    assertThat(deliveries).as("the network goes quiet").isLessThan(5000);
    assertThat(total).as("handlings of A's 17th over nine nodes, %s deliveries", deliveries).isEqualTo(9);
  }

  /** V4: a frame beyond the window (D + 12) arrives from eight peers: decoded once. */
  @Test
  public void v4FrameBeyondTheWindowIsDecodedOnce() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final Node x = new Node(fx, D, P);
    final Bytes data = fx.honest(1, new TBlock(D + 12, P, Bytes.of(0x0d), 0), 0).encode();
    for (int copy = 0; copy < 8; copy++) {
      x.receive(QbftV1.COMMIT, data);
    }
    assertThat(Node.count(x.futureSeen, data)).as("decodings of one frame beyond the window after 8 copies").isEqualTo(1);
  }

  /** V4b, control of V4: the same frame at D + 2 (inside the window, held): decoded once. */
  @Test
  public void v4bControlFrameInsideTheWindowIsDecodedOnce() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final Node x = new Node(fx, D, P);
    final Bytes data = fx.honest(1, new TBlock(D + 2, P, Bytes.of(0x0d), 0), 0).encode();
    for (int copy = 0; copy < 8; copy++) {
      x.receive(QbftV1.COMMIT, data);
    }
    assertThat(Node.count(x.futureSeen, data)).isEqualTo(1);
  }

  /** V6: the commit handler throws after the relay; eight copies of one commit: handled once. */
  @Test
  public void v6HandlerThatThrowsIsReachedOnce() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final Node x = new Node(fx, D, P);
    doAnswer(
            inv -> {
              x.handled.add(((Commit) inv.getArgument(0)).encode());
              throw new IllegalStateException("the handler fails");
            })
        .when(x.heightManager)
        .handleCommitPayload(any());
    final Bytes data = fx.honest(1, new TBlock(N, P, Bytes.of(0x0f), 0), 0).encode();
    int thrown = 0;
    for (int copy = 0; copy < 8; copy++) {
      try {
        x.receive(QbftV1.COMMIT, data);
      } catch (final IllegalStateException e) {
        thrown++;
      }
    }
    assertThat(thrown).as("precondition: the handler threw").isGreaterThanOrEqualTo(1);
    assertThat(Node.count(x.handled, data)).as("handlings after 8 copies, %s thrown", thrown).isEqualTo(1);
  }

  /** A hook whose quota refuses until room frees, and whose room generation the proof moves. */
  private static final class RoomHook extends AereDecidedHook {
    long refusals;
    long room;
    boolean full = true;
    int observed;

    @Override
    public void observe(final BftMessage<?> message, final QbftMessage raw) {
      observed++;
      if (full) {
        refusals++;
      }
    }

    @Override
    public long quotaRefusals() {
      return refusals;
    }

    @Override
    public long roomGeneration() {
      return room;
    }
  }

  /**
   * R1-1, the second half: a copy refused by a quota is judged again ONLY once the hook's room generation grew (entry 10, "a later
   * copy reaches the consumer"), and once admitted it is a duplicate.
   */
  @Test
  public void aQuotaRefusedCopyIsJudgedAgainWhenRoomFrees() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final RoomHook hook = new RoomHook();
    AereDecidedHook.install(hook);
    final Node x = new Node(fx, D, P);
    final Bytes data = fx.honest(1, new TBlock(N, P, Bytes.of(0x21), 0), 0).encode();
    for (int copy = 0; copy < 4; copy++) {
      x.receive(QbftV1.COMMIT, data);
    }
    assertThat(hook.observed).as("four copies, the room unchanged: judged once").isEqualTo(1);
    hook.full = false;
    hook.room++;
    for (int copy = 0; copy < 4; copy++) {
      x.receive(QbftV1.COMMIT, data);
    }
    assertThat(hook.observed).as("room freed: judged again once, then a duplicate").isEqualTo(2);
  }

  // ------------------------------------------------------------------------------------------ R1-2 (a), (b)

  private static PqAnchorConfig withHr() {
    return new PqAnchorConfig(AereD412Fixture.CHAIN, 1L, Map.of(1L, 0), OptionalInt.empty(), false)
        .withAnchorV2Block(2L)
        .withCommitRoundBlock(4L);
  }

  /** V5 (R1-2 (a), D-227): an honest late Commit of round 2 for the head is held aside, through the controller. */
  @Test
  public void v5HonestLateSealOfRoundTwoIsHeldAside() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    PqAnchorProducer.useConfigForTesting(withHr());
    final long head = 30L;
    final TBlock b = new TBlock(head, P, Bytes.of(0x0e), 0);
    final Commit honest = fx.commit(0, b, 2, 0, 0);
    assertThat(AerePqFinality.lateCommitSealVerifies(head, b.onchain(), 2, honest.getFalconSeal().orElseThrow()))
        .as("the judge on the honest seal")
        .isTrue();
    final Node x = new Node(fx, head, b.onchain());
    x.receive(QbftV1.COMMIT, honest.encode());
    assertThat(PqSealCache.instance().pendingCount()).as("the honest late seal of round 2 is held aside").isEqualTo(1);
    assertThat(x.controller.aereLateSealRefused()).isZero();
  }

  /** V5b: the same commit, its Falcon seal made by another node's key (index 0 claimed): not held aside. */
  @Test
  public void v5bSealOfAnotherKeyIsNotHeldAside() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    PqAnchorProducer.useConfigForTesting(withHr());
    final long head = 30L;
    final TBlock b = new TBlock(head, P, Bytes.of(0x0e), 0);
    final Commit forged = fx.commit(0, b, 2, 0, 1);
    final Node x = new Node(fx, head, b.onchain());
    x.receive(QbftV1.COMMIT, forged.encode());
    assertThat(PqSealCache.instance().pendingCount()).isZero();
    assertThat(x.controller.aereLateSealRefused()).isEqualTo(1L);
  }

  /** V8 (R1-2 (b)): a commit of D + 2 under a provisional head D + 4 reaches the collector; one of D - 1 is dropped. */
  @Test
  public void v8CommitBetweenTheDecidedHeadAndAProvisionalHeadReachesTheCollector() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final AereDecidedConsensus st = store(fx);
    AereDecidedHook.install(st);
    final Node x = new Node(fx, D + 4, P);
    x.receive(QbftV1.COMMIT, fx.honest(1, new TBlock(D + 2, P, Bytes.of(0x11), 0), 0).encode());
    assertThat(st.rawHeld(D + 2, fx.address(1), -1)).as("the commit of D + 2 reached the raw store").isEqualTo(1);
    x.receive(QbftV1.COMMIT, fx.honest(1, new TBlock(D - 1, P, Bytes.of(0x12), 0), 0).encode());
    assertThat(x.controller.aerePastDropped()).as("control: a commit of D - 1 is dropped before decoding").isEqualTo(1L);
  }

  // ------------------------------------------------------------------------------------------ R1-2 (c), R2-5

  /** A hook that counts what reaches the collector. */
  private static final class CountingHook extends AereDecidedHook {
    int observed;

    @Override
    public void observe(final BftMessage<?> message, final QbftMessage raw) {
      observed++;
    }
  }

  private static QbftMessage roundChangeCarrying(
      final QbftBlockCodec codec,
      final Address author,
      final Hash blockHash,
      final Optional<Hash> named,
      final int salt) {
    final RoundChange rc = mock(RoundChange.class);
    final QbftBlock block = mock(QbftBlock.class);
    when(block.getHash()).thenReturn(blockHash);
    when(rc.getAuthor()).thenReturn(author);
    when(rc.getRoundIdentifier()).thenReturn(new ConsensusRoundIdentifier(N, 1));
    when(rc.getProposedBlock()).thenReturn(Optional.of(block));
    when(rc.getPreparedRoundMetadata()).thenReturn(named.map(h -> new PreparedRoundMetadata(h, 0)));
    final RoundChangeMessageData data = mock(RoundChangeMessageData.class);
    when(data.getCode()).thenReturn(QbftV1.ROUND_CHANGE);
    // distinct bytes per vector (the duplicate trackers hash them; the round gate cannot read them and leaves the frame to the decoder)
    when(data.getData()).thenReturn(Bytes.of(1, salt));
    when(data.decode(codec)).thenReturn(rc);
    // AERE D-620 g5j7: below H_e the controller decodes with the cap on the certificate lists
    when(data.decode(eq(codec), anyInt())).thenReturn(rc);
    return new QbftMessageFixture(data);
  }

  /**
   * R1-2 (c): a RoundChange whose prepared block its metadata names with another hash is dropped by the CONTROLLER before the
   * relay, the height manager and the collector; counted as a prepared-block refusal, not a round refusal (R2-5). Control in the
   * same proof: the same RoundChange naming its own block is relayed and handled.
   */
  @Test
  public void theControllerDropsAPreparedBlockItsMetadataDoesNotName() {
    final AereD412Fixture fx = new AereD412Fixture(4, false);
    final CountingHook hook = new CountingHook();
    AereDecidedHook.install(hook);
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
    final QbftBlockHeader h = mock(QbftBlockHeader.class);
    final QbftBlockHeightManagerFactory managers = mock(QbftBlockHeightManagerFactory.class);
    final BaseQbftBlockHeightManager manager = mock(BaseQbftBlockHeightManager.class);
    final QbftGossiper gossiper = mock(QbftGossiper.class);
    final QbftBlockCodec codec = mock(QbftBlockCodec.class);
    when(blockchain.getChainHeadHeader()).thenReturn(h);
    when(blockchain.getChainHeadBlockNumber()).thenReturn(D);
    when(h.getNumber()).thenReturn(D);
    when(managers.create(any())).thenReturn(manager);
    when(manager.getChainHeight()).thenReturn(N);
    when(manager.getParentBlockHeader()).thenReturn(h);
    when(finalState.getValidators()).thenReturn(fx.addresses(0, 1, 2, 3));
    when(finalState.isLocalNodeValidator()).thenReturn(true);
    final QbftController c =
        new QbftController(
            blockchain, finalState, managers, gossiper, new MessageTracker(100), new AereFutureMessageBuffer(10, 1000, D, (fh, m) -> {}), codec);
    c.start();
    final Hash block = Hash.hash(Bytes.of(0x31));
    final QbftMessage wrong = roundChangeCarrying(codec, fx.address(1), block, Optional.of(Hash.hash(Bytes.of(0x32))), 1);
    final QbftReceivedMessageEvent e1 = mock(QbftReceivedMessageEvent.class);
    when(e1.getMessage()).thenReturn(wrong);
    c.handleMessageEvent(e1);
    verify(gossiper, never()).send(any(), anyBoolean());
    verify(manager, never()).handleRoundChangePayload(any());
    assertThat(hook.observed).as("the collector never saw it").isZero();
    assertThat(c.aerePreparedRefused()).as("R2-5: a prepared-block refusal").isEqualTo(1L);
    assertThat(c.aereRoundRefused()).as("R2-5: not a round refusal").isZero();
    final QbftMessage right = roundChangeCarrying(codec, fx.address(1), block, Optional.of(block), 2);
    final QbftReceivedMessageEvent e2 = mock(QbftReceivedMessageEvent.class);
    when(e2.getMessage()).thenReturn(right);
    c.handleMessageEvent(e2);
    verify(gossiper, times(1)).send(any(), anyBoolean());
    verify(manager, times(1)).handleRoundChangePayload(any());
    assertThat(hook.observed).as("control: the honest one reached the collector").isEqualTo(1);
  }

  // ------------------------------------------------------------------------------------------ R1-3

  /**
   * R1-3: node X runs height N + 1 with the set {0, 1, 2}; node 3 is voted in by block N + 1 (and node 2 out) and sends its commit
   * of N + 2 while X is still at N + 1. Once X starts N + 2 with 3 in the set, that commit is replayed and handled (until the repair
   * it was refused at arrival and lost).
   */
  @Test
  public void aMemberVotedInForTheNextHeightIsNotRefused() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final List<Address> set = new ArrayList<>(fx.addresses(0, 1, 2));
    final long[] head = {N};
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
    final QbftBlockHeader h1 = mock(QbftBlockHeader.class);
    final QbftBlockHeader h2 = mock(QbftBlockHeader.class);
    final QbftBlockHeightManagerFactory managers = mock(QbftBlockHeightManagerFactory.class);
    final BaseQbftBlockHeightManager m1 = mock(BaseQbftBlockHeightManager.class);
    final BaseQbftBlockHeightManager m2 = mock(BaseQbftBlockHeightManager.class);
    when(blockchain.getChainHeadHeader()).thenReturn(h1);
    when(blockchain.getChainHeadBlockNumber()).thenAnswer(inv -> head[0]);
    when(h1.getNumber()).thenReturn(N);
    when(h1.getHash()).thenReturn(P);
    when(h2.getNumber()).thenReturn(N + 1);
    when(h2.getHash()).thenReturn(Hash.hash(Bytes.of(0x41)));
    when(managers.create(any())).thenReturn(m1, m2);
    when(m1.getChainHeight()).thenReturn(N + 1);
    when(m1.getParentBlockHeader()).thenReturn(h1);
    when(m2.getChainHeight()).thenReturn(N + 2);
    when(m2.getParentBlockHeader()).thenReturn(h2);
    when(finalState.getValidators()).thenAnswer(inv -> List.copyOf(set));
    when(finalState.isLocalNodeValidator()).thenReturn(true);
    final AereFutureMessageBuffer buffer = new AereFutureMessageBuffer(10, 1000, N, (fh, m) -> {});
    final QbftController c =
        new QbftController(
            blockchain, finalState, managers, mock(QbftGossiper.class), new MessageTracker(100), buffer, mock(QbftBlockCodec.class));
    c.start();
    final Commit ofNewcomer = fx.honest(3, new TBlock(N + 2, P, Bytes.of(0x42), 0), 0);
    final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
    final RawMessage raw = new RawMessage(QbftV1.COMMIT, ofNewcomer.encode());
    final QbftMessage wire = () -> raw;
    when(e.getMessage()).thenReturn(wire);
    c.handleMessageEvent(e);
    assertThat(buffer.outsidersHeld()).as("held aside, not refused, while the set of N + 2 is unknown").isEqualTo(1);
    set.add(fx.address(3));
    set.remove(fx.address(2));
    head[0] = N + 1;
    c.handleNewBlockEvent(new QbftNewChainHead(h2));
    verify(m2, times(1)).handleCommitPayload(any());
  }

  /** R1-3, the control: an outsider still outside the set of its height is not handed to the height manager at the replay. */
  @Test
  public void anOutsiderStillOutsideAtItsHeightIsNotHandled() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final List<Address> set = new ArrayList<>(fx.addresses(0, 1, 2));
    final long[] head = {N};
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
    final QbftBlockHeader h1 = mock(QbftBlockHeader.class);
    final QbftBlockHeader h2 = mock(QbftBlockHeader.class);
    final QbftBlockHeightManagerFactory managers = mock(QbftBlockHeightManagerFactory.class);
    final BaseQbftBlockHeightManager m1 = mock(BaseQbftBlockHeightManager.class);
    final BaseQbftBlockHeightManager m2 = mock(BaseQbftBlockHeightManager.class);
    when(blockchain.getChainHeadHeader()).thenReturn(h1);
    when(blockchain.getChainHeadBlockNumber()).thenAnswer(inv -> head[0]);
    when(h1.getNumber()).thenReturn(N);
    when(h2.getNumber()).thenReturn(N + 1);
    when(h2.getHash()).thenReturn(Hash.hash(Bytes.of(0x41)));
    when(managers.create(any())).thenReturn(m1, m2);
    when(m1.getChainHeight()).thenReturn(N + 1);
    when(m1.getParentBlockHeader()).thenReturn(h1);
    when(m2.getChainHeight()).thenReturn(N + 2);
    when(m2.getParentBlockHeader()).thenReturn(h2);
    when(finalState.getValidators()).thenAnswer(inv -> List.copyOf(set));
    when(finalState.isLocalNodeValidator()).thenReturn(true);
    final AereFutureMessageBuffer buffer = new AereFutureMessageBuffer(10, 1000, N, (fh, m) -> {});
    final QbftController c =
        new QbftController(
            blockchain, finalState, managers, mock(QbftGossiper.class), new MessageTracker(100), buffer, mock(QbftBlockCodec.class));
    c.start();
    final Commit ofStranger = fx.honest(3, new TBlock(N + 2, P, Bytes.of(0x43), 0), 0);
    final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
    final RawMessage raw = new RawMessage(QbftV1.COMMIT, ofStranger.encode());
    final QbftMessage wire = () -> raw;
    when(e.getMessage()).thenReturn(wire);
    c.handleMessageEvent(e);
    head[0] = N + 1;
    c.handleNewBlockEvent(new QbftNewChainHead(h2));
    verify(m2, never()).handleCommitPayload(any());
  }
}
