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
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.statemachine.FutureMessageBuffer;
import org.hyperledger.besu.consensus.qbft.core.QbftMessageFixture;
import org.hyperledger.besu.consensus.qbft.core.messagedata.ProposalMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftNewChainHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE D-606 (2026-11-07): the outsiders place of E04's future buffer (R1-3) under attack, found by the verification of the E04
 * repairs (2026-11-05): a flood of outsiders refused the honest Commit of the member voted in for the next height. Every message is a
 * real signed QBFT message (no finality regime: authors are ECDSA addresses, an attacker's key is any key); node X runs height N
 * (head N - 1) with the set {m0, m1, m2, m3}; block N votes J in, so J is a member from N + 1; X learns block N as the validated
 * proposal of its current round (when a proof says it is known). Then X imports N and starts N + 1 with J in the set.
 *
 * <ul>
 *   <li>H2a: 64 frames of four outsider authors at N + 9, then J's Commit of N + 1: held, and handled at N + 1;
 *   <li>H2c: 64 frames of 64 RANDOM keys at N + 1 itself (a flood the nearest-height rule cannot outrank), then J's Commit: held in
 *       the joiners place; no attacker frame reaches that place;
 *   <li>H2d: with block N UNKNOWN, a flood at N + 9 no longer refuses J's Commit of N + 1 (the nearest height stays);
 *   <li>the MARGIN, what stays possible: with block N unknown, a flood of random keys AT N + 1 still refuses J's Commit of N + 1;
 *   <li>H2b-like: J's own 16 frames of N + 2 .. N + 9 do not refuse its Commit of N + 1; the joiners place is bounded per author;
 *   <li>R1-1: a new head alone, a set changed in place, and a block of the height learnt each let a copy refused before be judged
 *       again (the three parts of the state generation the review found unguarded or that this repair adds).
 * </ul>
 */
public class AereD606Test {

  private static final long HEAD = 3L;
  private static final long N = HEAD + 1;

  private final QbftBlockCodec codec = mock(QbftBlockCodec.class);
  private final List<NodeKey> memberKeys = new ArrayList<>();
  private final List<Address> members = new ArrayList<>();
  private final NodeKey joinerKey = NodeKeyUtils.generate();
  private final Address joiner = Util.publicKeyToAddress(joinerKey.getPublicKey());
  private final List<Address> set = new ArrayList<>();
  private final long[] head = {HEAD};

  private QbftController controller;
  private AereFutureMessageBuffer buffer;
  private BaseQbftBlockHeightManager atN;
  private BaseQbftBlockHeightManager atNext;
  private RoundState roundAtN;
  private QbftBlockHeader blockNHeader;
  private QbftBlockHeader headN;

  @BeforeEach
  @AfterEach
  public void clean() {
    AerePqEcdsaFree.uninstall();
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
    AereDecidedHook.reset();
  }

  /** The node: the set of N is {m0..m3}; the set after block N adds J; block N is known when {@code known}. */
  private void node(final boolean known, final FutureMessageBuffer<QbftMessage> futureBuffer) {
    for (int i = 0; i < 4; i++) {
      final NodeKey k = NodeKeyUtils.generate();
      memberKeys.add(k);
      members.add(Util.publicKeyToAddress(k.getPublicKey()));
    }
    set.addAll(members);
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
    final QbftBlockHeader h3 = mock(QbftBlockHeader.class);
    headN = mock(QbftBlockHeader.class);
    blockNHeader = mock(QbftBlockHeader.class);
    final QbftBlock blockN = mock(QbftBlock.class);
    final QbftRound round = mock(QbftRound.class);
    roundAtN = mock(RoundState.class);
    final QbftBlockHeightManagerFactory managers = mock(QbftBlockHeightManagerFactory.class);
    atN = mock(BaseQbftBlockHeightManager.class);
    atNext = mock(BaseQbftBlockHeightManager.class);
    when(blockchain.getChainHeadHeader()).thenAnswer(inv -> head[0] == HEAD ? h3 : headN);
    when(blockchain.getChainHeadBlockNumber()).thenAnswer(inv -> head[0]);
    when(h3.getNumber()).thenReturn(HEAD);
    when(h3.getHash()).thenReturn(Hash.hash(Bytes.of(3)));
    when(headN.getNumber()).thenReturn(N);
    when(headN.getHash()).thenReturn(Hash.hash(Bytes.of(4)));
    when(blockNHeader.getNumber()).thenReturn(N);
    when(blockNHeader.getHash()).thenReturn(Hash.hash(Bytes.of(4)));
    when(blockN.getHeader()).thenReturn(blockNHeader);
    when(round.getRoundState()).thenReturn(roundAtN);
    when(roundAtN.getProposedBlock()).thenReturn(known ? Optional.of(blockN) : Optional.empty());
    when(managers.create(any())).thenReturn(atN, atNext);
    when(atN.getChainHeight()).thenReturn(N);
    when(atN.getParentBlockHeader()).thenReturn(h3);
    when(atN.getCurrentRound()).thenReturn(Optional.of(round));
    when(atNext.getChainHeight()).thenReturn(N + 1);
    when(atNext.getParentBlockHeader()).thenReturn(headN);
    when(finalState.getValidators()).thenAnswer(inv -> List.copyOf(set));
    when(finalState.isLocalNodeValidator()).thenReturn(true);
    controller =
        new QbftController(
            blockchain, finalState, managers, mock(QbftGossiper.class), new MessageTracker(1000), futureBuffer, codec);
    final List<Address> afterN = new ArrayList<>(members);
    afterN.add(joiner);
    controller.aereSetAfter(h -> h.getHash().equals(blockNHeader.getHash()) ? afterN : List.copyOf(members));
    controller.start();
  }

  private void node(final boolean known) {
    buffer = new AereFutureMessageBuffer(10, 1000, HEAD, (fh, m) -> {});
    node(known, buffer);
  }

  private QbftMessage commit(final NodeKey key, final long h, final int salt) {
    final Hash d = Hash.hash(Bytes.ofUnsignedInt(salt));
    final Commit c =
        new MessageFactory(key, codec)
            .createCommit(new ConsensusRoundIdentifier(h, 0), d, key.sign(Bytes32.wrap(d.getBytes())));
    final RawMessage raw = new RawMessage(QbftV1.COMMIT, c.encode());
    return () -> raw;
  }

  private void receive(final QbftMessage m) {
    final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
    when(e.getMessage()).thenReturn(m);
    controller.handleMessageEvent(e);
  }

  /** X imports block N and starts N + 1, where J is a member. */
  private void advance() {
    set.add(joiner);
    head[0] = N;
    controller.handleNewBlockEvent(new QbftNewChainHead(headN));
  }

  /** Four outsider authors, 16 frames each, at {@code h}: the outsiders place is full. */
  private void floodOfFourAuthors(final long h) {
    for (int a = 0; a < 4; a++) {
      final NodeKey k = NodeKeyUtils.generate();
      for (int i = 0; i < 16; i++) {
        receive(commit(k, h, 1000 + a * 100 + i));
      }
    }
  }

  /** 64 frames, each signed by a fresh random key, at {@code h}. */
  private void floodOfRandomKeys(final long h) {
    for (int i = 0; i < 64; i++) {
      receive(commit(NodeKeyUtils.generate(), h, 5000 + i));
    }
  }

  // ------------------------------------------------------------------------------------------ the attack

  /** H2a: 64 outsider frames at N + 9, then J's honest Commit of N + 1 (the form of E04: REFUSED_NOT_MEMBER, lost). */
  @Test
  public void h2aFloodAtNPlusNineDoesNotRefuseTheJoinerAtNPlusOne() {
    node(true);
    floodOfFourAuthors(N + 9);
    assertThat(buffer.outsidersHeld()).as("precondition: the outsiders place is full").isEqualTo(64);
    final QbftMessage honest = commit(joinerKey, N + 1, 1);
    receive(honest);
    assertThat(buffer.refusedNotMember()).as("J's honest Commit of N + 1 is not refused (E04: REFUSED_NOT_MEMBER)").isZero();
    advance();
    verify(atNext, times(1)).handleCommitPayload(any());
  }

  /** H2c: 64 frames of 64 random keys AT N + 1, then J's Commit: held in the joiners place; no attacker frame reaches it. */
  @Test
  public void h2cFloodOfRandomKeysAtNPlusOneDoesNotRefuseAKnownJoiner() {
    node(true);
    floodOfRandomKeys(N + 1);
    // the joiners check first: when anyone is named joining (planting d606-oricine-intra), this test is red on THIS assertion
    assertThat(buffer.joinersHeld()).as("no frame of a key the set after block N does not name is in the joiners place").isZero();
    assertThat(buffer.outsidersHeld()).as("precondition: the outsiders place is full at N + 1 itself").isEqualTo(64);
    receive(commit(joinerKey, N + 1, 2));
    assertThat(buffer.refusedNotMember()).as("J's honest Commit is not refused").isZero();
    assertThat(buffer.joinersHeld()).as("J waits in the joiners place").isEqualTo(1);
    advance();
    verify(atNext, times(1)).handleCommitPayload(any());
  }

  /** H2d: block N unknown (no joiner named); a flood at N + 9 no longer refuses an outsider of N + 1: the nearest height stays. */
  @Test
  public void h2dWithBlockNUnknownAFarFloodGivesWayToTheNearestHeight() {
    node(false);
    floodOfFourAuthors(N + 9);
    receive(commit(joinerKey, N + 1, 3));
    assertThat(buffer.refusedNotMember()).as("the Commit of N + 1 took the place of the frames of N + 9").isZero();
    assertThat(buffer.outsidersHeld()).as("the frames of N + 9 left, J's Commit stayed").isEqualTo(1);
    advance();
    verify(atNext, times(1)).handleCommitPayload(any());
  }

  /** The MARGIN (what this repair leaves possible): block N unknown and a flood of random keys AT N + 1 refuses J's Commit. */
  @Test
  public void marginWithBlockNUnknownAFloodAtNPlusOneStillRefusesTheJoiner() {
    node(false);
    floodOfRandomKeys(N + 1);
    receive(commit(joinerKey, N + 1, 4));
    assertThat(buffer.refusedNotMember()).as("still possible: nothing names J, and N + 1 is as near as the flood").isEqualTo(1L);
    advance();
    verify(atNext, never()).handleCommitPayload(any());
  }

  /** H2b-like: J's own 16 frames of N + 2 .. N + 9 fill its places; its Commit of N + 1 takes the place of the farthest. */
  @Test
  public void aJoinersOwnFarFramesGiveWayToItsNearestCommit() {
    node(true);
    for (int i = 0; i < 16; i++) {
      receive(commit(joinerKey, N + 2 + (i % 8), 100 + i));
    }
    assertThat(buffer.joinersHeld()).as("precondition: J's 16 places are full").isEqualTo(16);
    receive(commit(joinerKey, N + 1, 5));
    assertThat(buffer.refusedNotMember()).as("J's Commit of N + 1 is held").isZero();
    advance();
    verify(atNext, times(1)).handleCommitPayload(any());
  }

  /** The joiners place is bounded: J's 40 frames of N + 1 keep 16 of them, the rest are refused. */
  @Test
  public void theJoinersPlaceIsBoundedPerAuthor() {
    node(true);
    for (int i = 0; i < 40; i++) {
      receive(commit(joinerKey, N + 1, 200 + i));
    }
    assertThat(buffer.joinersHeld()).isEqualTo(AereFutureMessageBuffer.JOINERS_PER_AUTHOR);
    assertThat(buffer.refusedNotMember()).isEqualTo(40L - AereFutureMessageBuffer.JOINERS_PER_AUTHOR);
  }

  /**
   * H2b at N + 1 itself (from H_fin the author of a commit is the id its seal names, so a copy of J's real Commit wrapped by another
   * key is J's, FOREIGN): 16 such copies keep only J's FOREIGN half, and J's own 16 SELF messages each still find a place.
   */
  @Test
  public void foreignCopiesOfAJoinerKeepOnlyItsForeignHalf() {
    final AereFutureMessageBuffer b = new AereFutureMessageBuffer(10, 1000, HEAD, (fh, m) -> {});
    b.retrieveMessagesForHeight(N);
    for (int i = 0; i < 16; i++) {
      b.joiner(N + 1, raw(300 + i), joiner, AereEnvelopeClass.FOREIGN);
    }
    assertThat(b.joinersHeld()).as("FOREIGN copies keep half of J's places").isEqualTo(AereFutureMessageBuffer.JOINERS_PER_AUTHOR / 2);
    for (int i = 0; i < AereFutureMessageBuffer.JOINERS_PER_AUTHOR; i++) {
      assertThat(b.joiner(N + 1, raw(400 + i), joiner, AereEnvelopeClass.SELF))
          .as("J's own message %d", i)
          .isEqualTo(AereFutureMessageBuffer.Outcome.JOINER_HELD);
    }
  }

  private static QbftMessage raw(final int salt) {
    final RawMessage m = new RawMessage(QbftV1.COMMIT, Bytes.ofUnsignedInt(salt));
    return () -> m;
  }

  // ------------------------------------------------------------------------------------------ R1-1, the state generation

  /** A hook that counts what reaches the collector. */
  private static final class CountingHook extends AereDecidedHook {
    int observed;

    @Override
    public void observe(final BftMessage<?> message, final QbftMessage raw) {
      observed++;
    }
  }

  /**
   * R1-1, the heads: with upstream's buffer (no room generation) and a constant set, a copy of a frame refused at N (its author
   * outside the set) is dropped until a new head; after head N it is judged again (and goes to the past-height consumers).
   */
  @Test
  public void aNewHeadAloneLetsARefusedCopyBeJudgedAgain() {
    final CountingHook hook = new CountingHook();
    AereDecidedHook.install(hook);
    node(false, new FutureMessageBuffer<>(10, 1000, HEAD, (fh, m) -> {}));
    final QbftMessage stranger = commit(NodeKeyUtils.generate(), N, 6);
    receive(stranger);
    receive(stranger);
    assertThat(hook.observed).as("control: the copy in the same state is dropped before decoding").isEqualTo(1);
    head[0] = N;
    controller.handleNewBlockEvent(new QbftNewChainHead(headN));
    receive(stranger);
    assertThat(hook.observed).as("a new head moved the state: the copy is judged again").isEqualTo(2);
  }

  /** R1-1, the identity of the set: the set changed in place (no new height); the refused copy is judged again and handled. */
  @Test
  public void aSetChangedInPlaceLetsARefusedCopyBeJudgedAgain() {
    node(false);
    final NodeKey k = NodeKeyUtils.generate();
    final QbftMessage frame = commit(k, N, 7);
    receive(frame);
    receive(frame);
    verify(atN, never()).handleCommitPayload(any());
    set.add(Util.publicKeyToAddress(k.getPublicKey()));
    receive(frame);
    verify(atN, times(1)).handleCommitPayload(any());
  }

  /**
   * R1-1 and D-606: J's Commit refused while block N was unknown (the outsiders place full at N + 1); once a proposal of N is
   * accepted (block N known), a copy is judged again and held in the joiners place.
   */
  @Test
  public void aBlockOfTheHeightLearntLetsARefusedJoinerCopyBeJudgedAgain() {
    node(false);
    floodOfRandomKeys(N + 1);
    final QbftMessage honest = commit(joinerKey, N + 1, 8);
    receive(honest);
    receive(honest);
    assertThat(buffer.refusedNotMember()).as("precondition: refused once, the copy dropped in the same state").isEqualTo(1L);
    final QbftBlock blockN = mock(QbftBlock.class);
    when(blockN.getHeader()).thenReturn(blockNHeader);
    when(roundAtN.getProposedBlock()).thenReturn(Optional.of(blockN));
    receive(proposalOfN(members.get(0)));
    receive(honest);
    assertThat(buffer.joinersHeld()).as("block N learnt: the copy was judged again and J named").isEqualTo(1);
  }

  /**
   * R1-1 and D-606, this node's OWN block: the round state gets block N with no Proposal passing the message path (X proposes it, or
   * re-proposes a prepared block after a round change); a copy of J's Commit refused before is judged again and held.
   */
  @Test
  public void aBlockOfTheHeightProposedByThisNodeLetsARefusedJoinerCopyBeJudgedAgain() {
    node(false);
    floodOfRandomKeys(N + 1);
    final QbftMessage honest = commit(joinerKey, N + 1, 9);
    receive(honest);
    receive(honest);
    assertThat(buffer.refusedNotMember()).as("precondition: refused once, the copy dropped in the same state").isEqualTo(1L);
    final QbftBlock blockN = mock(QbftBlock.class);
    when(blockN.getHeader()).thenReturn(blockNHeader);
    when(roundAtN.getProposedBlock()).thenReturn(Optional.of(blockN));
    receive(honest);
    assertThat(buffer.joinersHeld()).as("own block N in the round state: the copy was judged again and J named").isEqualTo(1);
  }

  /** A Proposal of N by a member, as the decoder gives it (the round accepts it; its block is in the round state). */
  private QbftMessage proposalOfN(final Address author) {
    final Proposal p = mock(Proposal.class);
    when(p.getAuthor()).thenReturn(author);
    when(p.getRoundIdentifier()).thenReturn(new ConsensusRoundIdentifier(N, 0));
    final ProposalMessageData data = mock(ProposalMessageData.class);
    when(data.getCode()).thenReturn(QbftV1.PROPOSAL);
    when(data.getData()).thenReturn(Bytes.of(2, 9));
    when(data.decode(codec)).thenReturn(p);
    // AERE D-620 g5j7: below H_e the controller decodes with the cap on the certificate lists
    when(data.decode(eq(codec), anyInt())).thenReturn(p);
    return new QbftMessageFixture(data);
  }

  /** The joiners the controller names: J after block N is known, nobody before. */
  @Test
  public void theControllerNamesOnlyTheMembersAfterAKnownBlock() {
    node(true);
    final Collection<Address> named = controller.aereJoiningNow();
    assertThat(named).contains(joiner);
    assertThat(named).doesNotContain(Util.publicKeyToAddress(NodeKeyUtils.generate().getPublicKey()));
  }
}
