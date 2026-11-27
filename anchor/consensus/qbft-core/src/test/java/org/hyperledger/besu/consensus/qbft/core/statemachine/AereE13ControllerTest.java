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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereE11Messages.EBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftNewChainHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

/**
 * AERE stage E (b), package E13 (written 2026-11-22; AIP-22 draft 33, 10.8 "A per-peer rate bound", "Charged to the author",
 * "Before H_e", and the proofs 10.11 (8)), the Besu-derived controller: every verdict is read from the counters of the bound and
 * from the Falcon-512 verifications the frames cost. Real Falcon-512 keys and the real v3 identity of {@link AereD412Fixture}
 * (N = 4, H_fin = 20), H_e = 40, chain head 40, height in progress 41; the frames carry the connection they came on, as the
 * adaptor of the p2p message gives it. Small limits, so the figures are visible: interval 10 s, garbage 4, margin of repetitions 3,
 * allowance of state refusals 6, author budget 5; the clock is the proof's.
 */
public class AereE13ControllerTest {

  private static final long H_E = 40L;
  private static final long HEAD = 40L;
  private static final long H = 41L;
  private static final long T = AerePeerBound.INTERVAL_MILLIS;

  private AereD412Fixture fx;
  private AereE11Messages msgs;
  private final AtomicLong verifications = new AtomicLong();
  private final AtomicLong headNumber = new AtomicLong(HEAD);
  private final AtomicLong clock = new AtomicLong(1_000L * T);
  private BaseQbftBlockHeightManager hm41;
  private BaseQbftBlockHeightManager hm42;
  private QbftGossiper gossiper;
  private final List<Address> validators = new ArrayList<>();

  /** A connection of the proof: its identity is the peer. */
  private static final class Conn implements AerePeerBound.Liveness {
    private boolean gone;

    @Override
    public boolean aereGone() {
      return gone;
    }
  }

  /** A frame that came on a connection, as the adaptor of the p2p message. */
  private static final class Frame implements QbftMessage, AerePeerBound.Framed {
    private final RawMessage m;
    private final Object connection;

    private Frame(final int code, final Bytes data, final Object connection) {
      this.m = new RawMessage(code, data);
      this.connection = connection;
    }

    @Override
    public MessageData getData() {
      return m;
    }

    @Override
    public Object aereConnection() {
      return connection;
    }
  }

  @BeforeEach
  public void setUp() {
    AereDecidedHook.reset();
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    msgs = new AereE11Messages(fx);
    AerePqEcdsaFree.install(H_E);
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, this::counted);
    AerePqFinality.installMemo(new AereVerificationMemo());
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> false);
    verifications.set(0L);
    headNumber.set(HEAD);
    clock.set(1_000L * T);
    validators.clear();
    validators.addAll(fx.addresses(0, 1, 2, 3));
  }

  @AfterEach
  public void tearDown() {
    AerePqFinality.installMemo(null);
    AerePqEcdsaFree.uninstall();
    PqCommitEnforcement.useGrammarExtrasForTesting(null);
    AereD412Fixture.uninstallAll();
    AereDecidedHook.reset();
  }

  // ------------------------------------------------------------------------------- 10.11 (8), first item: the threshold

  @Test
  public void e13_c01_a_peer_with_false_seals_is_refused_before_any_verification_once_over_the_threshold() {
    final QbftController c = controller(true);
    final Conn p = new Conn();
    final Conn q = new Conn();
    final EBlock b = AereE11Messages.block(H, 1);
    // five distinct commits of row 1 with garbage in the wire-seal slot: each costs one Falcon-512 verification and is charged
    long cost = 0;
    for (int r = 0; r < 5; r++) {
      cost += arrive(c, garbageCommit(p, 1, r, b));
    }
    assertThat(cost).as("[E13-SIGILIU-CTL] the precondition: each false seal cost one verification").isEqualTo(5);
    assertThat(c.aereBound().chargedOf(p)).as("[E13-SIGILIU-CTL] and each was charged to the peer that sent it").isEqualTo(5);
    // over the threshold of 4: garbage and admissible frames alike are dropped before any lookup, at no verification
    long after = 0;
    for (int r = 5; r < 40; r++) {
      after += arrive(c, garbageCommit(p, 1, r, b));
    }
    final Frame admissible = new Frame(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash())), p);
    after += arrive(c, admissible);
    assertThat(after).as("[E13-PRAG-CTL] once over the threshold no frame of the peer costs a verification").isZero();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.PEER_GARBAGE)).isEqualTo(36);
    assertThat(c.aereBound().droppedGarbage()).isEqualTo(36);
    verify(gossiper, never()).send(any(), anyBoolean(), any());
    assertThat(handled(QbftV1.PREPARE)).as("[E13-PRAG-CTL] nothing of the peer reaches the engine").isZero();
    // an honest peer brings the same admissible message: verified, handed to the engine, relayed
    final Frame honest = new Frame(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash())), q);
    assertThat(arrive(c, honest)).as("[E13-PRAG-CTL] the honest peer's copy is verified").isEqualTo(1);
    assertThat(handled(QbftV1.PREPARE)).isEqualTo(1);
    verify(gossiper, times(1)).send(argThat(m -> m == honest), anyBoolean(), any());
    // the next interval the peer is judged again (a rate bound)
    clock.addAndGet(T);
    assertThat(arrive(c, garbageCommit(p, 1, 50, b))).as("[E13-PRAG-CTL] the next interval its frames are judged again").isEqualTo(1);
  }

  @Test
  public void e13_c02_garbage_on_the_bytes_is_charged_and_sent_again_it_is_charged_again() {
    final QbftController c = controller(true);
    final Conn p = new Conn();
    final Frame[] sent = new Frame[3];
    long cost = 0;
    for (int i = 0; i < 3; i++) {
      // a RoundChange of a round outside [1, 1000]: refused on its bytes at step 2, before any verification
      sent[i] = new Frame(QbftV1.ROUND_CHANGE, msgs.roundChange(3, H, 1_001 + i, Optional.empty(), List.of()), p);
      cost += arrive(c, sent[i]);
    }
    assertThat(cost).isZero();
    assertThat(c.aereBound().garbageUnder(AereRelayGate.Reason.ROUND)).as("[E13-GUNOI-OCTETI] charged under its named reason").isEqualTo(3);
    // the same bytes again: remembered as refused, dropped at the lookup, and charged as the byte refusal they are
    arrive(c, sent[0]);
    arrive(c, sent[1]);
    assertThat(c.aereBound().garbageUnder(AereRelayGate.Reason.REFUSED_AGAIN)).as("[E13-GUNOI-IAR] garbage sent again is charged again").isEqualTo(2);
    assertThat(c.aereBound().chargedOf(p)).isEqualTo(5);
    arrive(c, sent[2]);
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.PEER_GARBAGE)).as("[E13-PRAG-CTL] over the threshold the peer is dropped").isEqualTo(1);
    assertThat(c.aereBound().stateOf(p)).as("[E13-GUNOI-OCTETI] garbage never enters the allowance of state refusals").isZero();
  }

  // ------------------------------------------------------------------- 10.11 (8): the state refusals, apart from the garbage

  @Test
  public void e13_c03_frames_outside_every_window_consume_the_allowance_of_state_refusals_never_the_garbage_threshold() {
    final QbftController c = controller(true);
    final Conn p = new Conn();
    final EBlock far = AereE11Messages.block(H + 500, 1);
    long cost = 0;
    for (int i = 0; i < 7; i++) {
      cost += arrive(c, new Frame(QbftV1.COMMIT, msgs.commit(1, H + 500 + i, 0, far.getHash()), p));
    }
    assertThat(cost).as("outside every window: dropped undecoded").isZero();
    assertThat(c.aereBound().chargedOf(p)).as("[E13-STARE-APARTE-CTL] a state refusal is never garbage").isZero();
    assertThat(c.aereBound().stateOf(p)).isEqualTo(7);
    // over the allowance of 6: dropped before decoding for the rest of the interval
    arrive(c, new Frame(QbftV1.COMMIT, msgs.commit(1, H + 600, 0, far.getHash()), p));
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.PEER_STATE)).as("[E13-ALOCATIE-CTL] over its allowance the peer's frames are dropped before decoding").isEqualTo(1);
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.WINDOW)).as("the eighth frame was not judged at all").isEqualTo(7);
    clock.addAndGet(T);
    final EBlock b = AereE11Messages.block(H, 1);
    final Frame honest = new Frame(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash())), p);
    assertThat(arrive(c, honest)).as("[E13-ALOCATIE-CTL] after the interval the peer's messages are verified and counted").isEqualTo(1);
    assertThat(handled(QbftV1.PREPARE)).isEqualTo(1);
  }

  @Test
  public void e13_c04_a_node_that_judges_nothing_charges_its_state_refusals_to_nobody() {
    final QbftController c = controller(true);
    // the node is far behind (the builder's signal): everything it receives is outside its windows, and no peer is cut for it
    c.aereJudgesUnless(() -> false, () -> true);
    final Conn p = new Conn();
    final EBlock far = AereE11Messages.block(H + 500, 1);
    for (int i = 0; i < 40; i++) {
      arrive(c, new Frame(QbftV1.COMMIT, msgs.commit(1, H + 500 + i, 0, far.getHash()), p));
    }
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.WINDOW)).isEqualTo(40);
    assertThat(c.aereBound().stateOf(p)).as("[E13-NU-JUDECA-CTL] counted, charged to nobody").isZero();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.PEER_STATE)).as("[E13-NU-JUDECA-CTL] no honest peer is cut").isZero();
    // the node returns: its peers' messages are verified and counted at once
    c.aereJudgesUnless(() -> false, () -> false);
    final EBlock b = AereE11Messages.block(H, 1);
    assertThat(arrive(c, new Frame(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash())), p))).isEqualTo(1);
    assertThat(handled(QbftV1.PREPARE)).isEqualTo(1);
  }

  // ----------------------------------------------------- 10.11 (8): the first copy, the repetitions, the echo, the author

  @Test
  public void e13_c05_the_first_copy_of_each_peer_is_free_the_author_is_charged_once_and_a_repeating_peer_is_charged_duplicate() {
    final QbftController c = controller(true);
    final Conn p = new Conn();
    final Conn q = new Conn();
    final Conn r = new Conn();
    final EBlock b = AereE11Messages.block(H, 1);
    final Bytes prepare = AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash()));
    final Address a = AerePqIdentity.v3IdAt(H, 2).orElseThrow();
    assertThat(arrive(c, new Frame(QbftV1.PREPARE, prepare, p))).isEqualTo(1);
    assertThat(arrive(c, new Frame(QbftV1.PREPARE, prepare, q))).as("a copy of an admitted message costs no verification").isZero();
    assertThat(arrive(c, new Frame(QbftV1.PREPARE, prepare, r))).isZero();
    assertThat(c.aereBound().spentBy(a)).as("[E13-AUTOR-O-DATA-CTL] three peers brought it: its author is charged once").isEqualTo(1);
    assertThat(c.aereBound().chargedOf(p) + c.aereBound().chargedOf(q) + c.aereBound().chargedOf(r))
        .as("[E13-PRIMA-COPIE-CTL] the first copy of each peer is charged to nobody")
        .isZero();
    // P repeats it on the same connection: three within the margin, then charged, then dropped over the threshold of 4
    for (int i = 0; i < 3; i++) {
      arrive(c, new Frame(QbftV1.PREPARE, prepare, p));
    }
    assertThat(c.aereBound().chargedOf(p)).as("[E13-MARJA-CTL] within the margin nothing is charged").isZero();
    for (int i = 0; i < 5; i++) {
      arrive(c, new Frame(QbftV1.PREPARE, prepare, p));
    }
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.PEER_REPEAT)).as("[E13-DUPLICAT-CTL] beyond the margin the repetitions are charged to that peer").isEqualTo(5);
    assertThat(c.aereBound().chargedOf(p)).isEqualTo(5);
    assertThat(c.aereBound().spentBy(a)).as("[E13-DUPLICAT-CTL] never to the author (the control of 10.11 (8))").isEqualTo(1);
    arrive(c, new Frame(QbftV1.PREPARE, prepare, p));
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.PEER_GARBAGE)).isEqualTo(1);
    // A is not filtered: its next message, from an honest peer, is verified and counted
    final Bytes next = AereE11Messages.prepare(msgs.preparePayload(2, H, 1, b.getHash()));
    assertThat(arrive(c, new Frame(QbftV1.PREPARE, next, q))).as("[E13-DUPLICAT-CTL] A's new messages are verified and counted").isEqualTo(1);
    assertThat(handled(QbftV1.PREPARE)).isEqualTo(2);
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.AUTHOR_BUDGET)).isZero();
  }

  @Test
  public void e13_c06_the_echo_is_counted_in_its_allowance_and_the_peer_that_answers_it_is_not_cut() {
    final QbftController c = controller(true);
    final Conn p = new Conn();
    final EBlock b = AereE11Messages.block(H, 1);
    final Bytes[] commits = new Bytes[4];
    for (int i = 0; i < 4; i++) {
      commits[i] = msgs.commit(i, H, 0, b.getHash());
      arrive(c, new Frame(QbftV1.COMMIT, commits[i], p));
    }
    // the same four commits again, five times in one interval (the echo answers every asking author): (4 + 1) x 4 = 20 frames
    for (int round = 0; round < 5; round++) {
      for (int i = 0; i < 4; i++) {
        arrive(c, new Frame(QbftV1.COMMIT, commits[i], p));
      }
    }
    assertThat(c.aereBound().echoes()).as("[E13-ECOU-CTL] the echo is counted in its allowance").isEqualTo(20);
    assertThat(c.aereBound().chargedOf(p)).as("[E13-ECOU-CTL] never as repetitions").isZero();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.PEER_REPEAT)).isZero();
    final Bytes next = AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash()));
    assertThat(arrive(c, new Frame(QbftV1.PREPARE, next, p))).as("[E13-ECOU-CTL] the peer that answered the echo is not cut").isEqualTo(1);
  }

  @Test
  public void e13_c07_an_author_over_its_budget_is_dropped_before_verification_and_its_relayers_are_not_charged() {
    final QbftController c = controller(true);
    final Conn p = new Conn();
    final EBlock b = AereE11Messages.block(H, 1);
    final Address a = AerePqIdentity.v3IdAt(H, 1).orElseThrow();
    long cost = 0;
    for (int r = 0; r < 5; r++) {
      cost += arrive(c, new Frame(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(1, H, r, b.getHash())), p));
    }
    assertThat(cost).as("the precondition: five admissible messages of row 1, one verification each").isEqualTo(5);
    assertThat(c.aereBound().spentBy(a)).isEqualTo(5);
    assertThat(handled(QbftV1.PREPARE)).isEqualTo(5);
    // the budget of 5 is consumed: the sixth, the seventh... are dropped before verification, holding nothing under the index
    long after = 0;
    for (int r = 5; r < 30; r++) {
      after += arrive(c, new Frame(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(1, H, r, b.getHash())), p));
    }
    assertThat(after).as("[E13-BUGET-CTL] no verification under a consumed budget").isZero();
    assertThat(handled(QbftV1.PREPARE)).isEqualTo(5);
    assertThat(c.aereBound().droppedAuthor() + c.aereE11RefusedCount(AereRelayGate.Reason.PEER_STATE))
        .as("[E13-BUGET-CTL] every further frame was dropped, by the author's filter or by the peer's allowance")
        .isEqualTo(25);
    assertThat(c.aereBound().chargedOf(p)).as("[E13-AUTOR-NU-PEER-CTL] the peer that relays the author's flood is charged no garbage").isZero();
    // another author, through an honest peer, is verified and counted
    final Conn q = new Conn();
    assertThat(arrive(c, new Frame(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash())), q)))
        .as("[E13-BUGET-CTL] another author's messages are verified")
        .isEqualTo(1);
    // the next interval the author is heard again
    clock.addAndGet(T);
    assertThat(arrive(c, new Frame(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(1, H, 40, b.getHash())), q)))
        .as("[E13-BUGET-CTL] the next interval its messages are verified again")
        .isEqualTo(1);
  }

  @Test
  public void e13_c08_a_replayed_message_belongs_to_no_peer_and_charges_its_author_no_second_time() {
    final QbftController c = controller(true);
    final Conn p = new Conn();
    final EBlock next = AereE11Messages.block(H + 1, 1);
    final Address a = AerePqIdentity.v3IdAt(H + 1, 2).orElseThrow();
    // 2026-11-23: the exact bytes are kept, because the copy below must be THE SAME message; the Falcon-512 seal of a payload is
    // randomized, so signing it again makes ANOTHER message (another record of the charge), which a correct bound charges again
    final Bytes heldBytes = AereE11Messages.prepare(msgs.preparePayload(2, H + 1, 0, next.getHash()));
    final Frame held = new Frame(QbftV1.PREPARE, heldBytes, p);
    assertThat(arrive(c, held)).as("a message of the next height: verified once, held").isEqualTo(1);
    assertThat(c.aereBound().spentBy(a)).isEqualTo(1);
    final long frames = c.aereBound().framesOf(p);
    final long before = verifications.get();
    headNumber.set(H);
    c.handleNewBlockEvent(new QbftNewChainHead(header(H, Hash.hash(Bytes.of(4, 1)))));
    assertThat(verifications.get() - before).as("the replay verifies nothing again").isZero();
    verify(hm42, times(1)).handlePreparePayload(any());
    assertThat(c.aereBound().spentBy(a)).as("[E13-RELUARE] the author is charged once, at the arrival").isEqualTo(1);
    assertThat(c.aereBound().framesOf(p)).as("[E13-RELUARE] a replay is no frame of the peer").isEqualTo(frames);
    assertThat(c.aereBound().chargedOf(p) + c.aereBound().stateOf(p)).isZero();
    // 2026-11-22: the replay itself charges nothing by construction, so it cannot show whether the record of the charge outlived the
    // new head (the prune runs on it). A copy of the same message from another peer, after the new head, is what reads that record:
    // inside the window the author was already charged for it, so it is charged no second time (plantation e13-evidenta-taiata-devreme)
    // (measured 2026-11-23: the first form re-signed the payload here, the copy was another message and the bound charged it, 1 -> 2,
    // on the honest code: the fixture could not express the case it named)
    final Conn q = new Conn();
    arrive(c, new Frame(QbftV1.PREPARE, heldBytes, q));
    assertThat(c.aereBound().spentBy(a))
        .as("[E13-RELUARE] a copy from another peer after the new head charges the author no second time")
        .isEqualTo(1);
  }

  // ------------------------------------------------------------------------------- 10.11 (8): generation, brake, below H_e

  @Test
  public void e13_c09_a_change_of_verifier_generation_resets_the_counter_of_seal_refusals() {
    final QbftController c = controller(true);
    final Conn p = new Conn();
    final EBlock b = AereE11Messages.block(H, 1);
    for (int r = 0; r < 5; r++) {
      arrive(c, garbageCommit(p, 1, r, b));
    }
    arrive(c, garbageCommit(p, 1, 5, b));
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.PEER_GARBAGE)).as("the precondition: the peer is over the threshold").isEqualTo(1);
    // the verifier is installed again (an activation, a new registry): the generation moves
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, this::counted);
    AerePqFinality.installMemo(new AereVerificationMemo());
    final Frame honest = new Frame(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash())), p);
    assertThat(arrive(c, honest)).as("[E13-GENERATIE-CTL] the peers are not cut right after the activation").isEqualTo(1);
    assertThat(handled(QbftV1.PREPARE)).isEqualTo(1);
    // in the transition a seal that does not verify goes to the allowance of state refusals, not to the garbage threshold
    arrive(c, garbageCommit(p, 1, 6, b));
    assertThat(c.aereBound().chargedOf(p)).as("[E13-TRANZITIE-CTL] a failure in a generation in transition is not garbage").isZero();
    assertThat(c.aereBound().sealFailsInTransition()).isEqualTo(1);
  }

  @Test
  public void e13_c10_not_enforced_the_bound_counts_and_drops_nothing() {
    final QbftController c = controller(false);
    final Conn p = new Conn();
    final EBlock b = AereE11Messages.block(H, 1);
    long cost = 0;
    for (int r = 0; r < 12; r++) {
      cost += arrive(c, garbageCommit(p, 1, r, b));
    }
    assertThat(cost).as("[E13-FRANA-CTL] not enforced, every frame is judged").isEqualTo(12);
    assertThat(c.aereBound().chargedOf(p)).as("[E13-FRANA-CTL] and counted").isEqualTo(12);
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.PEER_GARBAGE)).isZero();
  }

  @Test
  public void e13_c11_below_he_the_bound_charges_nothing_and_cuts_nobody() {
    AerePqEcdsaFree.install(10_000L);
    final QbftController c = controller(true);
    final Conn p = new Conn();
    final EBlock old = AereE11Messages.block(10, 1);
    // frames of a past height outside every window (below H_e): dropped before decoding, counted, charged to nobody
    for (int i = 0; i < 40; i++) {
      arrive(c, new Frame(QbftV1.COMMIT, msgs.commit(1, 10 + i % 20, i, old.getHash()), p));
    }
    assertThat(c.aerePastDropped()).as("the precondition: every frame was dropped as a past height").isEqualTo(40);
    assertThat(c.aereBound().stateUnder(AereRelayGate.Reason.WINDOW)).isEqualTo(40);
    assertThat(c.aereBound().stateOf(p)).as("[E13-SUB-HE-CTL] below H_e the allowance of state refusals is not consumed").isZero();
    // round garbage below H_e: refused by this client's gate, and charged only if the derived common list names the reason
    for (int i = 0; i < 40; i++) {
      arrive(c, new Frame(QbftV1.COMMIT, msgs.commit(1, H, 2_000 + i, old.getHash()), p));
    }
    assertThat(c.aereRoundRefused()).isEqualTo(40);
    assertThat(c.aereBound().chargedOf(p))
        .as("[E13-SUB-HE-CTL] below H_e only a reason of the derived common list is charged")
        .isEqualTo(AerePeerBound.CHARGED_BELOW_HE.contains(AereRelayGate.Reason.ROUND) ? 40 : 0);
    assertThat(c.aereBound().statesHeld()).as("[E13-SUB-HE-CTL] no state (peer, message) below H_e").isZero();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.AUTHOR_BUDGET)).isZero();
  }

  @Test
  public void e13_c12_the_relay_deduplication_is_sized_at_the_relay_bound_per_author() {
    assertThat(QbftController.AERE_RELAY_PER_AUTHOR)
        .as("[E13-RELEU-MARIT] 2 claims x (3 x 1,025 rounds + 1,000 rounds) for the height in progress")
        .isEqualTo(8_150);
  }

  @Test
  public void e13_c13_the_state_of_a_connection_ends_with_it_and_a_reconnection_is_a_new_peer() {
    final QbftController c = controller(true);
    final EBlock b = AereE11Messages.block(H, 1);
    final Bytes prepare = AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash()));
    final Address a = AerePqIdentity.v3IdAt(H, 2).orElseThrow();
    long cost = 0;
    Conn p = new Conn();
    for (int reconnect = 0; reconnect < 30; reconnect++) {
      // the same admitted message, once per connection: a first copy each time, charged to nobody, never verified twice
      cost += arrive(c, new Frame(QbftV1.PREPARE, prepare, p));
      assertThat(c.aereBound().chargedOf(p)).isZero();
      p.gone = true;
      p = new Conn();
    }
    assertThat(cost).as("[E13-RECONECTARE-CTL] no message is verified twice").isEqualTo(1);
    assertThat(c.aereBound().spentBy(a)).as("[E13-RECONECTARE-CTL] its author is not charged again").isEqualTo(1);
    assertThat(c.aereBound().peersHeld()).as("[E13-STARE-PE-CONEXIUNE-CTL] the states do not grow with the connections seen").isLessThanOrEqualTo(2);
    assertThat(c.aereBound().connectionsGone()).isGreaterThanOrEqualTo(28);
  }

  // ---------------------------------------------------------------------------------------------------------- helpers

  private Frame garbageCommit(final Conn p, final int row, final int round, final EBlock b) {
    final Bytes outer = AereE11Messages.commitOuter(msgs.commitPayload(row, H, round, b.getHash()));
    return new Frame(QbftV1.COMMIT, AereE11Messages.garbageWire(QbftV1.COMMIT, outer), p);
  }

  /** How many times the engine of the height in progress received a message of this type. */
  private int handled(final int code) {
    final String name =
        switch (code) {
          case QbftV1.PROPOSAL -> "handleProposalPayload";
          case QbftV1.PREPARE -> "handlePreparePayload";
          case QbftV1.COMMIT -> "handleCommitPayload";
          default -> "handleRoundChangePayload";
        };
    return (int)
        Mockito.mockingDetails(hm41).getInvocations().stream().filter(i -> i.getMethod().getName().equals(name)).count();
  }

  private QbftController controller(final boolean enforce) {
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
    hm41 = mock(BaseQbftBlockHeightManager.class);
    hm42 = mock(BaseQbftBlockHeightManager.class);
    gossiper = mock(QbftGossiper.class);
    final QbftBlockHeader head = header(HEAD, Hash.ZERO);
    final QbftBlockHeightManagerFactory factoryOfManagers = mock(QbftBlockHeightManagerFactory.class);
    when(blockchain.getChainHeadHeader()).thenReturn(head);
    when(blockchain.getChainHeadBlockNumber()).thenAnswer(inv -> headNumber.get());
    when(factoryOfManagers.create(any())).thenReturn(hm41, hm42);
    when(hm41.getChainHeight()).thenReturn(H);
    when(hm41.getParentBlockHeader()).thenReturn(head);
    when(hm42.getChainHeight()).thenReturn(H + 1);
    when(finalState.getValidators()).thenAnswer(inv -> List.copyOf(validators));
    when(finalState.isLocalNodeValidator()).thenReturn(true);
    final QbftController c =
        new QbftController(
            blockchain,
            finalState,
            factoryOfManagers,
            gossiper,
            new MessageTracker(100),
            new AereFutureMessageBuffer(10, 1000, HEAD, (h, msg) -> {}),
            AereE11Messages.CODEC);
    c.aereUseBound(new AerePeerBound(new AerePeerBound.Limits(T, 4, 3, 6, 5, 64, 1_024, 1_024, enforce)));
    c.aereUseClock(clock::get);
    c.start();
    return c;
  }

  private long arrive(final QbftController c, final QbftMessage m) {
    final long before = verifications.get();
    final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
    when(e.getMessage()).thenReturn(m);
    c.handleMessageEvent(e);
    return verifications.get() - before;
  }

  private boolean counted(final long h, final int i, final Bytes msg, final Bytes sig) {
    verifications.incrementAndGet();
    return AerePqIdentity.v3KeyAt(h, i, "falcon-512")
        .map(k -> SealSchemes.FALCON_512.verifyRaw(k, msg.toArrayUnsafe(), sig.toArrayUnsafe()))
        .orElse(false);
  }

  private static QbftBlockHeader header(final long n, final Hash hash) {
    final QbftBlockHeader h = mock(QbftBlockHeader.class);
    when(h.getNumber()).thenReturn(n);
    when(h.getHash()).thenReturn(hash);
    return h;
  }
}
