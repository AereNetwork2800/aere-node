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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), package E13 (written 2026-11-22; AIP-22 draft 33, 10.8 "A per-peer rate bound", 10.11 (8)): the bound itself,
 * apart from the controller. Each proof reads its verdict from the counters of the bound, with small limits so the figures are
 * visible: interval 10 s, garbage 4, margin of repetitions 3, allowance of state refusals 6, author budget 5.
 */
public class AereE13PeerBoundTest {

  private static final long T = AerePeerBound.INTERVAL_MILLIS;
  private static final long GEN = 7L;
  private static final long HE = 1_000L;

  private static final class Conn implements AerePeerBound.Liveness {
    private boolean gone;

    @Override
    public boolean aereGone() {
      return gone;
    }
  }

  private static AerePeerBound.Limits small(final boolean enforce) {
    return new AerePeerBound.Limits(T, 4, 3, 6, 5, 8, 16, 16, enforce);
  }

  private static AerePeerBound bound() {
    return new AerePeerBound(small(true));
  }

  private static Hash bytes(final int i) {
    return Hash.hash(Bytes.ofUnsignedInt(i));
  }

  private static Address author(final int i) {
    return Address.fromHexString(String.format("0x%040x", i));
  }

  @Test
  public void e13_b01_a_peer_over_its_garbage_threshold_is_dropped_before_any_lookup_for_the_rest_of_the_interval() {
    final AerePeerBound b = bound();
    final Conn p = new Conn();
    final Conn honest = new Conn();
    for (int i = 0; i < 4; i++) {
      assertThat(b.arrive(p, 100 + i, GEN)).as("[E13-PRAG] frame %d is judged: the peer is not over the threshold yet", i).isEqualTo(AerePeerBound.Arrival.PASS);
      assertThat(b.garbage(p, AereRelayGate.Reason.GRAMMAR, true, 100 + i)).isTrue();
    }
    assertThat(b.arrive(p, 200, GEN)).as("[E13-PRAG] at the threshold the peer is still judged").isEqualTo(AerePeerBound.Arrival.PASS);
    b.garbage(p, AereRelayGate.Reason.OTHER, true, 200);
    assertThat(b.chargedOf(p)).isEqualTo(5);
    for (int i = 0; i < 50; i++) {
      assertThat(b.arrive(p, 300 + i, GEN)).as("[E13-PRAG] once over the threshold every frame is dropped before any lookup").isEqualTo(AerePeerBound.Arrival.DROP_GARBAGE);
    }
    assertThat(b.droppedGarbage()).isEqualTo(50);
    assertThat(b.droppedOf(p)).isEqualTo(50);
    assertThat(b.arrive(honest, 400, GEN)).as("[E13-PRAG] another peer is not touched").isEqualTo(AerePeerBound.Arrival.PASS);
    assertThat(b.arrive(p, T + 1, GEN)).as("[E13-PRAG] the next interval starts clean: a rate bound, not a ban").isEqualTo(AerePeerBound.Arrival.PASS);
    assertThat(b.chargedOf(p)).isZero();
    assertThat(b.garbageUnder(AereRelayGate.Reason.GRAMMAR)).isEqualTo(4);
    assertThat(b.garbageUnder(AereRelayGate.Reason.OTHER)).isEqualTo(1);
  }

  @Test
  public void e13_b02_below_he_a_byte_refusal_outside_the_common_list_is_charged_to_nobody() {
    final AerePeerBound b = bound();
    final Conn p = new Conn();
    for (final AereRelayGate.Reason reason : AereRelayGate.Reason.values()) {
      if (AerePeerBound.CHARGED_BELOW_HE.contains(reason)) {
        continue;
      }
      for (int i = 0; i < 20; i++) {
        b.arrive(p, 100, GEN);
        assertThat(b.garbage(p, reason, false, 100)).as("[E13-SUB-HE] %s below H_e is not in the common list", reason).isFalse();
      }
    }
    assertThat(b.chargedOf(p)).as("[E13-SUB-HE] nothing charged").isZero();
    assertThat(b.arrive(p, 200, GEN)).as("[E13-SUB-HE] the peer is not cut").isEqualTo(AerePeerBound.Arrival.PASS);
    assertThat(b.droppedGarbage()).isZero();
  }

  @Test
  public void e13_b03_state_refusals_have_an_allowance_of_their_own_and_never_enter_the_garbage_threshold() {
    final AerePeerBound b = bound();
    final Conn p = new Conn();
    for (int i = 0; i < 6; i++) {
      b.arrive(p, 100, GEN);
      assertThat(b.stateRefusal(p, AereRelayGate.Reason.WINDOW, true, true, 100)).isTrue();
    }
    assertThat(b.chargedOf(p)).as("[E13-STARE-APARTE] a state refusal is never garbage").isZero();
    assertThat(b.arrive(p, 150, GEN)).as("[E13-ALOCATIE] at the allowance the peer is still judged").isEqualTo(AerePeerBound.Arrival.PASS);
    b.stateRefusal(p, AereRelayGate.Reason.BOUND_N, true, true, 150);
    assertThat(b.arrive(p, 160, GEN)).as("[E13-ALOCATIE] over the allowance the frames are dropped before decoding").isEqualTo(AerePeerBound.Arrival.DROP_STATE);
    assertThat(b.droppedState()).isEqualTo(1);
    assertThat(b.arrive(p, T + 5, GEN)).as("[E13-ALOCATIE] only for the rest of the interval").isEqualTo(AerePeerBound.Arrival.PASS);
    assertThat(b.stateUnder(AereRelayGate.Reason.WINDOW)).isEqualTo(6);
    assertThat(b.stateUnder(AereRelayGate.Reason.BOUND_N)).isEqualTo(1);
  }

  @Test
  public void e13_b04_state_refusals_are_charged_to_nobody_below_he_and_while_the_node_judges_nothing() {
    final AerePeerBound b = bound();
    final Conn behind = new Conn();
    final Conn below = new Conn();
    for (int i = 0; i < 500; i++) {
      b.arrive(behind, 100, GEN);
      assertThat(b.stateRefusal(behind, AereRelayGate.Reason.WINDOW, true, false, 100)).isFalse();
      b.arrive(below, 100, GEN);
      assertThat(b.stateRefusal(below, AereRelayGate.Reason.WINDOW, false, true, 100)).isFalse();
    }
    assertThat(b.stateOf(behind)).as("[E13-NU-JUDECA] a node that judges nothing charges nobody").isZero();
    assertThat(b.stateOf(below)).as("[E13-SUB-HE] below H_e the allowance is not consumed").isZero();
    assertThat(b.arrive(behind, 200, GEN)).isEqualTo(AerePeerBound.Arrival.PASS);
    assertThat(b.arrive(below, 200, GEN)).isEqualTo(AerePeerBound.Arrival.PASS);
    assertThat(b.stateUnder(AereRelayGate.Reason.WINDOW)).as("counted under its name all the same").isEqualTo(1_000);
    assertThat(b.chargedToNobody()).isEqualTo(1_000);
  }

  @Test
  public void e13_b05_false_seals_are_charged_and_the_counter_is_reset_at_a_change_of_generation() {
    final AerePeerBound b = bound();
    final Conn p = new Conn();
    for (int i = 0; i < 5; i++) {
      b.arrive(p, 100, GEN);
      b.falseSeal(p, false, 100);
    }
    assertThat(b.sealFailsCharged()).isEqualTo(5);
    assertThat(b.arrive(p, 110, GEN)).as("[E13-SIGILIU] a peer with false seals is refused before any verification once over the threshold").isEqualTo(AerePeerBound.Arrival.DROP_GARBAGE);
    // the verifier generation moves (an activation, a new epoch): the counter of seal refusals is reset at once
    assertThat(b.arrive(p, 120, GEN + 1)).as("[E13-GENERATIE] the peers are not cut right after the activation").isEqualTo(AerePeerBound.Arrival.PASS);
    assertThat(b.chargedOf(p)).isZero();
    // in the transition (this interval and the next) a failure goes to the allowance of state refusals
    b.falseSeal(p, false, 130);
    b.falseSeal(p, false, T + 130);
    assertThat(b.chargedOf(p)).as("[E13-TRANZITIE] a failure of a generation in transition is not garbage").isZero();
    assertThat(b.sealFailsInTransition()).isEqualTo(2);
    assertThat(b.stateOf(p)).isEqualTo(1);
    // two intervals later the generation is settled: charged again
    b.arrive(p, 2 * T + 1, GEN + 1);
    b.falseSeal(p, false, 2 * T + 1);
    assertThat(b.chargedOf(p)).as("[E13-SIGILIU] after the transition a false seal is charged again").isEqualTo(1);
  }

  @Test
  public void e13_b06_while_the_registry_is_pending_nothing_is_charged() {
    final AerePeerBound b = bound();
    final Conn p = new Conn();
    for (int i = 0; i < 100; i++) {
      b.arrive(p, 100, GEN);
      b.falseSeal(p, true, 100);
    }
    assertThat(b.chargedOf(p)).as("[E13-PENDING] nothing verified, nothing charged").isZero();
    assertThat(b.stateOf(p)).isZero();
    assertThat(b.arrive(p, 200, GEN)).isEqualTo(AerePeerBound.Arrival.PASS);
  }

  @Test
  public void e13_b07_the_first_copy_of_each_peer_is_charged_to_nobody_and_a_repetition_on_one_connection_is() {
    final AerePeerBound b = bound();
    final Conn p = new Conn();
    final Conn q = new Conn();
    final Hash m = bytes(1);
    assertThat(b.copy(p, m, HE, true, false, 0, 100)).as("[E13-PRIMA-COPIE] the first copy of P").isEqualTo(AerePeerBound.Copy.FIRST);
    assertThat(b.copy(q, m, HE, true, false, 0, 100)).as("[E13-PRIMA-COPIE] the first copy of Q").isEqualTo(AerePeerBound.Copy.FIRST);
    for (int i = 0; i < 3; i++) {
      assertThat(b.copy(p, m, HE, true, false, 0, 100)).as("[E13-MARJA] repetition %d is within the margin", i).isEqualTo(AerePeerBound.Copy.REPEAT);
    }
    assertThat(b.chargedOf(p)).isZero();
    for (int i = 0; i < 5; i++) {
      assertThat(b.copy(p, m, HE, true, false, 0, 100)).as("[E13-DUPLICAT] beyond the margin a repetition is charged to the peer").isEqualTo(AerePeerBound.Copy.CHARGED);
    }
    assertThat(b.chargedOf(p)).isEqualTo(5);
    assertThat(b.chargedOf(q)).as("[E13-DUPLICAT] the other peer is charged nothing").isZero();
    assertThat(b.garbageUnder(AereRelayGate.Reason.DUPLICATE)).isEqualTo(5);
    assertThat(b.arrive(p, 110, GEN)).isEqualTo(AerePeerBound.Arrival.DROP_GARBAGE);
    assertThat(b.arrive(q, 110, GEN)).isEqualTo(AerePeerBound.Arrival.PASS);
  }

  @Test
  public void e13_b08_the_echo_is_counted_in_its_allowance_never_as_a_repetition() {
    final AerePeerBound b = bound();
    final Conn p = new Conn();
    // the proof of a decided height: 4 commits and the child proposal, asked by 4 authors in one interval: (4 + 1) x 4 = 20
    final int allowance = (4 + 1) * 4;
    for (int i = 0; i < 5; i++) {
      assertThat(b.copy(p, bytes(i), HE, true, true, allowance, 100)).isEqualTo(AerePeerBound.Copy.FIRST);
    }
    for (int round = 0; round < 4; round++) {
      for (int i = 0; i < 5; i++) {
        assertThat(b.copy(p, bytes(i), HE, true, true, allowance, 200 + round))
            .as("[E13-ECOU] the echo of request %d is not a repetition", round)
            .isEqualTo(AerePeerBound.Copy.ECHO);
      }
    }
    assertThat(b.echoes()).isEqualTo(20);
    assertThat(b.chargedOf(p)).isZero();
    // beyond the allowance the same bytes fall in the margin of repetitions, then are charged: never an unbounded exemption
    for (int i = 0; i < 3; i++) {
      assertThat(b.copy(p, bytes(0), HE, true, true, allowance, 300)).isEqualTo(AerePeerBound.Copy.REPEAT);
    }
    assertThat(b.copy(p, bytes(0), HE, true, true, allowance, 300)).as("[E13-ECOU-MARGINIT] beyond allowance and margin it is charged").isEqualTo(AerePeerBound.Copy.CHARGED);
    // a Prepare repeated is no echo: it never touches the echo allowance
    final Conn q = new Conn();
    b.copy(q, bytes(9), HE, true, false, allowance, 100);
    assertThat(b.copy(q, bytes(9), HE, true, false, allowance, 100)).isEqualTo(AerePeerBound.Copy.REPEAT);
  }

  @Test
  public void e13_b09_below_he_no_repetition_is_charged_and_no_state_is_kept() {
    final AerePeerBound b = bound();
    final Conn p = new Conn();
    for (int i = 0; i < 1_000; i++) {
      assertThat(b.copy(p, bytes(1), HE - 1, false, false, 0, 100)).isEqualTo(AerePeerBound.Copy.FIRST);
    }
    assertThat(b.statesHeld()).as("[E13-SUB-HE] no state (peer, message) below H_e").isZero();
    assertThat(b.repeatsCharged()).isZero();
  }

  @Test
  public void e13_b10_the_state_of_a_connection_ends_with_the_connection() {
    final AerePeerBound b = bound();
    final Address a = author(1);
    Conn p = new Conn();
    for (int reconnect = 0; reconnect < 40; reconnect++) {
      for (int i = 0; i < 3; i++) {
        // A's admitted messages, brought once more on every new connection: first copies again, A not charged again
        final boolean charged = b.admitted(p, bytes(i), HE, a, true, 100);
        assertThat(charged).as("[E13-RECONECTARE] A is charged once per message, at the first admission").isEqualTo(reconnect == 0);
        assertThat(b.copy(p, bytes(i), HE, true, false, 0, 100)).as("the same connection repeats it: a repetition").isEqualTo(AerePeerBound.Copy.REPEAT);
      }
      p.gone = true;
      p = new Conn();
      b.arrive(p, 100, GEN);
      assertThat(b.peersHeld()).as("[E13-STARE-PE-CONEXIUNE] the states do not grow with the node keys seen").isEqualTo(1);
    }
    assertThat(b.spentBy(a)).isEqualTo(3);
    assertThat(b.authorCharges()).isEqualTo(3);
    assertThat(b.connectionsGone()).isEqualTo(40);
    assertThat(b.statesHeld()).isZero();
  }

  @Test
  public void e13_b11_an_author_is_charged_once_per_message_however_many_peers_bring_it_and_its_budget_drops_frames_under_its_index() {
    final AerePeerBound b = bound();
    final Address a = author(1);
    final Address honest = author(2);
    final Conn[] peers = {new Conn(), new Conn(), new Conn()};
    for (int i = 0; i < 4; i++) {
      for (final Conn p : peers) {
        b.admitted(p, bytes(i), HE, a, true, 100);
      }
    }
    assertThat(b.spentBy(a)).as("[E13-AUTOR-O-DATA] four messages, three peers each: four charges").isEqualTo(4);
    assertThat(b.authorExhausted(a, 100)).as("[E13-BUGET] under the budget its frames are verified").isFalse();
    b.admitted(peers[0], bytes(4), HE, a, true, 100);
    assertThat(b.authorExhausted(a, 100)).as("[E13-BUGET] the budget consumed: frames that name its index are dropped before verification").isTrue();
    assertThat(b.authorExhausted(honest, 100)).as("[E13-BUGET] another author is not touched").isFalse();
    assertThat(b.droppedAuthor()).isEqualTo(1);
    for (final Conn p : peers) {
      assertThat(b.chargedOf(p)).as("[E13-AUTOR-NU-PEER] the peers that relay it are charged nothing").isZero();
      assertThat(b.arrive(p, 150, GEN)).isEqualTo(AerePeerBound.Arrival.PASS);
    }
    assertThat(b.authorExhausted(a, T + 1)).as("[E13-BUGET] the next interval the author is heard again").isFalse();
  }

  @Test
  public void e13_b12_below_he_no_author_is_charged_and_no_index_is_filtered() {
    final AerePeerBound b = bound();
    final Address a = author(1);
    final Conn p = new Conn();
    for (int i = 0; i < 500; i++) {
      assertThat(b.admitted(p, bytes(i), HE - 1, a, false, 100)).isFalse();
    }
    assertThat(b.spentBy(a)).as("[E13-SUB-HE] the variants others make of A's messages consume nothing of A").isZero();
    assertThat(b.authorExhausted(a, 100)).as("[E13-SUB-HE] no filter on the index").isFalse();
    assertThat(b.statesHeld()).isZero();
  }

  @Test
  public void e13_b13_the_charge_record_is_per_author_another_authors_flood_evicts_nothing_of_it() {
    final AerePeerBound b = new AerePeerBound(new AerePeerBound.Limits(T, 4, 3, 6, 1_000_000, 8, 16, 16, true));
    final Address a = author(1);
    final Address flooder = author(2);
    final Conn p = new Conn();
    assertThat(b.admitted(p, bytes(1), HE, a, true, 100)).isTrue();
    for (int i = 100; i < 600; i++) {
      b.admitted(p, bytes(i), HE, flooder, true, 100);
    }
    assertThat(b.chargedHeldBy(flooder)).as("the flooder evicts only its own entries").isEqualTo(16);
    assertThat(b.chargedHeldBy(a)).isEqualTo(1);
    // A's message again, from a new peer on a new connection, after the flood: not charged again
    assertThat(b.admitted(new Conn(), bytes(1), HE, a, true, 200)).as("[E13-EVIDENTA-PE-AUTOR] A is charged at most once per message, after the flood too").isFalse();
    assertThat(b.spentBy(a)).isEqualTo(1);
  }

  @Test
  public void e13_b14_the_prune_follows_the_windows_and_touches_nothing_inside_them() {
    final AerePeerBound b = bound();
    final Address a = author(1);
    final Conn p = new Conn();
    b.admitted(p, bytes(1), HE, a, true, 100);
    b.admitted(p, bytes(2), HE + 300, a, true, 100);
    assertThat(b.statesHeld()).isEqualTo(2);
    b.prune(HE + 1);
    assertThat(b.statesHeld()).as("the state of a height that left every window leaves").isEqualTo(1);
    assertThat(b.chargedHeldBy(a)).isEqualTo(1);
    assertThat(b.copy(p, bytes(2), HE + 300, true, false, 0, 200)).as("[E13-FERESTRE] an entry still in a window is kept").isEqualTo(AerePeerBound.Copy.REPEAT);
    assertThat(b.admitted(p, bytes(2), HE + 300, a, true, 200)).isFalse();
  }

  @Test
  public void e13_b15_not_enforced_it_counts_everything_and_drops_nothing() {
    final AerePeerBound b = new AerePeerBound(small(false));
    final Conn p = new Conn();
    final Address a = author(1);
    for (int i = 0; i < 100; i++) {
      assertThat(b.arrive(p, 100, GEN)).isEqualTo(AerePeerBound.Arrival.PASS);
      b.garbage(p, AereRelayGate.Reason.GRAMMAR, true, 100);
      b.stateRefusal(p, AereRelayGate.Reason.WINDOW, true, true, 100);
      b.admitted(p, bytes(i), HE, a, true, 100);
    }
    assertThat(b.chargedOf(p)).as("[E13-FRANA] counted").isEqualTo(100);
    assertThat(b.stateOf(p)).isEqualTo(100);
    assertThat(b.spentBy(a)).isEqualTo(100);
    assertThat(b.authorExhausted(a, 100)).as("[E13-FRANA] and nothing dropped").isFalse();
    assertThat(b.droppedGarbage() + b.droppedState() + b.droppedAuthor()).isZero();
    assertThat(b.summary()).contains("[NOT ENFORCED]");
  }

  @Test
  public void e13_b16_the_connections_that_hold_a_state_are_bounded() {
    final AerePeerBound b = bound();
    final Conn first = new Conn();
    b.arrive(first, 1, GEN);
    for (int i = 0; i < 30; i++) {
      b.arrive(new Conn(), 10 + i, GEN);
      assertThat(b.peersHeld()).as("[E13-PEERI-MARGINITI] at most the bound of connections").isLessThanOrEqualTo(8);
    }
    assertThat(b.framesOf(first)).as("the idlest connection was the one that left").isZero();
  }

  @Test
  public void e13_b17_a_size_that_is_not_a_positive_number_refuses_the_start() {
    final String name = AerePeerBound.Limits.PROPERTY + "garbage";
    final String before = System.getProperty(name);
    try {
      System.setProperty(name, "0");
      assertThatThrownBy(AerePeerBound.Limits::fromSystem).isInstanceOf(IllegalStateException.class).hasMessageContaining("AERE-PQC-E13-01");
      System.setProperty(name, "many");
      assertThatThrownBy(AerePeerBound.Limits::fromSystem).isInstanceOf(IllegalStateException.class).hasMessageContaining("AERE-PQC-E13-01");
      System.setProperty(name, "128");
      assertThat(AerePeerBound.Limits.fromSystem().garbage()).isEqualTo(128);
    } finally {
      if (before == null) {
        System.clearProperty(name);
      } else {
        System.setProperty(name, before);
      }
    }
    assertThat(AerePeerBound.Limits.fromSystem()).isEqualTo(AerePeerBound.Limits.defaults());
  }
}
