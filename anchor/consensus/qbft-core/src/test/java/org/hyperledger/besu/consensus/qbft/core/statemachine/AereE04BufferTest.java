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

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.statemachine.FutureMessageBuffer;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), E04 (2026-11-04): the QBFT future buffer of AIP-22 10.6 entry 9, its variants place (entry 13 (d)) and the
 * separation at H_e of the note dated 2026-11-02 (F1, traces cs-s-aq-impartit and cs-s-aq-bazin), proofs of 10.11 (3) "the Besu
 * future buffer" and (11) "a refusal by a quota". The rule is driven with exact classes and sizes ({@code place}); the class
 * function itself is proved on real messages in {@code AereE04EnvelopeClassTest}. Every vector expresses its attack: two actors,
 * and the order that makes the defect visible (A BEFORE B's flood for upstream's eviction of the oldest).
 */
public class AereE04BufferTest {

  // the control "bufferul amontelui (numai total)": a planting turns this to true at run time, and the vector of B1 then runs on
  // upstream's FutureMessageBuffer (total only, the oldest message evicted when one height is held), where it must be RED
  private static final boolean AERE_E04_UPSTREAM_BUFFER = Boolean.parseBoolean("false");

  private static final long HEAD = 10L;
  private static final Address A = Address.fromHexString("0xa0");
  private static final Address B = Address.fromHexString("0xb0");
  private static final int SELF = AereEnvelopeClass.SELF;
  private static final int FOREIGN = AereEnvelopeClass.FOREIGN;

  @BeforeEach
  @AfterEach
  public void clean() {
    AerePqEcdsaFree.uninstall();
  }

  private static QbftMessage raw(final int code, final int salt, final int size) {
    final byte[] b = new byte[size];
    for (int i = 0; i < size; i++) {
      b[i] = (byte) (salt * 31 + i * 7 + (salt >>> 8));
    }
    b[0] = (byte) salt;
    b[1] = (byte) (salt >>> 8);
    b[2] = (byte) (salt >>> 16);
    final RawMessage m = new RawMessage(code, Bytes.wrap(b));
    return () -> m;
  }

  private static AereFutureMessageBuffer buffer(final long limit) {
    return new AereFutureMessageBuffer(10, limit, HEAD, (h, m) -> {});
  }

  private static boolean holds(final List<QbftMessage> out, final QbftMessage m) {
    return out.stream().anyMatch(x -> x.getData().getData().equals(m.getData().getData()));
  }

  // ------------------------------------------------------------------------------------------ B1

  /** A's message at head + 1 arrives BEFORE B's 1,000 at the same height, no other height in the buffer. */
  @Test
  public void aMessageOfABeforeTheThousandOfBStaysHeld() {
    final QbftMessage ofA = raw(QbftV1.COMMIT, 1, 120);
    final List<QbftMessage> out;
    if (AERE_E04_UPSTREAM_BUFFER) {
      final FutureMessageBuffer<QbftMessage> up = new FutureMessageBuffer<>(10, 1000, HEAD);
      up.addMessage(HEAD + 1, ofA);
      for (int i = 0; i < 1000; i++) {
        up.addMessage(HEAD + 1, raw(QbftV1.PREPARE, 1000 + i, 120));
      }
      out = up.retrieveMessagesForHeight(HEAD + 1);
    } else {
      final AereFutureMessageBuffer buf = buffer(1000);
      assertThat(buf.place(HEAD + 1, ofA, A, SELF, null)).isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
      for (int i = 0; i < 1000; i++) {
        buf.place(HEAD + 1, raw(QbftV1.PREPARE, 1000 + i, 120), B, SELF, null);
      }
      assertThat(buf.held(B, SELF)).as("B holds its own places only").isEqualTo(AereFutureMessageBuffer.PER_AUTHOR);
      out = buf.retrieveMessagesForHeight(HEAD + 1);
    }
    assertThat(holds(out, ofA)).as("A's message at head + 1 is replayed").isTrue();
  }

  // ------------------------------------------------------------------------------------------ B2

  /** B's 1,000 first, then A's: the per-author places leave room for A. */
  @Test
  public void aMessageOfAAfterTheThousandOfBIsHeld() {
    final AereFutureMessageBuffer buf = buffer(1000);
    for (int i = 0; i < 1000; i++) {
      buf.place(HEAD + 1, raw(QbftV1.PREPARE, 2000 + i, 120), B, SELF, null);
    }
    final QbftMessage ofA = raw(QbftV1.COMMIT, 2, 120);
    assertThat(buf.place(HEAD + 1, ofA, A, SELF, null)).isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    assertThat(holds(buf.retrieveMessagesForHeight(HEAD + 1), ofA)).isTrue();
  }

  // ------------------------------------------------------------------------------------------ B3

  /** 64 FOREIGN copies attributed to A (A's public commit seal in other envelopes) fill A's FOREIGN places only. */
  @Test
  public void foreignCopiesOfAFillOnlyItsForeignPlaces() {
    final AereFutureMessageBuffer buf = buffer(1000);
    for (int i = 0; i < AereFutureMessageBuffer.PER_AUTHOR; i++) {
      assertThat(buf.place(HEAD + 1 + (i % 9), raw(QbftV1.COMMIT, 3000 + i, 200), A, FOREIGN, null))
          .isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    }
    assertThat(buf.place(HEAD + 1, raw(QbftV1.COMMIT, 3999, 200), A, FOREIGN, null))
        .as("the 65th FOREIGN copy has no place")
        .isEqualTo(AereFutureMessageBuffer.Outcome.REFUSED_QUOTA);
    final QbftMessage own = raw(QbftV1.COMMIT, 4, 200);
    assertThat(buf.place(HEAD + 1, own, A, SELF, null))
        .as("A's own Commit takes its SELF place")
        .isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    assertThat(holds(buf.retrieveMessagesForHeight(HEAD + 1), own)).isTrue();
  }

  // ------------------------------------------------------------------------------------------ B4

  /** FOREIGN copies attributed to many authors fill the FOREIGN pool, never the SELF one. */
  @Test
  public void foreignCopiesOfManyAuthorsDoNotFillTheSelfPool() {
    final AereFutureMessageBuffer buf = buffer(20);
    for (int i = 0; i < 60; i++) {
      buf.place(HEAD + 1, raw(QbftV1.COMMIT, 5000 + i, 100), Address.fromHexString("0x" + Integer.toHexString(0x100 + i)), FOREIGN, null);
    }
    assertThat(buf.held(null, FOREIGN)).as("the FOREIGN pool is half the limit").isEqualTo(10);
    for (int i = 0; i < 5; i++) {
      assertThat(buf.place(HEAD + 1, raw(QbftV1.COMMIT, 6000 + i, 100), Address.fromHexString("0x" + Integer.toHexString(0xa00 + i)), SELF, null))
          .as("honest SELF Commit %s", i)
          .isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    }
  }

  // ------------------------------------------------------------------------------------------ B5 (F1)

  /** Trace cs-s-aq-impartit: forged SELF messages of H_e - 1 in A's name fill A's places; A's honest Commit of H_e is held. */
  @Test
  public void heHasItsOwnPlacesForgeriesBelowItDoNotTakeThem() {
    AerePqEcdsaFree.install(HEAD + 5);
    final AereFutureMessageBuffer buf = buffer(1000);
    for (int i = 0; i < AereFutureMessageBuffer.PER_AUTHOR; i++) {
      buf.place(HEAD + 4, raw(QbftV1.PREPARE, 7000 + i, 100), A, SELF, null);
    }
    assertThat(buf.place(HEAD + 4, raw(QbftV1.PREPARE, 7999, 100), A, SELF, null))
        .as("precondition: A's places below H_e are full")
        .isEqualTo(AereFutureMessageBuffer.Outcome.REFUSED_QUOTA);
    final QbftMessage honest = raw(QbftV1.COMMIT, 8, 100);
    assertThat(buf.place(HEAD + 5, honest, A, SELF, null)).isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
  }

  /** Trace cs-s-aq-bazin: forged SELF messages of H_e - 1 fill the SELF pool; the honest Commits of H_e are all held. */
  @Test
  public void heHasItsOwnPoolForgeriesBelowItDoNotEvictIt() {
    AerePqEcdsaFree.install(HEAD + 5);
    final AereFutureMessageBuffer buf = buffer(20);
    for (int i = 0; i < 20; i++) {
      buf.place(HEAD + 4, raw(QbftV1.PREPARE, 9000 + i, 100), B, SELF, null);
    }
    for (int i = 0; i < 4; i++) {
      assertThat(buf.place(HEAD + 5, raw(QbftV1.COMMIT, 9500 + i, 100), Address.fromHexString("0x" + Integer.toHexString(0xc00 + i)), SELF, null))
          .as("honest Commit %s of H_e", i)
          .isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    }
    assertThat(buf.retrieveMessagesForHeight(HEAD + 4)).hasSize(20);
  }

  // ------------------------------------------------------------------------------------------ B6 (13 (d))

  /** Variants of A's envelope-signed Proposal (other lists or block under the same signed part) never take A's places. */
  @Test
  public void variantsOfASignedPayloadTakeTheirOwnPlaceNotTheAuthors() {
    final AereFutureMessageBuffer buf = buffer(1000);
    final Hash k = Hash.hash(Bytes.of(1, 2, 3));
    assertThat(buf.place(HEAD + 1, raw(QbftV1.PROPOSAL, 10000, 300), A, SELF, k)).isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    for (int i = 1; i <= AereFutureMessageBuffer.PER_AUTHOR; i++) {
      buf.place(HEAD + 1, raw(QbftV1.PROPOSAL, 10000 + i, 300), A, SELF, k);
    }
    assertThat(buf.variantsHeld()).as("at most two variants per signed part").isEqualTo(AereFutureMessageBuffer.VARIANTS_PER_PAYLOAD);
    for (int i = 0; i < AereFutureMessageBuffer.PER_AUTHOR - 1; i++) {
      assertThat(buf.place(HEAD + 1 + (i % 9), raw(QbftV1.PREPARE, 11000 + i, 100), A, SELF, null))
          .as("A's later message %s", i)
          .isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    }
  }

  // ------------------------------------------------------------------------------------------ B7 (10.11 (11))

  /** A message refused by a quota is held when the same bytes come again once room frees. */
  @Test
  public void aQuotaRefusalIsNotFinal() {
    final AereFutureMessageBuffer buf = buffer(20);
    for (int i = 0; i < 20; i++) {
      buf.place(HEAD + 1, raw(QbftV1.PREPARE, 12000 + i, 100), Address.fromHexString("0x" + Integer.toHexString(0xd00 + (i % 2))), SELF, null);
    }
    final QbftMessage ofA = raw(QbftV1.COMMIT, 12999, 100);
    assertThat(buf.place(HEAD + 2, ofA, A, SELF, null))
        .as("the total is full and A's message is at the farthest height")
        .isEqualTo(AereFutureMessageBuffer.Outcome.REFUSED_QUOTA);
    assertThat(buf.refusedByQuota()).isEqualTo(1);
    assertThat(buf.retrieveMessagesForHeight(HEAD + 1)).hasSize(20);
    assertThat(buf.place(HEAD + 2, ofA, A, SELF, null)).isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    assertThat(holds(buf.retrieveMessagesForHeight(HEAD + 2), ofA)).isTrue();
  }
}
