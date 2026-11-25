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
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.util.Arrays;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE D-620 (2026-11-19), GHSA-qhrf-865g-38rh: upstream's future-message buffer was bounded by COUNT only (1,000 messages of
 * any size), so a peer filled the heap with large future-height messages; upstream bounds it by total bytes since 819f68c26655.
 * On 2800 QBFT does not use that buffer: AereFutureMessageBuffer (E04) bounds the PAYLOAD bytes per (author, envelope class) and
 * per pool, with no activation height. Nothing proved those byte bounds until this class (the review of 2026-11-04 measured them
 * once, by hand). What must hold, each with its negative: one author's large messages stop at BYTES_PER_AUTHOR well before
 * PER_AUTHOR messages; five authors' large messages stop at BYTES_TOTAL in the SELF pool; the same flood on upstream's generic
 * buffer as the base had it is held WHOLE (the vector expresses the attack). The plant (an internal planting tool) turns both
 * byte checks off at run time, and the first two probes must then be RED.
 */
public class AereQhrfBytesTest {

  private static final long HEAD = 10L;
  private static final int MIB = 1024 * 1024;

  @BeforeEach
  @AfterEach
  public void clean() {
    AerePqEcdsaFree.uninstall();
  }

  /** A frame of exactly {@code size} bytes, distinct by {@code salt} in its first bytes (the fingerprint differs). */
  private static QbftMessage raw(final int salt, final int size) {
    final byte[] b = new byte[size];
    Arrays.fill(b, (byte) 0x5a);
    b[0] = (byte) salt;
    b[1] = (byte) (salt >>> 8);
    b[2] = (byte) (salt >>> 16);
    final RawMessage m = new RawMessage(QbftV1.PREPARE, Bytes.wrap(b));
    return () -> m;
  }

  private static Address author(final int i) {
    return Address.fromHexString(String.format("0x%02x", 0xc0 + i));
  }

  @Test
  public void oneAuthorsLargeMessagesStopAtTheBytesPerAuthorLongBeforeThePlaces() {
    final AereFutureMessageBuffer buf = new AereFutureMessageBuffer(10, 1000, HEAD, (h, m) -> {});
    final int fit = (int) (AereFutureMessageBuffer.BYTES_PER_AUTHOR / MIB);
    assertThat(fit).as("the vector needs fewer frames than places").isLessThan(AereFutureMessageBuffer.PER_AUTHOR);
    for (int i = 0; i < fit; i++) {
      assertThat(buf.place(HEAD + 1, raw(i, MIB), author(0), AereEnvelopeClass.SELF, null))
          .as("frame %d of 1 MiB", i)
          .isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    }
    assertThat(buf.place(HEAD + 1, raw(fit, MIB), author(0), AereEnvelopeClass.SELF, null))
        .as("the frame past %d MiB of one author", fit)
        .isEqualTo(AereFutureMessageBuffer.Outcome.REFUSED_QUOTA);
    assertThat(buf.held(author(0), AereEnvelopeClass.SELF)).isEqualTo(fit);
  }

  @Test
  public void fiveAuthorsLargeMessagesStopAtTheBytesTotalOfThePool() {
    final AereFutureMessageBuffer buf = new AereFutureMessageBuffer(10, 1000, HEAD, (h, m) -> {});
    final int perAuthor = (int) (AereFutureMessageBuffer.BYTES_PER_AUTHOR / MIB);
    final int total = (int) (AereFutureMessageBuffer.BYTES_TOTAL / MIB);
    final int authors = total / perAuthor + 1;
    int held = 0;
    for (int a = 0; a < authors; a++) {
      for (int i = 0; i < perAuthor; i++) {
        if (buf.place(HEAD + 1, raw(a * 1000 + i, MIB), author(a), AereEnvelopeClass.SELF, null)
            == AereFutureMessageBuffer.Outcome.HELD) {
          held++;
        }
      }
    }
    assertThat((long) authors * perAuthor).as("the flood exceeds the pool").isGreaterThan(total);
    assertThat(held).as("MiB held in the SELF pool at one height").isEqualTo(total);
  }

  @Test
  public void theSameFloodOnUpstreamsCountOnlyBufferIsHeldWhole() {
    final FutureMessageBuffer<QbftMessage> up = new FutureMessageBuffer<>(10, 1000, HEAD);
    final int frames = (int) (AereFutureMessageBuffer.BYTES_TOTAL / MIB) + 16;
    for (int i = 0; i < frames; i++) {
      up.addMessage(HEAD + 1, raw(5000 + i, MIB));
    }
    assertThat(up.retrieveMessagesForHeight(HEAD + 1))
        .as("upstream as the base had it bounds the count only: %d MiB held", frames)
        .hasSize(frames);
  }
}
