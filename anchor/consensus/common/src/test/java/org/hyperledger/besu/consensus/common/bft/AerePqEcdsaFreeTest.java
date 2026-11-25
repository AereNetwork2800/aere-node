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
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree.MessageKind;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE AIP-22 stage E, draft 10.2, package E06 (written 2026-11-01): H_e and the run-time rule AERE-PQC-E-04 in the
 * Besu-derived client.
 *
 * <ul>
 *   <li>H_e is read from {@code aere.pq.ecdsaFreeBlock} ALONE, so the anchor brake does not drop it (10.2 (i)); a
 *       malformed value refuses (E-01), never disarms;
 *   <li>E-04 ({@link AerePqEcdsaFree#withholdUnsealed}): from H_e a message without a seal its height requires is not
 *       sent, and ONE line is logged per height and type; below H_e, and with H_e unset, the message is sent as today and
 *       nothing is logged; the memory of the line is bounded;
 *   <li>"what did we lose": with H_e unset nothing is active at any height and nothing is ever withheld.
 * </ul>
 *
 * <p>Negative controls (the runner's plantings, each at run time so it compiles): "frana-scoate-he" (the reader drops
 * H_e under the brake), "e04-trimite-oricum" (never withholds), "e04-fiecare-data" (logs on every call); each turns
 * exactly its probes red.
 */
public class AerePqEcdsaFreeTest {

  private static final long H_E = 25_500_000L;
  private String beforeHe;
  private String beforeBrake;

  @BeforeEach
  public void save() {
    beforeHe = System.getProperty(AerePqEcdsaFree.PROPERTY);
    beforeBrake = System.getProperty(PqAnchorConfig.PROPERTY_DISABLE);
    System.clearProperty(AerePqEcdsaFree.PROPERTY);
    System.clearProperty(PqAnchorConfig.PROPERTY_DISABLE);
    AerePqEcdsaFree.uninstall();
    AerePqEcdsaFree.resetE04();
  }

  @AfterEach
  public void putBack() {
    restore(AerePqEcdsaFree.PROPERTY, beforeHe);
    restore(PqAnchorConfig.PROPERTY_DISABLE, beforeBrake);
    AerePqEcdsaFree.uninstall();
    AerePqEcdsaFree.resetE04();
  }

  private static void restore(final String p, final String v) {
    if (v == null) {
      System.clearProperty(p);
    } else {
      System.setProperty(p, v);
    }
  }

  @Test
  public void heIsReadFromItsOwnPropertyAndAMalformedValueRefuses() {
    assertThat(AerePqEcdsaFree.configuredEcdsaFreeBlock()).as("unset: never").isEqualTo(AerePqIdentity.NEVER);
    System.setProperty(AerePqEcdsaFree.PROPERTY, "  ");
    assertThat(AerePqEcdsaFree.configuredEcdsaFreeBlock()).as("blank: never").isEqualTo(AerePqIdentity.NEVER);
    System.setProperty(AerePqEcdsaFree.PROPERTY, " " + H_E + " ");
    assertThat(AerePqEcdsaFree.configuredEcdsaFreeBlock()).isEqualTo(H_E);
    AerePqEcdsaFree.installFromSystemProperties();
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).isEqualTo(H_E);
    for (final String bad : new String[] {"25,500,000", "abc", "0", "-5"}) {
      System.setProperty(AerePqEcdsaFree.PROPERTY, bad);
      assertThatThrownBy(AerePqEcdsaFree::configuredEcdsaFreeBlock)
          .as("'%s' must refuse to start, never disarm the stage", bad)
          .isInstanceOf(IllegalStateException.class)
          .hasMessageStartingWith(AerePqEcdsaFree.CODE_E01)
          .hasMessageContaining("is not a height");
    }
  }

  @Test
  public void aBrakedConfigurationKeepsHe() {
    System.setProperty(PqAnchorConfig.PROPERTY_DISABLE, "true");
    System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(H_E));
    AerePqEcdsaFree.installFromSystemProperties();
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock())
        .as("10.2 (i): H_e is read outside the brake, so the wire seal and the zero slots stay under it")
        .isEqualTo(H_E);
    assertThat(AerePqEcdsaFree.active(H_E)).isTrue();
    assertThat(AerePqEcdsaFree.active(H_E - 1)).isFalse();
  }

  @Test
  public void heIsActiveFromItsHeightOnly() {
    AerePqEcdsaFree.install(H_E);
    assertThat(AerePqEcdsaFree.active(H_E - 1)).isFalse();
    assertThat(AerePqEcdsaFree.active(H_E)).isTrue();
    assertThat(AerePqEcdsaFree.active(Long.MAX_VALUE - 1)).isTrue();
    assertThatThrownBy(() -> AerePqEcdsaFree.install(0L))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AerePqEcdsaFree.CODE_E01);
  }

  @Test
  public void e04WithholdsAnUnsealedMessageFromHeAndLogsOncePerHeightAndType() {
    AerePqEcdsaFree.install(H_E);
    assertThat(AerePqEcdsaFree.withholdUnsealed(H_E - 1, MessageKind.COMMIT, false, "the wire seal could not be signed"))
        .as("below H_e the message is sent as today")
        .isFalse();
    assertThat(AerePqEcdsaFree.withholdUnsealed(H_E, MessageKind.COMMIT, true, "x"))
        .as("a sealed message is sent")
        .isFalse();
    assertThat(AerePqEcdsaFree.e04Lines()).as("nothing withheld yet, nothing logged").isZero();
    assertThat(AerePqEcdsaFree.withholdUnsealed(H_E, MessageKind.COMMIT, false, "the wire seal could not be signed"))
        .as("from H_e an unsealed message is not sent")
        .isTrue();
    assertThat(AerePqEcdsaFree.e04Lines()).isEqualTo(1);
    assertThat(AerePqEcdsaFree.e04LastLine())
        .startsWith(AerePqEcdsaFree.CODE_E04)
        .contains("COMMIT")
        .contains("height " + H_E)
        .contains("is NOT sent")
        .contains("the wire seal could not be signed");
    assertThat(AerePqEcdsaFree.withholdUnsealed(H_E, MessageKind.COMMIT, false, "again")).isTrue();
    assertThat(AerePqEcdsaFree.e04Lines()).as("the same height and type: no second line").isEqualTo(1);
    assertThat(AerePqEcdsaFree.withholdUnsealed(H_E, MessageKind.ROUND_CHANGE, false, "rc")).isTrue();
    assertThat(AerePqEcdsaFree.e04Lines()).as("another type at the same height: its own line").isEqualTo(2);
    assertThat(AerePqEcdsaFree.withholdUnsealed(H_E + 1, MessageKind.COMMIT, false, "next")).isTrue();
    assertThat(AerePqEcdsaFree.e04Lines()).as("another height: its own line").isEqualTo(3);
    assertThat(AerePqEcdsaFree.e04Withheld()).as("every unsealed message from H_e withheld").isEqualTo(4);
  }

  @Test
  public void theMemoryOfTheE04LineIsBounded() {
    AerePqEcdsaFree.install(H_E);
    for (int i = 0; i < 3 * AerePqEcdsaFree.E04_HEIGHTS_REMEMBERED; i++) {
      AerePqEcdsaFree.withholdUnsealed(H_E + i, MessageKind.PROPOSAL, false, "p");
    }
    assertThat(AerePqEcdsaFree.e04Remembered(MessageKind.PROPOSAL))
        .as("the E-04 window holds exactly its bound")
        .isEqualTo(AerePqEcdsaFree.E04_HEIGHTS_REMEMBERED);
    assertThat(AerePqEcdsaFree.e04Lines()).isEqualTo(3L * AerePqEcdsaFree.E04_HEIGHTS_REMEMBERED);
  }

  @Test
  public void withHeUnsetNothingChangesAtAnyHeight() {
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).isEqualTo(AerePqIdentity.NEVER);
    for (final long h : new long[] {0L, 1L, 25_080_000L, H_E, Long.MAX_VALUE - 1}) {
      assertThat(AerePqEcdsaFree.active(h)).as("height %s", h).isFalse();
      for (final MessageKind k : MessageKind.values()) {
        assertThat(AerePqEcdsaFree.withholdUnsealed(h, k, false, "x")).as("height %s %s", h, k).isFalse();
      }
    }
    assertThat(AerePqEcdsaFree.e04Lines()).isZero();
    assertThat(AerePqEcdsaFree.e04Withheld()).isZero();
  }
}
