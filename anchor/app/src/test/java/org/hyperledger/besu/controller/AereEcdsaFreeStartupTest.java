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
package org.hyperledger.besu.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.qbft.core.validation.PqFinalityLayersGuard;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import org.apache.tuweni.bytes.Bytes32;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE AIP-22 stage E (b), package E06 (written 2026-11-01), on the STARTUP PATH itself: the H_e step build() runs lives
 * in {@link QbftBesuControllerBuilder#verifyEcdsaFreeAtStartup}, which build() calls right after H_hdr with the anchor
 * configuration it read once and the layers FIN-02 judged; this probe reads H_e and the anchor configuration from system
 * properties as on a node and calls the same method, so a regression in the builder (not only in the guard) turns it red.
 *
 * <ul>
 *   <li>H_e unset: nothing read, judged or logged, the layers not asked for (today's startup, "what did we lose"); the
 *       tap's positive control is the line of an armed H_e in the same probe;
 *   <li>the 2800 order: starts, H_e installed, the line names H_e, H_hdr, H_fin and "brake off";
 *   <li>a braked node with H_e set (10.2 (i), (iii)): STARTS, keeps H_e (read outside the brake), the line says the brake
 *       is on, and no refusal code is written;
 *   <li>a broken order: refused with E-01 and its reason, and H_e left uninstalled.
 * </ul>
 *
 * <p>What this does not run: build() itself (AerePqFinality needs the v3 identity and its epochs, process-wide singletons,
 * the limit AereCommitRoundStartupTest names); the call from build() is one statement after the H_hdr install. Nor the
 * emission of the wire seal and the zero slots under the brake: nothing in this binary emits them yet (packages E07,
 * E09); what is measured is that the braked node starts with H_e, the height that emission will read.
 *
 * <p>DATED NOTE 2026-11-08 (review of E07): from E07 a binary without every Besu package of stage E refuses H_e at startup
 * (AERE-PQC-E-06, measured by AereStageEBinaryStartupTest). These probes measure the ORDER of the heights and the brake
 * (E-01), so they run as a rehearsal chain ({@value #REHEARSAL}) under the waiver {@code
 * aere.pq.ecdsaFree.rehearsalAllowPartialBinary=true}; the order E-01 is judged before E-06, so the broken order is still
 * refused with E-01.
 */
class AereEcdsaFreeStartupTest {

  private static final long H_R = 2_000L;
  private static final long H_FIN = 5_000L;
  private static final long H_HDR = 6_000L;
  private static final long H_E = 7_000L;
  private static final String LINE = "AERE PQ ECDSA-FREE: H_e=";
  private static final long REHEARSAL = 28099L;
  private String rehearsalBefore;

  private static final String[][] NAMES = {
    {PqAnchorConfig.PROPERTY_CHAIN_ID, PqAnchorConfig.ENV_CHAIN_ID},
    {PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, PqAnchorConfig.ENV_ANCHOR_BLOCK},
    {PqAnchorConfig.PROPERTY_MIN_SEALS, PqAnchorConfig.ENV_MIN_SEALS},
    {PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, PqAnchorConfig.ENV_MIN_SEALS_CEILING},
    {PqAnchorConfig.PROPERTY_DISABLE, PqAnchorConfig.ENV_DISABLE},
    {PqAnchorConfig.PROPERTY_MAX_SEALS, PqAnchorConfig.ENV_MAX_SEALS},
    {PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL, PqAnchorConfig.ENV_ANCHOR_INTERVAL},
    {PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL_SCHEDULE, PqAnchorConfig.ENV_ANCHOR_INTERVAL_SCHEDULE},
    {PqAnchorConfig.PROPERTY_ANCHOR_V2_BLOCK, PqAnchorConfig.ENV_ANCHOR_V2_BLOCK},
    {PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, PqAnchorConfig.ENV_COMMIT_ROUND_BLOCK},
    {AerePqEcdsaFree.PROPERTY, "AERE_PQ_ECDSA_FREE_BLOCK"},
    // 2026-11-17, E14: the end height of stage E
    {AerePqEcdsaFree.PROPERTY_END, "AERE_PQ_ECDSA_FREE_END_BLOCK"},
  };

  private final Map<String, String> before = new HashMap<>();
  private AereCommitRoundStartupTest.LogTap log;

  @BeforeEach
  void save() throws Exception {
    for (final String[] n : NAMES) {
      assertThat(System.getenv(n[1]))
          .as("control: %s is not set in this JVM's environment (the probe sets the properties only)", n[1])
          .isNull();
      before.put(n[0], System.getProperty(n[0]));
      System.clearProperty(n[0]);
    }
    AerePqEcdsaFree.uninstall();
    rehearsalBefore = System.getProperty(AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL);
    System.setProperty(AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL, "true");
    log = new AereCommitRoundStartupTest.LogTap("aere-e06-pornire");
  }

  @AfterEach
  void putBack() throws Exception {
    if (log != null) {
      log.close();
    }
    AerePqEcdsaFree.uninstall();
    if (rehearsalBefore == null) {
      System.clearProperty(AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL);
    } else {
      System.setProperty(AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL, rehearsalBefore);
    }
    for (final String[] n : NAMES) {
      final String v = before.get(n[0]);
      if (v == null) {
        System.clearProperty(n[0]);
      } else {
        System.setProperty(n[0], v);
      }
    }
  }

  private static PqAnchorConfig startupRead(final Map<String, String> extra) {
    System.setProperty(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "1000");
    System.setProperty(PqAnchorConfig.PROPERTY_MIN_SEALS, "1000:0,8200:1,15400:3");
    System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_V2_BLOCK, "1064");
    for (final Map.Entry<String, String> e : extra.entrySet()) {
      System.setProperty(e.getKey(), e.getValue());
    }
    return PqAnchorConfig.fromSystemConfiguration();
  }

  private static List<PqFinalityLayersGuard.Layer> armedLayers() {
    return List.of(
        new PqFinalityLayersGuard.Layer("aere.pq.proposalPq.forkBlock", h -> h >= 4_000L),
        new PqFinalityLayersGuard.Layer("aere.pq.preparePq.forkBlock", h -> h >= 4_000L),
        new PqFinalityLayersGuard.Layer("aere.pq.commitPq.forkBlock", h -> h >= 4_000L),
        new PqFinalityLayersGuard.Layer("aere.pq.roundChangePq.forkBlock", h -> h >= 4_000L));
  }

  @Test
  void withHeUnsetNothingIsReadJudgedOrLogged() {
    final PqAnchorConfig cfg = startupRead(Map.of(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, Long.toString(H_R)));
    final Supplier<List<PqFinalityLayersGuard.Layer>> never =
        () -> {
          throw new AssertionError("the layers must not be asked for with H_e unset");
        };
    assertThatCode(() -> QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(H_HDR, H_FIN, cfg, never, REHEARSAL))
        .doesNotThrowAnyException();
    assertThatCode(
            () ->
                QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(
                    AerePqIdentity.NEVER, AerePqIdentity.NEVER, PqAnchorConfig.never(0L), never, REHEARSAL))
        .as("a node with no stage armed at all")
        .doesNotThrowAnyException();
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).isEqualTo(AerePqIdentity.NEVER);
    assertThat(log.builderLines()).as("no H_e line with H_e unset").noneMatch(l -> l.contains(LINE));
    // positive control of the tap IN THIS PROBE: an armed H_e writes its line, which the tap must hear
    System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(H_E));
    assertThatCode(() -> QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(H_HDR, H_FIN, cfg, AereEcdsaFreeStartupTest::armedLayers, REHEARSAL))
        .doesNotThrowAnyException();
    assertThat(log.builderLines())
        .as("control: the tap hears the builder (lines %s)", log.builderLines())
        .anyMatch(l -> l.contains(LINE + H_E));
  }

  @Test
  void the2800OrderStartsWithItsLine() {
    System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(H_E));
    final PqAnchorConfig cfg = startupRead(Map.of(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, Long.toString(H_R)));
    assertThatCode(() -> QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(H_HDR, H_FIN, cfg, AereEcdsaFreeStartupTest::armedLayers, REHEARSAL))
        .doesNotThrowAnyException();
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).isEqualTo(H_E);
    final List<String> lines = log.builderLines();
    assertThat(lines)
        .as("lines %s", lines)
        .anyMatch(
            l ->
                l.contains(LINE + H_E)
                    && l.contains("H_hdr=" + H_HDR)
                    && l.contains("H_fin=" + H_FIN)
                    && l.contains("anchor brake off"));
  }

  @Test
  void aBrakedNodeWithHeSetStartsAndKeepsHe() {
    System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(H_E));
    final PqAnchorConfig braked =
        startupRead(
            Map.of(
                PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, Long.toString(H_R),
                PqAnchorConfig.PROPERTY_DISABLE, "true"));
    assertThat(braked.disabled()).as("control: the reader braked").isTrue();
    assertThat(braked.commitRoundBlock()).as("control: no H_r under the brake").isEqualTo(PqAnchorConfig.NEVER);
    assertThatCode(() -> QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(H_HDR, H_FIN, braked, AereEcdsaFreeStartupTest::armedLayers, REHEARSAL))
        .as("10.2: a brake that can be refused is not a brake; under (b) there is no E-05")
        .doesNotThrowAnyException();
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock())
        .as("10.2 (i): the braked node keeps H_e, so it emits the wire seal and the zero slots from it")
        .isEqualTo(H_E);
    assertThat(AerePqEcdsaFree.active(H_E)).isTrue();
    final List<String> lines = log.builderLines();
    assertThat(lines).as("lines %s", lines).anyMatch(l -> l.contains(LINE + H_E) && l.contains("anchor brake ON"));
    assertThat(lines).as("no refusal code in any line of a node that starts").noneMatch(l -> l.contains("AERE-PQC-E-0"));
  }

  @Test
  void aBrokenOrderIsRefusedAndHeLeftUninstalled() {
    System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(H_HDR));
    final PqAnchorConfig cfg = startupRead(Map.of(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, Long.toString(H_R)));
    assertThatThrownBy(() -> QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(H_HDR, H_FIN, cfg, AereEcdsaFreeStartupTest::armedLayers, REHEARSAL))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(PqFinalityLayersGuard.CODE_E01)
        .hasMessageContaining("H_hdr=" + H_HDR + " is not below it");
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).as("a refused H_e is not left installed").isEqualTo(AerePqIdentity.NEVER);
    System.setProperty(AerePqEcdsaFree.PROPERTY, "7,000");
    assertThatThrownBy(() -> QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(H_HDR, H_FIN, cfg, AereEcdsaFreeStartupTest::armedLayers, REHEARSAL))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(PqFinalityLayersGuard.CODE_E01)
        .hasMessageContaining("is not a height");
  }

  // ---------------------------------------------------------------- E14 (2026-11-17): the end height on the startup path

  private static final long END = 9_000L;

  private static PqRegistryV3.Row e14Row(final int index, final int idByte, final Integer linkByte) {
    final byte[] id = new byte[20];
    java.util.Arrays.fill(id, (byte) idByte);
    byte[] link = null;
    if (linkByte != null) {
      link = new byte[20];
      java.util.Arrays.fill(link, (byte) (int) linkByte);
    }
    return new PqRegistryV3.Row(index, id, new java.util.TreeMap<>(), null, Map.of(), link, null);
  }

  /** One epoch at 1000 with two linked rows, and (when asked) an epoch at 8000 that admits a row with no link. */
  private static void e14Identity(final boolean admitUnlinked) {
    final java.util.TreeMap<Long, PqRegistryV3.Registry> epochs = new java.util.TreeMap<>();
    final List<PqRegistryV3.Row> first = List.of(e14Row(0, 0x10, 0xa0), e14Row(1, 0x11, 0xa1));
    epochs.put(1000L, new PqRegistryV3.Registry(2800L, 1000L, 2, first, List.of(), Bytes32.ZERO, Bytes32.ZERO));
    if (admitUnlinked) {
      final List<PqRegistryV3.Row> later = List.of(e14Row(0, 0x10, null), e14Row(1, 0x11, null), e14Row(2, 0x12, null));
      epochs.put(8000L, new PqRegistryV3.Registry(2800L, 8000L, 3, later, List.of(), Bytes32.ZERO, Bytes32.ZERO));
    }
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(1000L, epochs, 1000L));
  }

  @Test
  void e14AnEndHeightWithEveryRowLinkedStartsAndNamesTheEndInTheLine() {
    e14Identity(false);
    try {
      System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(H_E));
      System.setProperty(AerePqEcdsaFree.PROPERTY_END, Long.toString(END));
      final PqAnchorConfig cfg = startupRead(Map.of(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, Long.toString(H_R)));
      assertThatCode(
              () ->
                  QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(
                      H_HDR, H_FIN, cfg, AereEcdsaFreeStartupTest::armedLayers, REHEARSAL))
          .doesNotThrowAnyException();
      assertThat(AerePqEcdsaFree.ecdsaFreeEndBlock()).isEqualTo(END);
      assertThat(AerePqEcdsaFree.active(END - 1)).isTrue();
      assertThat(AerePqEcdsaFree.active(END)).isFalse();
      assertThat(log.builderLines()).anyMatch(l -> l.contains(LINE + H_E) && l.contains("end=" + END + " "));
    } finally {
      AerePqIdentity.uninstall();
    }
  }

  @Test
  void e14AnEndHeightAtWhichARowHasNoLinkRefusesAndUninstallsBoth() {
    e14Identity(true);
    try {
      System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(H_E));
      System.setProperty(AerePqEcdsaFree.PROPERTY_END, Long.toString(END));
      final PqAnchorConfig cfg = startupRead(Map.of(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, Long.toString(H_R)));
      assertThatThrownBy(
              () ->
                  QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(
                      H_HDR, H_FIN, cfg, AereEcdsaFreeStartupTest::armedLayers, REHEARSAL))
          .isInstanceOf(IllegalStateException.class)
          .hasMessageStartingWith(AerePqEcdsaFree.CODE_E07)
          .hasMessageContaining("row 2 (id 0x1212")
          .hasMessageContaining("epoch bound at 8000");
      assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).as("H_e uninstalled on the refusal").isEqualTo(AerePqIdentity.NEVER);
      assertThat(AerePqEcdsaFree.ecdsaFreeEndBlock()).isEqualTo(AerePqIdentity.NEVER);
      // control: the same configuration without the end height starts (the refusal is the end height's, not H_e's)
      System.clearProperty(AerePqEcdsaFree.PROPERTY_END);
      assertThatCode(
              () ->
                  QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(
                      H_HDR, H_FIN, cfg, AereEcdsaFreeStartupTest::armedLayers, REHEARSAL))
          .doesNotThrowAnyException();
      assertThat(log.builderLines()).anyMatch(l -> l.contains(LINE + H_E) && l.contains("end=never"));
    } finally {
      AerePqIdentity.uninstall();
    }
  }

  @Test
  void e14AnEndHeightWithoutHeRefusesEvenThoughNothingElseIsJudged() {
    e14Identity(false);
    try {
      System.setProperty(AerePqEcdsaFree.PROPERTY_END, Long.toString(END));
      final PqAnchorConfig cfg = startupRead(Map.of(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, Long.toString(H_R)));
      final Supplier<List<PqFinalityLayersGuard.Layer>> never =
          () -> {
            throw new AssertionError("the layers must not be asked for with H_e unset");
          };
      assertThatThrownBy(() -> QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(H_HDR, H_FIN, cfg, never, REHEARSAL))
          .hasMessageStartingWith(AerePqEcdsaFree.CODE_E07)
          .hasMessageContaining("without aere.pq.ecdsaFreeBlock");
      System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(END));
      assertThatThrownBy(
              () ->
                  QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(
                      H_HDR, H_FIN, cfg, AereEcdsaFreeStartupTest::armedLayers, REHEARSAL))
          .as("an end height equal to H_e")
          .hasMessageStartingWith(AerePqEcdsaFree.CODE_E07)
          .hasMessageContaining("is not above H_e=" + END);
    } finally {
      AerePqIdentity.uninstall();
    }
  }
}
