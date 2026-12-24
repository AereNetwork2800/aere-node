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

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.qbft.core.validation.PqFinalityLayersGuard;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.function.Supplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE AIP-22 stage E (b), AERE-PQC-E-06 on the STARTUP PATH (written 2026-11-08, review of E07, finding MEDIU 1): the probe
 * calls {@link QbftBesuControllerBuilder#verifyEcdsaFreeAtStartup}, the method build() calls, with the configuration of the
 * fleet of 2800 of TODAY, read from the repository (the resource {@code aere-e07/flota-2800.properties}, DERIVED by
 * an internal derivation tool from the public validator kit, checked against inaltimi.json and the -2i switching
 * bundle; never written by hand): H_ev = H_hdr = 25,080,000, H_fin 24,300,000, H_r 24,148,752, H_id 20,836,228, brake unset,
 * H_e 31,992,200 (stage E active on 2800 since 2026-12-17; until then H_e was unset here).
 *
 * <ul>
 *   <li>the fleet of today starts with its H_e (31,992,200) and writes its line with every package; a node without H_e (the
 *       fleet before 2026-12-17) starts and reads nothing;
 *   <li>the fleet of today with H_e set on THIS binary starts on 2800, 28001 and 28099 and writes its line with every package
 *       (2026-11-23, E13, delivery -2n: the binary declares every Besu package of stage E; until then this probe asked the E-06
 *       refusal of the partial binaries, now measured on a declared set without E13 in PqStageEBinaryGuardTest);
 *   <li>on the complete binary the rehearsal waiver waives nothing: H_e starts on every chain and no REHEARSAL BINARY line.
 * </ul>
 */
class AereStageEBinaryStartupTest {

  private static final String LINE = "AERE PQ ECDSA-FREE: H_e=";
  /** H_e on chain 2800: stage E active since block 31,992,200 (2026-12-17), the value of inaltimi.json and of the fleet. */
  private static final long HE_2800 = 31_992_200L;
  private static final String PACKAGES = "[E01, E04, E06, E07, E09, E11, E13, E14]";
  private static final long MAINNET = 2800L;
  private static final long TESTNET = 28001L;
  private static final long REHEARSAL = 28099L;
  private static final String[] LAYERS = {
    "aere.pq.proposalPq.forkBlock", "aere.pq.preparePq.forkBlock", "aere.pq.commitPq.forkBlock", "aere.pq.roundChangePq.forkBlock"
  };
  private static final String[] ANCHOR = {
    PqAnchorConfig.PROPERTY_CHAIN_ID,
    PqAnchorConfig.PROPERTY_ANCHOR_BLOCK,
    PqAnchorConfig.PROPERTY_MIN_SEALS,
    PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING,
    PqAnchorConfig.PROPERTY_DISABLE,
    PqAnchorConfig.PROPERTY_MAX_SEALS,
    PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL,
    PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL_SCHEDULE,
    PqAnchorConfig.PROPERTY_ANCHOR_V2_BLOCK,
    PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK,
  };

  private final Map<String, String> before = new HashMap<>();
  private Properties fleet;
  private AereCommitRoundStartupTest.LogTap log;

  @BeforeEach
  void save() throws Exception {
    final List<String> touched = new ArrayList<>(List.of(ANCHOR));
    touched.add(AerePqEcdsaFree.PROPERTY);
    touched.add(AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL);
    for (final String n : touched) {
      before.put(n, System.getProperty(n));
      System.clearProperty(n);
    }
    AerePqEcdsaFree.uninstall();
    fleet = new Properties();
    try (InputStream in = getClass().getResourceAsStream("/aere-e07/flota-2800.properties")) {
      assertThat(in).as("the derived fleet configuration is on the test classpath").isNotNull();
      fleet.load(new InputStreamReader(in, StandardCharsets.UTF_8));
    }
    log = new AereCommitRoundStartupTest.LogTap("aere-e07-pornire");
  }

  @AfterEach
  void putBack() throws Exception {
    if (log != null) {
      log.close();
    }
    AerePqEcdsaFree.uninstall();
    for (final Map.Entry<String, String> e : before.entrySet()) {
      if (e.getValue() == null) {
        System.clearProperty(e.getKey());
      } else {
        System.setProperty(e.getKey(), e.getValue());
      }
    }
  }

  private long fleetHeight(final String name) {
    final String v = fleet.getProperty(name);
    assertThat(v).as("the fleet names %s", name).isNotNull();
    return Long.parseLong(v.trim());
  }

  /** The anchor configuration of the fleet, read as a node reads it (the system properties of BESU_OPTS). */
  private PqAnchorConfig fleetAnchorConfig() {
    for (final String n : ANCHOR) {
      final String v = fleet.getProperty(n);
      if (v != null) {
        System.setProperty(n, v);
      }
    }
    return PqAnchorConfig.fromSystemConfiguration();
  }

  /** The four seal layers of the fleet, each armed from its forkBlock (the heights FIN-02 judges). */
  private Supplier<List<PqFinalityLayersGuard.Layer>> fleetLayers() {
    final List<PqFinalityLayersGuard.Layer> l = new ArrayList<>();
    for (final String n : LAYERS) {
      final long fork = fleetHeight(n);
      l.add(new PqFinalityLayersGuard.Layer(n, h -> h >= fork));
    }
    return () -> l;
  }

  /**
   * 2026-12-18: the fleet of today carries H_e (stage E active on 2800 since block 31,992,200). It starts with its own H_e, the four
   * layers judged by FIN-02, and writes its line with every package; until 2026-12-17 this case read the fleet without H_e, which is
   * now {@link #aNodeWithoutHeStartsAndReadsNothing()}.
   */
  @Test
  void theFleetOfTodayStartsWithItsHe() {
    assertThat(fleetHeight(AerePqEcdsaFree.PROPERTY)).as("H_e on the fleet").isEqualTo(HE_2800);
    final long hHdr = fleetHeight("aere.pq.headerBlock");
    final long hFin = fleetHeight("aere.pq.finalityBlock");
    assertThat(fleet.getProperty(PqAnchorConfig.PROPERTY_DISABLE)).as("the brake unset on the fleet").isNull();
    final PqAnchorConfig cfg = fleetAnchorConfig();
    assertThat(PqFinalityLayersGuard.ecdsaFreeRefusal(HE_2800, hHdr, hFin, cfg, fleetLayers())).isEmpty();
    System.setProperty(AerePqEcdsaFree.PROPERTY, fleet.getProperty(AerePqEcdsaFree.PROPERTY));
    assertThatCode(() -> QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(hHdr, hFin, cfg, fleetLayers(), MAINNET))
        .doesNotThrowAnyException();
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).isEqualTo(HE_2800);
    final List<String> lines = log.builderLines();
    assertThat(lines).as("lines %s", lines).anyMatch(l -> l.contains(LINE + HE_2800) && l.contains(PACKAGES));
    assertThat(lines).noneMatch(l -> l.contains("REHEARSAL BINARY"));
  }

  /** A node started without H_e (the fleet before 2026-12-17, this configuration with H_e removed) starts and reads nothing. */
  @Test
  void aNodeWithoutHeStartsAndReadsNothing() {
    fleet.remove(AerePqEcdsaFree.PROPERTY);
    assertThat(fleetHeight("aere.pq.headerBlock")).isEqualTo(25_080_000L);
    assertThat(fleetHeight("aere.d412.hev")).isEqualTo(25_080_000L);
    assertThat(fleetHeight("aere.pq.finalityBlock")).isEqualTo(24_300_000L);
    assertThat(fleetHeight("aere.pq.commitRoundBlock")).isEqualTo(24_148_752L);
    assertThat(fleetHeight("aere.pq.identityBlock")).isEqualTo(20_836_228L);
    assertThat(fleet.getProperty(AerePqEcdsaFree.PROPERTY)).as("H_e removed from the fleet copy").isNull();
    assertThat(fleet.getProperty(PqAnchorConfig.PROPERTY_DISABLE)).as("the brake unset on the fleet").isNull();
    final PqAnchorConfig cfg = fleetAnchorConfig();
    assertThat(cfg.disabled()).isFalse();
    assertThat(cfg.commitRoundBlock()).isEqualTo(24_148_752L);
    final Supplier<List<PqFinalityLayersGuard.Layer>> never =
        () -> {
          throw new AssertionError("the layers must not be asked for with H_e unset");
        };
    assertThatCode(
            () ->
                QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(
                    fleetHeight("aere.pq.headerBlock"), fleetHeight("aere.pq.finalityBlock"), cfg, never, MAINNET))
        .doesNotThrowAnyException();
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).isEqualTo(AerePqIdentity.NEVER);
    assertThat(log.builderLines()).noneMatch(l -> l.contains(LINE) || l.contains("REHEARSAL BINARY"));
  }

  @Test
  void theFleetOfTodayWithHeOnThisBinaryStartsOnEveryChain() {
    final long hHdr = fleetHeight("aere.pq.headerBlock");
    final long hFin = fleetHeight("aere.pq.finalityBlock");
    final long hE = hHdr + 120_000L;
    final PqAnchorConfig cfg = fleetAnchorConfig();
    // control: the order of the heights passes E-01
    assertThat(PqFinalityLayersGuard.ecdsaFreeRefusal(hE, hHdr, hFin, cfg, fleetLayers())).isEmpty();
    // 2026-11-23 (E13, delivery -2n): every Besu package of stage E is declared, so E-06 lets H_e start on every chain (until
    // 2026-11-23 this probe asked the refusal "missing E13 (" of the partial binaries; that path is measured on a declared set
    // without E13 in PqStageEBinaryGuardTest)
    assertThat(AerePqEcdsaFree.missingPackages(AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY)).isEmpty();
    System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(hE));
    for (final long chain : new long[] {MAINNET, TESTNET, REHEARSAL}) {
      assertThatCode(() -> QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(hHdr, hFin, cfg, fleetLayers(), chain))
          .as("chain %s", chain)
          .doesNotThrowAnyException();
      assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).as("chain %s", chain).isEqualTo(hE);
      AerePqEcdsaFree.uninstall();
    }
    final List<String> lines = log.builderLines();
    assertThat(lines)
        .as("lines %s", lines)
        .anyMatch(l -> l.contains(LINE + hE) && l.contains("[E01, E04, E06, E07, E09, E11, E13, E14]"));
    assertThat(lines).noneMatch(l -> l.contains("REHEARSAL BINARY"));
  }

  @Test
  void onTheCompleteBinaryTheRehearsalWaiverWaivesNothingAndNoRehearsalLineIsWritten() {
    // 2026-11-23 (E13, delivery -2n): with every package declared nothing is missing, so the waiver has nothing to waive on any
    // chain (until 2026-11-23 it started a partial binary on 28099 with the REHEARSAL BINARY line and was refused on 2800 and
    // 28001; that judgement is measured on a declared set without E13 in PqStageEBinaryGuardTest)
    final long hHdr = fleetHeight("aere.pq.headerBlock");
    final long hFin = fleetHeight("aere.pq.finalityBlock");
    final long hE = hHdr + 120_000L;
    final PqAnchorConfig cfg = fleetAnchorConfig();
    System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(hE));
    System.setProperty(AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL, "true");
    for (final long chain : new long[] {MAINNET, TESTNET, REHEARSAL}) {
      assertThatCode(() -> QbftBesuControllerBuilder.verifyEcdsaFreeAtStartup(hHdr, hFin, cfg, fleetLayers(), chain))
          .as("the waiver on chain %s", chain)
          .doesNotThrowAnyException();
      assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).as("chain %s", chain).isEqualTo(hE);
      AerePqEcdsaFree.uninstall();
    }
    final List<String> lines = log.builderLines();
    assertThat(lines).as("lines %s", lines).noneMatch(l -> l.contains("REHEARSAL BINARY"));
    assertThat(lines).anyMatch(l -> l.contains(LINE + hE) && l.contains("[E01, E04, E06, E07, E09, E11, E13, E14]"));
  }
}
