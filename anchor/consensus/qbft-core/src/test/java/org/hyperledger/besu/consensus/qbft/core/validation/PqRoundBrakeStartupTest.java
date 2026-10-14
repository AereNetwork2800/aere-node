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
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;

import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), step 11 (2026-10-09), nm-consens-02, the Besu part: AERE-PQC-ROUND-02 under the anchor brake, measured on the
 * STARTUP PATH and not on the configuration reader alone. The configuration is read by the reader the builder calls,
 * {@link PqAnchorConfig#fromSystemConfiguration()}, from system properties as on a node, and the OBJECT it gives is handed
 * to the guard the builder calls, {@link PqFinalityLayersGuard#verifyRoundOrAbort(long, PqAnchorConfig, long)}
 * (QbftBesuControllerBuilder passes the object it read; the guard has no other form, so the builder cannot reach it
 * without the brake).
 *
 * <p>The defect this measures: AereRoundBoundMessageTest proved the reader right ("the brake engages whatever H_r says"),
 * and the startup still refused, because the braked configuration carries no H_r and ROUND-02 then saw "H_fin armed, H_r
 * unset" on 2800 (from T4) and refused: the brake could not engage on a 2800 node after T4. Each case has its pair:
 *
 * <ul>
 *   <li>braked, H_fin armed, chain 2800: starts; the same node without the brake and without H_r: ROUND-02, with its
 *       reason;
 *   <li>braked over a configuration whose rest cannot be read (the reader carries it as "never", with the brake flag
 *       from 2026-10-10): starts;
 *   <li>not braked, H_r at or below H_fin (2800's order): starts; H_r above H_fin: ROUND-02;
 *   <li>(2026-10-10, review of consensus M1) no anchor name at all and no brake, H_fin armed: ROUND-02 (the exception is
 *       the brake only, as in the second client).
 * </ul>
 *
 * <p>What this does not run: the builder. Its startup checks are one method, {@code
 * QbftBesuControllerBuilder.verifyCommitRoundAtStartup}, measured by its own probe in the app module
 * (AereCommitRoundStartupTest, the same cases through the builder's method and its log lines); build() itself with
 * H_fin armed is run by neither (AerePqFinality needs the v3 identity and its epochs, process-wide singletons, the limit
 * AereD412BuilderTest names for the armed-anchor branch).
 */
class PqRoundBrakeStartupTest {

  private static final long MAINNET = 2_800L;
  private static final long H_FIN = 21_100_000L;

  /** The anchor names this probe sets (system property, environment twin), saved and put back around each case. */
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
    {PqFinalityLayersGuard.PROPERTY_ROUND_LATE_AFTER_FINALITY, PqFinalityLayersGuard.ENV_ROUND_LATE_AFTER_FINALITY},
  };

  private final Map<String, String> before = new HashMap<>();

  @BeforeEach
  void save() {
    for (final String[] n : NAMES) {
      assertThat(System.getenv(n[1]))
          .as("control: %s is not set in this JVM's environment (the probe sets the properties only)", n[1])
          .isNull();
      before.put(n[0], System.getProperty(n[0]));
      System.clearProperty(n[0]);
    }
  }

  @AfterEach
  void putBack() {
    for (final String[] n : NAMES) {
      final String v = before.get(n[0]);
      if (v == null) {
        System.clearProperty(n[0]);
      } else {
        System.setProperty(n[0], v);
      }
    }
  }

  /** The 2800-shaped anchor of the reader's own probe (AereRoundBoundMessageTest), read at startup. */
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

  @Test
  void theBrakeStartsA2800NodeWhoseHfinIsArmed() {
    final PqAnchorConfig braked =
        startupRead(
            Map.of(
                PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, "2000",
                PqAnchorConfig.PROPERTY_DISABLE, "true"));
    assertThat(braked.disabled()).as("control: the reader braked").isTrue();
    assertThat(braked.commitRoundBlock())
        .as("control: the braked configuration carries no H_r (the cause of the refusal this probe measures)")
        .isEqualTo(PqAnchorConfig.NEVER);
    assertThatCode(() -> PqFinalityLayersGuard.verifyRoundOrAbort(H_FIN, braked, MAINNET))
        .as("the brake engages on a 2800 node after T4: ROUND-02 must not refuse it")
        .doesNotThrowAnyException();
    assertThat(PqFinalityLayersGuard.roundRefusal(H_FIN, braked, null, MAINNET)).isEmpty();
  }

  @Test
  void aBrakeOverAConfigurationThatCannotBeReadStillStarts() {
    final PqAnchorConfig braked =
        startupRead(
            Map.of(
                PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "nu-e-o-inaltime",
                PqAnchorConfig.PROPERTY_DISABLE, "true"));
    assertThat(braked.anchorConfigured())
        .as("control: the reader could not read the rest and carries the node as never")
        .isFalse();
    // (2026-10-10, review of consensus M1) REVERSED: until this date the line read "control: so the brake flag itself is not
    // carried either" (isFalse), and the ROUND-02 exception was widened to "no anchor at all" to cover it; the reader now
    // carries the flag (PqAnchorConfig.brakedNever), so the exception can be the brake only
    assertThat(braked.disabled())
        .as("the brake flag is carried even when the rest cannot be read (brakedNever, not never)")
        .isTrue();
    assertThatCode(() -> PqFinalityLayersGuard.verifyRoundOrAbort(H_FIN, braked, MAINNET))
        .as("the brake is absolute even when the rest cannot be read: ROUND-02 must not refuse it")
        .doesNotThrowAnyException();
  }

  @Test
  void withoutTheBrakeAndWithoutAnyAnchorNameHfinArmedIsRefusedByRound02() {
    // (2026-10-10, review of consensus M1) THE EXCEPTION IS THE BRAKE ONLY: no aere.pq.* name at all (a node whose anchor names
    // were LOST from its options, the family of the grep -v of 9 August) with H_fin armed is a configuration error. The step-11
    // form of 2026-10-09 exempted it ("no anchor at all") and started such a node with a warning and no code; the second client
    // refuses it with ROUND-02 (AereCommitRoundConfig.Round02Refusal, its probe R1bNM_BRAKE_ROUND02), and so does this one again.
    final PqAnchorConfig none = PqAnchorConfig.fromSystemConfiguration();
    assertThat(none.anchorConfigured()).as("control: no anchor name is set, the reader gives never").isFalse();
    assertThat(none.disabled()).as("control: and no brake").isFalse();
    assertThatThrownBy(() -> PqFinalityLayersGuard.verifyRoundOrAbort(H_FIN, none, MAINNET))
        .as("no anchor and no brake with H_fin armed: ROUND-02 must refuse, the exception is the brake only")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(PqFinalityLayersGuard.CODE_ROUND_02)
        .hasMessageContaining("aere.pq.commitRoundBlock is unset");
  }

  @Test
  void withoutTheBrakeTheSameNodeWithoutHrIsRefusedByRound02() {
    final PqAnchorConfig armed = startupRead(Map.of());
    assertThat(armed.everActive()).as("control: the anchor is in force").isTrue();
    assertThat(armed.commitRoundBlock()).isEqualTo(PqAnchorConfig.NEVER);
    assertThatThrownBy(() -> PqFinalityLayersGuard.verifyRoundOrAbort(H_FIN, armed, MAINNET))
        .as("the exception of the brake is not a hole: an armed 2800 node with H_fin and no H_r is refused")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(PqFinalityLayersGuard.CODE_ROUND_02)
        .hasMessageContaining("aere.pq.commitRoundBlock is unset");
  }

  @Test
  void withoutTheBrakeHrAtOrBelowHfinStartsAndAboveItIsRefused() {
    final PqAnchorConfig armed = startupRead(Map.of(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, "2000"));
    assertThat(armed.commitRoundBlock()).as("control: H_r read at startup").isEqualTo(2_000L);
    assertThatCode(() -> PqFinalityLayersGuard.verifyRoundOrAbort(H_FIN, armed, MAINNET))
        .as("2800's order, H_r before H_fin")
        .doesNotThrowAnyException();
    assertThatThrownBy(() -> PqFinalityLayersGuard.verifyRoundOrAbort(1_999L, armed, MAINNET))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(PqFinalityLayersGuard.CODE_ROUND_02)
        .hasMessageContaining("above it (2000)");
  }
}
