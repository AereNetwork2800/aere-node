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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;
import java.util.OptionalInt;

import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), step 3 (2026-10-01): AERE-PQC-THRESHOLD-02 (PROIECT-1B 2.3, decision H6). From H_r a certificate holds the
 * seals of ONE round, so K_eff above the quorum Q at an anchor a >= H_r is refused at startup. Measured at N = 9 on
 * purpose: Q = 6 and N - f = 7, the one size where THRESHOLD-02 (K <= Q) and THRESHOLD-01 (K <= N - f) can be told
 * apart; at N = 10 both lines are 7 and a probe could not say which guard refused.
 */
public class PqAnchorThresholdGuardRoundTest {

  private static final int N = 9;

  private static PqAnchorConfig cfg(final Map<Long, Integer> schedule, final boolean hr, final OptionalInt ceiling) {
    final PqAnchorConfig base =
        new PqAnchorConfig(2800L, 1_000L, schedule, ceiling, false).withAnchorV2Block(1_000L);
    return hr ? base.withCommitRoundBlock(2_000L) : base;
  }

  private static void refusedWith(final PqAnchorConfig c, final String code) {
    assertThatThrownBy(() -> PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(c, N))
        .isInstanceOfSatisfying(
            FalconSealSupport.ActivationConfigException.class, e -> assertThat(e.code()).isEqualTo(code));
  }

  @Test
  public void theArithmeticOfTheSizeIsWhatTheProbeNeeds() {
    assertThat(BftHelpers.calculateRequiredValidatorQuorum(N)).isEqualTo(6);
    assertThat(PqAnchorThresholdGuard.maxConfigurableThreshold(N)).isEqualTo(7);
  }

  @Test
  public void aStepAboveTheQuorumFromHrIsRefused() {
    refusedWith(cfg(Map.of(1_000L, 3, 2_000L, 7), true, OptionalInt.empty()), PqAnchorThresholdGuard.CODE_ROUND_BOUND);
    refusedWith(cfg(Map.of(1_000L, 3, 3_000L, 7), true, OptionalInt.empty()), PqAnchorThresholdGuard.CODE_ROUND_BOUND);
  }

  @Test
  public void theStepInForceAtHrCountsToo() {
    refusedWith(cfg(Map.of(1_000L, 7), true, OptionalInt.empty()), PqAnchorThresholdGuard.CODE_ROUND_BOUND);
  }

  @Test
  public void aStepAboveTheQuorumOnlyBelowHrIsAllowed() {
    assertThatCode(
            () -> PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(cfg(Map.of(1_000L, 7, 1_500L, 6), true, OptionalInt.empty()), N))
        .doesNotThrowAnyException();
  }

  @Test
  public void withoutHrNothingChanges() {
    assertThatCode(
            () -> PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(cfg(Map.of(1_000L, 7), false, OptionalInt.empty()), N))
        .as("THRESHOLD-01 allows 7 = N - f at N = 9, and without H_r there is no second guard (L1)")
        .doesNotThrowAnyException();
  }

  @Test
  public void theEmergencyCeilingLowersItBelowTheQuorum() {
    assertThatCode(
            () -> PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(cfg(Map.of(1_000L, 3, 2_000L, 7), true, OptionalInt.of(6)), N))
        .doesNotThrowAnyException();
  }

  @Test
  public void controlAboveNMinusFTheFirstGuardStillRefusesFirst() {
    refusedWith(cfg(Map.of(1_000L, 8), true, OptionalInt.empty()), PqAnchorThresholdGuard.CODE);
  }
}
