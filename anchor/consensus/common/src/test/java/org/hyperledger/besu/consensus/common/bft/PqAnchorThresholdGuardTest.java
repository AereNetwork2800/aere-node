/*
 * Copyright contributors to Besu / Aere Network.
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
 * AERE GARDA-PRAG: the PLANTED FAILURE for the seal-threshold guard.
 *
 * <p>Each refusal test builds, by hand, the exact configuration that stops the chain, and asserts
 * that the guard sees it. The bound asserted is {@code K <= quorum(N) - 1}, which is 4 at N=7 and 2
 * at N=4, and {@link #growingTheValidatorSetDoesNotBuyQuorumMargin()} is the test that would go green
 * under the WRONG bound {@code K > N - f} and red under the right one.
 *
 * <p>The negative control for this file does not live in it: it is a second build of the same tree in
 * which the guard body is replaced by a stub that accepts everything. Every refusal assertion below
 * has to go RED in that build, otherwise these tests are proving nothing.
 */
class PqAnchorThresholdGuardTest {

  private static final long CHAIN_ID = 2800L;
  private static final long H = 12_000_000L;

  /** Chain 2800 as it stands: seven validators, quorum ceil(14/3) = 5, f = 2. */
  private static final int N_LIVE = 7;

  private PqAnchorConfig armed(final Map<Long, Integer> schedule, final OptionalInt ceiling) {
    return new PqAnchorConfig(CHAIN_ID, H, schedule, ceiling, false);
  }

  @Test
  void theArithmeticIsTheOneTheChainActuallyUses() {
    // The bound is not a constant typed into this test: it is Besu's own quorum formula, minus one.
    assertThat(BftHelpers.calculateRequiredValidatorQuorum(N_LIVE)).isEqualTo(5);
    assertThat(PqAnchorThresholdGuard.maxConfigurableThreshold(N_LIVE)).isEqualTo(4);
    assertThat(PqAnchorThresholdGuard.byzantineBudget(N_LIVE)).isEqualTo(2);

    assertThat(BftHelpers.calculateRequiredValidatorQuorum(4)).isEqualTo(3);
    assertThat(PqAnchorThresholdGuard.maxConfigurableThreshold(4)).isEqualTo(2);
  }

  @Test
  void plantedFailureAThresholdEqualToTheQuorumIsRefused() {
    assertThatThrownBy(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 7_200L, 1, H + 21_600L, 5), OptionalInt.empty()),
                    N_LIVE))
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining(PqAnchorThresholdGuard.CODE)
        .hasMessageContaining("REFUSING TO START")
        .hasMessageContaining("reaches 5 at height " + (H + 21_600L))
        .hasMessageContaining("may be configured at this set size is 4");
  }

  @Test
  void plantedFailureAnImpossibleThresholdAboveTheSetSizeIsRefused() {
    assertThatThrownBy(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 100L, 99), OptionalInt.empty()), N_LIVE))
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining(PqAnchorThresholdGuard.CODE);
  }

  @Test
  void plantedFailureTheVeryFirstStepMayAlsoBeFatal() {
    // A schedule that opens AT the quorum. The producer's existing log-only warning covers K>0 at H
    // for a different reason; this asserts the refusal fires on the same step.
    assertThatThrownBy(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 5), OptionalInt.empty()), N_LIVE))
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("reaches 5 at height " + H);
  }

  @Test
  void theHighestSafeThresholdStarts() {
    assertThatCode(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 7_200L, 1, H + 21_600L, 4), OptionalInt.empty()),
                    N_LIVE))
        .doesNotThrowAnyException();
  }

  @Test
  void aScheduleWithFullMarginStarts() {
    // quorum - f = 3 at N=7, so 3 is the last rung that survives f silent signers.
    assertThatCode(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 7_200L, 3), OptionalInt.empty()), N_LIVE))
        .doesNotThrowAnyException();
  }

  @Test
  void growingTheValidatorSetDoesNotBuyQuorumMargin() {
    // THIS is the test that separates the right bound from the wrong one. At N=9 the quorum is 6
    // while N-f is 7, so the rule "refuse when K > N - f" would ACCEPT K=7, which is a rung no
    // proposer can ever reach. Both 6 and 7 must be refused.
    assertThat(BftHelpers.calculateRequiredValidatorQuorum(9)).isEqualTo(6);
    assertThat(9 - PqAnchorThresholdGuard.byzantineBudget(9)).isEqualTo(7);

    assertThatThrownBy(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 100L, 6), OptionalInt.empty()), 9))
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class);

    assertThatThrownBy(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 100L, 7), OptionalInt.empty()), 9))
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class);

    assertThatCode(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 100L, 5), OptionalInt.empty()), 9))
        .doesNotThrowAnyException();
  }

  @Test
  void theBoundAtFourValidatorsIsTwo() {
    assertThatThrownBy(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 30L, 3), OptionalInt.empty()), 4))
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("quorum for the 4 validators");

    assertThatCode(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 30L, 2), OptionalInt.empty()), 4))
        .doesNotThrowAnyException();
  }

  @Test
  void theEmergencyCeilingRescuesAnOtherwiseFatalSchedule() {
    // The way back from a bad activation must not be blocked by the guard that caught it.
    assertThatCode(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 21_600L, 5), OptionalInt.of(1)), N_LIVE))
        .doesNotThrowAnyException();
  }

  @Test
  void aCeilingAboveTheScheduleRescuesNothing() {
    // The ceiling can only ever lower. A ceiling of 9 over a fatal 5 leaves the 5 in force.
    assertThatThrownBy(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0, H + 21_600L, 5), OptionalInt.of(9)), N_LIVE))
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class);
  }

  @Test
  void anUncountableValidatorSetIsRefusedRatherThanAssumedSafe() {
    assertThatThrownBy(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    armed(Map.of(H, 0), OptionalInt.empty()), 0))
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("counted 0 validators");
  }

  @Test
  void inertWhenTheAnchorWasNeverConfigured() {
    // Chain 2800 as it stands today: a binary carrying this guard must behave exactly as before.
    assertThatCode(
            () ->
                PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
                    PqAnchorConfig.never(CHAIN_ID), 1))
        .doesNotThrowAnyException();
    assertThatCode(
            () -> PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(null, 7))
        .doesNotThrowAnyException();
  }

  @Test
  void inertWhenTheAnchorIsEmergencyDisarmed() {
    // A disarmed node enforces nothing, so a fatal schedule on it cannot stop anything and must not
    // stop the node from starting either. Refusing here would turn the disarm control into a brick.
    final PqAnchorConfig disarmed =
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0, H + 100L, 99), OptionalInt.empty(), true);
    assertThat(disarmed.anchorConfigured()).isTrue();
    assertThat(disarmed.everActive()).isFalse();
    assertThatCode(
            () -> PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(disarmed, N_LIVE))
        .doesNotThrowAnyException();
  }
}
