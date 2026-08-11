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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;
import java.util.OptionalInt;

import org.junit.jupiter.api.Test;

/**
 * AERE OPTIUNI-URGENTA: the arithmetic the two anchor emergency controls stand on.
 *
 * <p>The property that matters is not "the ceiling works". It is that the ceiling can only ever go
 * ONE WAY. A control an operator reaches for at three in the morning to restart a stalled chain must
 * not be capable of stopping one, so a ceiling ABOVE the scheduled threshold has to be inert rather
 * than raising it. That is asserted here in both directions, and the announcement predicate is
 * asserted alongside it, because a shout that fires when the control is doing nothing trains people
 * to ignore the log.
 */
class PqAnchorEmergencyConfigTest {

  private static final long CHAIN_ID = 2800L;
  private static final long H = 1_000L;

  private PqAnchorConfig config(final OptionalInt ceiling, final boolean disabled) {
    return new PqAnchorConfig(
        CHAIN_ID, H, Map.of(H, 0, H + 100L, 3, H + 200L, 5), ceiling, disabled);
  }

  @Test
  void ceilingLowersTheThreshold() {
    final PqAnchorConfig capped = config(OptionalInt.of(1), false);
    assertThat(capped.scheduledMinSealsAt(H + 250L)).isEqualTo(5);
    assertThat(capped.minSealsAt(H + 250L)).isEqualTo(1);
  }

  @Test
  void ceilingCanNeverRaiseTheThreshold() {
    final PqAnchorConfig capped = config(OptionalInt.of(99), false);
    // Scheduled 0, 3 and 5 at the three steps; a ceiling of 99 must change NONE of them.
    assertThat(capped.minSealsAt(H)).isEqualTo(0);
    assertThat(capped.minSealsAt(H + 100L)).isEqualTo(3);
    assertThat(capped.minSealsAt(H + 250L)).isEqualTo(5);
    assertThat(capped.minSealsAt(H + 250L)).isEqualTo(capped.scheduledMinSealsAt(H + 250L));
  }

  @Test
  void ceilingOfZeroRemovesTheThresholdEntirely() {
    final PqAnchorConfig capped = config(OptionalInt.of(0), false);
    assertThat(capped.minSealsAt(H + 250L)).isZero();
  }

  @Test
  void theAnnouncementFiresOnlyWhereTheCeilingActuallyLowersSomething() {
    final PqAnchorConfig capped = config(OptionalInt.of(3), false);
    // Below H nothing is active at all, so there is nothing to announce.
    assertThat(capped.emergencyCeilingLowersAt(H - 1L)).isFalse();
    // At H the schedule asks for 0; a ceiling of 3 is carrying no weight there.
    assertThat(capped.emergencyCeilingLowersAt(H)).isFalse();
    // At H+100 the schedule asks for exactly 3; still no weight.
    assertThat(capped.emergencyCeilingLowersAt(H + 100L)).isFalse();
    // At H+200 the schedule asks for 5 and the ceiling holds it at 3. THAT is worth a line.
    assertThat(capped.emergencyCeilingLowersAt(H + 250L)).isTrue();
  }

  @Test
  void noCeilingMeansNoAnnouncementAnywhere() {
    final PqAnchorConfig plain = config(OptionalInt.empty(), false);
    assertThat(plain.emergencyCeilingLowersAt(H + 250L)).isFalse();
    assertThat(plain.minSealsCeiling()).isEmpty();
  }

  @Test
  void disarmedIsNotTheSameStateAsNeverConfigured() {
    final PqAnchorConfig disarmed = config(OptionalInt.empty(), true);
    assertThat(disarmed.disabled()).isTrue();
    assertThat(disarmed.anchorConfigured()).isTrue();
    assertThat(disarmed.everActive()).isFalse();
    assertThat(disarmed.activeAt(H + 500L)).isFalse();

    final PqAnchorConfig never = PqAnchorConfig.never(CHAIN_ID);
    assertThat(never.disabled()).isFalse();
    assertThat(never.anchorConfigured()).isFalse();
    assertThat(never.everActive()).isFalse();
  }

  @Test
  void aDisarmedNodeStillEnforcesNothingEvenWhereTheScheduleIsHighest() {
    final PqAnchorConfig disarmed = config(OptionalInt.empty(), true);
    assertThat(disarmed.activeAt(H + 250L)).isFalse();
    // The announcement predicate is gated on activeAt, so a disarmed node announces the DISARM and
    // not, additionally, a ceiling that is no longer reachable.
    assertThat(disarmed.emergencyCeilingLowersAt(H + 250L)).isFalse();
  }

  @Test
  void aNegativeCeilingIsRefusedRatherThanClampedSilently() {
    assertThatThrownBy(
            () ->
                new PqAnchorConfig(
                    CHAIN_ID, H, Map.of(H, 3), OptionalInt.of(-1), false))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("must not be negative");
  }
}
