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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;

import java.util.Map;
import java.util.OptionalInt;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), D-470, pasul 4 (2026-10-01): the startup guards of section 2.3 that live in the node's constructor path,
 * each from the reason written for it, each with its pair.
 *
 * <ul>
 *   <li>AERE-PQC-ROUND-02 (beside FIN-02): H_fin set and H_r unset or above it refuses unless the confirmation names H_fin
 *       EXACTLY; the confirmation itself is refused on 2800 (decision H14: H_r comes first there); H_r at or below H_fin
 *       passes; H_fin unset passes whatever H_r says (L1);
 *   <li>AERE-PQC-ROUND-03: with H_r set, aere.pq.chainId must be the genesis chain id; inert without H_r (L1).
 * </ul>
 */
class PqCommitRoundGuardTest {

  private static final long NEVER = AerePqIdentity.NEVER;
  private static final long TESTNET = 28_001L;

  @AfterEach
  void tearDown() {
    System.clearProperty(PqFinalityLayersGuard.PROPERTY_ROUND_LATE_AFTER_FINALITY);
  }

  @Test
  void round02RefusesHfinWithoutHrUnlessTheConfirmationNamesHfinExactly() {
    assertThat(PqFinalityLayersGuard.roundRefusal(3_117_000L, NEVER, null, TESTNET))
        .as("28001 shape: H_fin armed, H_r unset, no confirmation")
        .hasValueSatisfying(r -> assertThat(r).startsWith(PqFinalityLayersGuard.CODE_ROUND_02).contains("unset"));
    assertThat(PqFinalityLayersGuard.roundRefusal(3_117_000L, 3_200_032L, null, TESTNET))
        .as("H_r above H_fin, no confirmation")
        .hasValueSatisfying(r -> assertThat(r).startsWith(PqFinalityLayersGuard.CODE_ROUND_02).contains("above it"));
    assertThat(PqFinalityLayersGuard.roundRefusal(3_117_000L, 3_200_032L, "3117000", TESTNET))
        .as("the confirmation EQUAL to H_fin lets the node start")
        .isEmpty();
    assertThat(PqFinalityLayersGuard.roundLateConfirmed(3_117_000L, 3_200_032L, "3117000", TESTNET)).isTrue();
    assertThat(PqFinalityLayersGuard.roundRefusal(3_117_000L, NEVER, "3117001", TESTNET))
        .as("a confirmation that names another height (copied from another chain) is refused")
        .hasValueSatisfying(r -> assertThat(r).contains("EQUAL"));
    assertThat(PqFinalityLayersGuard.roundRefusal(3_117_000L, NEVER, "trei", TESTNET))
        .hasValueSatisfying(r -> assertThat(r).contains("not a height"));
  }

  @Test
  void round02RefusesTheConfirmationOn2800() {
    assertThat(PqFinalityLayersGuard.roundRefusal(21_100_000L, NEVER, "21100000", 2_800L))
        .as("H14: on 2800 H_r comes before H_fin; the confirmation is never history there")
        .hasValueSatisfying(r -> assertThat(r).startsWith(PqFinalityLayersGuard.CODE_ROUND_02).contains("2800"));
    assertThat(PqFinalityLayersGuard.roundLateConfirmed(21_100_000L, NEVER, "21100000", 2_800L)).isFalse();
    assertThat(PqFinalityLayersGuard.roundRefusal(21_100_000L, NEVER, "21100000", TESTNET))
        .as("control: the very same values pass on another chain")
        .isEmpty();
  }

  @Test
  void round02IsInertWithoutHfinAndPassesWithHrAtOrBelowIt() {
    assertThat(PqFinalityLayersGuard.roundRefusal(NEVER, NEVER, null, 2_800L)).as("L1: 2800 today").isEmpty();
    assertThat(PqFinalityLayersGuard.roundRefusal(NEVER, 21_000_032L, null, 2_800L)).isEmpty();
    assertThat(PqFinalityLayersGuard.roundRefusal(21_100_000L, 21_000_032L, null, 2_800L))
        .as("2800's order (H_r before H_fin): nothing to confirm")
        .isEmpty();
    assertThat(PqFinalityLayersGuard.roundRefusal(21_100_000L, 21_100_000L, null, 2_800L)).isEmpty();
    assertThat(PqFinalityLayersGuard.roundLateConfirmed(21_100_000L, 21_000_032L, "21100000", TESTNET))
        .as("no history line when H_r already came first")
        .isFalse();
  }

  @Test
  void round02ThroughTheSystemConfiguration() {
    // 2026-10-09 (1(b) step 11): verifyRoundOrAbort takes the anchor configuration itself; an ARMED one without H_r is
    // the 28001 shape this probe always measured (H_r unset), so the guard is reached exactly as before
    final PqAnchorConfig armedWithoutHr =
        new PqAnchorConfig(TESTNET, 1_000L, Map.of(1_000L, 3), OptionalInt.empty(), false);
    assertThat(armedWithoutHr.everActive()).as("control: the anchor is in force, so ROUND-02 is not lifted").isTrue();
    assertThat(armedWithoutHr.commitRoundBlock()).isEqualTo(PqAnchorConfig.NEVER);
    assertThatThrownBy(() -> PqFinalityLayersGuard.verifyRoundOrAbort(3_117_000L, armedWithoutHr, TESTNET))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(PqFinalityLayersGuard.CODE_ROUND_02);
    System.setProperty(PqFinalityLayersGuard.PROPERTY_ROUND_LATE_AFTER_FINALITY, "3117000");
    PqFinalityLayersGuard.verifyRoundOrAbort(3_117_000L, armedWithoutHr, TESTNET);
    assertThat(PqFinalityLayersGuard.lateAfterFinalityFromSystemConfig()).isEqualTo("3117000");
  }

  @Test
  void round03RefusesAPqChainIdOtherThanTheGenesisOnceHrIsSet() {
    final PqAnchorConfig base =
        new PqAnchorConfig(28_001L, 1_000L, Map.of(1_000L, 3), OptionalInt.empty(), false, OptionalInt.empty(), OptionalInt.empty(), 1_005L);
    final PqAnchorConfig armed = base.withCommitRoundBlock(1_100L);
    assertThat(armed.roundChainIdRefusal(28_001L)).as("the same chain id passes").isEmpty();
    assertThat(armed.roundChainIdRefusal(2_800L))
        .hasValueSatisfying(r -> assertThat(r).startsWith(PqAnchorConfig.REFUSAL_ROUND_03).contains("2800"));
    assertThat(base.roundChainIdRefusal(2_800L))
        .as("L1: without H_r the guard is inert, whatever the chain ids")
        .isEmpty();
  }
}
