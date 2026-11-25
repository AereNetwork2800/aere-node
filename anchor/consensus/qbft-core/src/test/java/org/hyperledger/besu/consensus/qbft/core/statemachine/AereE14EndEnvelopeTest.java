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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE AIP-22 stage E (b), package E14 (written 2026-11-17; draft 10.2 "Ending stage E"): the envelope class of D-454 is
 * kept for EVERY height judged with the envelope, below H_e and from the end height. Under (b) dropping both heights after
 * the end height is safe only because of this (10.2): without the class, an end height would reopen D-454 and D-550 at every
 * height from it. The class asks {@link AereEnvelopeClass#computedAt}, which asks the one predicate {@link
 * AerePqEcdsaFree#active}; this probe reads it at the four edges of the interval.
 */
public class AereE14EndEnvelopeTest {

  private static final long H_E = 7_000L;
  private static final long END = 9_000L;

  @BeforeEach
  public void arm() {
    AerePqEcdsaFree.uninstall();
  }

  @AfterEach
  public void disarm() {
    AerePqEcdsaFree.uninstall();
  }

  @Test
  public void theClassOfD454IsComputedBelowHeAndAgainFromTheEndHeight() {
    AerePqEcdsaFree.install(H_E);
    AerePqEcdsaFree.installEnd(END);
    assertThat(AereEnvelopeClass.computedAt(H_E - 1)).as("below H_e").isTrue();
    assertThat(AereEnvelopeClass.computedAt(H_E)).as("at H_e: the quotas of stage E").isFalse();
    assertThat(AereEnvelopeClass.computedAt(END - 1)).as("the last height of stage E").isFalse();
    assertThat(AereEnvelopeClass.computedAt(END)).as("at the end height: the class again").isTrue();
    assertThat(AereEnvelopeClass.computedAt(END + 12_345L)).as("after the end height").isTrue();
  }

  @Test
  public void controlWithTheEndUnsetTheClassIsNeverComputedAgainFromHe() {
    AerePqEcdsaFree.install(H_E);
    assertThat(AereEnvelopeClass.computedAt(H_E - 1)).isTrue();
    assertThat(AereEnvelopeClass.computedAt(END)).as("E06-E11 form: no end").isFalse();
    assertThat(AereEnvelopeClass.computedAt(END + 12_345L)).isFalse();
  }
}
