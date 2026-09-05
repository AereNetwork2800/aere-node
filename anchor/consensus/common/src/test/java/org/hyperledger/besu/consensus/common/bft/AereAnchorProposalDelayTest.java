/*
 * Copyright contributors to Aere Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in
 * compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is
 * distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing permissions and limitations under the
 * License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;
import java.util.OptionalInt;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * D-337 (2026-09-04): the extra wait before a proposal at an ANCHOR height, and only there.
 *
 * <p>The measured defect: with the hybrid certificate live on chain 2800 the proposal timer fired
 * before the sixth SLH-DSA seal of the parent arrived, the producer refused, and eleven of twelve
 * anchors paid the four-second round-change timeout. The fix is local timing, so the pinned
 * properties are exactly two: the value is refused when it is nonsense (a bad delay must stop the
 * node at start, not surprise the state machine), and it is added at anchor heights ONLY, so an
 * ordinary block is never slowed by a millisecond.
 */
class AereAnchorProposalDelayTest {

  @BeforeEach
  @AfterEach
  void clean() {
    System.clearProperty(AereAnchorProposalDelay.PROPERTY);
    AereAnchorProposalDelay.forgetForTesting();
    PqAnchorProducer.useConfigForTesting(null);
  }

  @Test
  void unsetMeansExactlyTodaysBehaviour() {
    assertThat(AereAnchorProposalDelay.configuredMillis()).isZero();
    assertThat(AereAnchorProposalDelay.millisFor(13_014_016L)).isZero();
  }

  @Test
  void nonsenseIsRefused() {
    assertThatThrownBy(() -> AereAnchorProposalDelay.parse("later"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("AERE-PQC-ANCHOR-CONF-05");
    assertThatThrownBy(() -> AereAnchorProposalDelay.parse("-1"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("outside");
    assertThatThrownBy(() -> AereAnchorProposalDelay.parse("5001"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("outside");
    assertThat(AereAnchorProposalDelay.parse("1200")).isEqualTo(1200L);
    assertThat(AereAnchorProposalDelay.parse(null)).isZero();
    assertThat(AereAnchorProposalDelay.parse("  ")).isZero();
  }

  @Test
  void theWaitAppliesAtAnchorHeightsAndNowhereElse() {
    // the live shape of chain 2800: anchors from 13,014,000, every 32nd block
    final PqAnchorConfig cfg =
        new PqAnchorConfig(
            2800L,
            13_014_000L,
            Map.of(13_014_000L, 6),
            OptionalInt.empty(),
            false,
            OptionalInt.empty(),
            OptionalInt.of(32),
            13_014_000L);
    PqAnchorProducer.useConfigForTesting(cfg);
    System.setProperty(AereAnchorProposalDelay.PROPERTY, "1200");
    AereAnchorProposalDelay.forgetForTesting();

    assertThat(AereAnchorProposalDelay.configuredMillis()).isEqualTo(1200L);
    assertThat(cfg.anchorAppliesAt(13_014_032L)).isTrue();
    assertThat(AereAnchorProposalDelay.millisFor(13_014_032L)).isEqualTo(1200L);

    // the parent of an anchor, and an ordinary block: not a millisecond
    assertThat(AereAnchorProposalDelay.millisFor(13_014_031L)).isZero();
    assertThat(AereAnchorProposalDelay.millisFor(13_014_033L)).isZero();
    // below the activation height nothing is an anchor
    assertThat(AereAnchorProposalDelay.millisFor(13_013_968L)).isZero();
  }

  @Test
  void aChainWithoutAnAnchorNeverWaits() {
    PqAnchorProducer.useConfigForTesting(PqAnchorConfig.never(2800L));
    System.setProperty(AereAnchorProposalDelay.PROPERTY, "1200");
    AereAnchorProposalDelay.forgetForTesting();
    assertThat(AereAnchorProposalDelay.millisFor(13_014_032L)).isZero();
    assertThat(AereAnchorProposalDelay.millisFor(1L)).isZero();
  }
}
