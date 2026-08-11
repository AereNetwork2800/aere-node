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
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.CHAIN_ID;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.H;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.parentHeader;

import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.util.Map;
import java.util.OptionalInt;

import org.junit.jupiter.api.Test;

/**
 * AERE OPTIUNI-URGENTA: the rule whose entire job is to be impossible to ignore.
 *
 * <p>The one property that must hold on every path is that it CANNOT REJECT. It is placed first in
 * the QBFT header ruleset precisely because a rule that always returns true cannot change the
 * verdict of a conjunction, and that claim has to be asserted rather than assumed, including for a
 * header it has never seen before and for a null parent.
 */
class PqEmergencyShoutRuleTest {

  private PqEmergencyShoutRule rule(final boolean disabled, final OptionalInt ceiling) {
    return new PqEmergencyShoutRule(
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0, H + 100L, 5), ceiling, disabled));
  }

  @Test
  void acceptsEveryHeaderWhenNothingIsOverridden() {
    final PqEmergencyShoutRule r = rule(false, OptionalInt.empty());
    for (final long n : new long[] {0L, 1L, H - 1L, H, H + 100L, H + 1_000_000L}) {
      final BlockHeader header = parentHeader(n);
      assertThat(r.validate(header, parentHeader(Math.max(0L, n - 1L)))).isTrue();
    }
  }

  @Test
  void acceptsEveryHeaderWhenTheAnchorIsDisarmed() {
    final PqEmergencyShoutRule r = rule(true, OptionalInt.empty());
    assertThat(r.validate(parentHeader(H + 5L), parentHeader(H + 4L))).isTrue();
    // Twice at the same height: the second call is the bounded one, and it must still accept.
    assertThat(r.validate(parentHeader(H + 5L), parentHeader(H + 4L))).isTrue();
  }

  @Test
  void acceptsEveryHeaderWhenTheThresholdIsCapped() {
    final PqEmergencyShoutRule r = rule(false, OptionalInt.of(1));
    assertThat(r.validate(parentHeader(H + 150L), parentHeader(H + 149L))).isTrue();
  }

  @Test
  void acceptsEvenWithoutAParent() {
    final PqEmergencyShoutRule r = rule(true, OptionalInt.of(0));
    assertThat(r.validate(parentHeader(H + 150L), null)).isTrue();
  }

  @Test
  void isPartOfLightValidationSoTheAnnouncementIsHeardOnEveryPath() {
    assertThat(rule(true, OptionalInt.empty()).includeInLightValidation()).isTrue();
  }
}
