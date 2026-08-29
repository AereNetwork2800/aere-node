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
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.H;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.extraData;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.header;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.parentHeader;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.util.Collections;

import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;

/**
 * The retirement of the legacy log-only Falcon rule at H.
 *
 * <p>The retirement is only worth anything if the gate precedes EVERY state touch, otherwise a node
 * past H would still be paying for a rule that contributes nothing and still reading historical
 * world state it may not have. So the test does not merely assert the return value, which is {@code
 * true} on both sides of the gate and therefore proves nothing on its own: it asserts that above the
 * retirement height the protocol context is never touched at all, and that below it, it is.
 */
public class FalconSealValidationRuleRetirementTest {

  private ProtocolContext context() {
    return mock(ProtocolContext.class, withSettings().strictness(Strictness.LENIENT));
  }

  private BlockHeader headerAt(final long number) {
    return header(
        number, parentHeader(number - 1L).getHash(), extraData(Bytes32.ZERO, Collections.emptyList()));
  }

  @Test
  public void theDefaultConstructorNeverRetires() {
    assertThat(new FalconSealValidationRule().toString()).contains("retiresAt=NEVER");
    assertThat(new FalconSealValidationRule(H).toString()).contains("retiresAt=" + H);
  }

  @Test
  public void atAndAboveTheRetirementHeightNothingIsTouchedAtAll() {
    final FalconSealValidationRule rule = new FalconSealValidationRule(H);
    for (final long number : new long[] {H, H + 1L, H + 5000L}) {
      final ProtocolContext protocolContext = context();
      assertThat(rule.validate(headerAt(number), parentHeader(number - 1L), protocolContext))
          .isTrue();
      verifyNoInteractions(protocolContext);
    }
  }

  @Test
  public void belowTheRetirementHeightTheRuleStillRunsExactlyAsBefore() {
    final FalconSealValidationRule rule = new FalconSealValidationRule(H);
    final ProtocolContext protocolContext = context();
    // Log-only baseline: it returns true, as it always has, including on its own error paths. That
    // is precisely why it is being replaced rather than promoted, and precisely why leaving it in
    // place below H is safe.
    assertThat(rule.validate(headerAt(H - 1L), parentHeader(H - 2L), protocolContext)).isTrue();
    verify(protocolContext, atLeastOnce()).getConsensusContext(any());
  }
}
