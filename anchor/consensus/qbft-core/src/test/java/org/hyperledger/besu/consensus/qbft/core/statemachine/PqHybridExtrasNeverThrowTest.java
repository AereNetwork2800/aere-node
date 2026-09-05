/*
 * Copyright contributors to Hyperledger Besu.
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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.HybridSealSupport;

import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * D-334 (2026-09-03): a hybrid configuration the node cannot read must cost the node its SLH-DSA
 * contribution, never its vote. The loader throws (the defect is real and named); the state
 * machine's helper returns an empty list instead of letting that exception reach the QBFT event
 * loop. Both halves are asserted, so the test cannot pass by the configuration being silently
 * ignored.
 */
public class PqHybridExtrasNeverThrowTest {

  private static final String[] PROPS = {
    HybridSealSupport.PROPERTY_SCHEDULE,
    HybridSealSupport.PROPERTY_REGISTRY,
    HybridSealSupport.PROPERTY_ATTACH_BLOCK
  };

  @BeforeEach
  public void plantAnUnreadableRegistry() {
    HybridSealSupport.resetForTesting();
    System.setProperty(HybridSealSupport.PROPERTY_SCHEDULE, "10:falcon-512+slh-dsa-sha2-128s");
    System.setProperty(
        HybridSealSupport.PROPERTY_REGISTRY, "/nonexistent/aere-d334/hibrid-1.properties");
  }

  @AfterEach
  public void cleanUp() {
    for (final String p : PROPS) {
      System.clearProperty(p);
    }
    HybridSealSupport.resetForTesting();
  }

  @Test
  public void theLoaderNamesTheDefect() {
    assertThatThrownBy(HybridSealSupport::instance)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("AERE-PQC-HYBRID-CONF-04");
  }

  @Test
  public void theStateMachineHelperReturnsEmptyInsteadOfThrowing() {
    assertThat(QbftRound.hybridExtrasOrEmpty(31L, Bytes32.ZERO)).isEmpty();
  }
}
