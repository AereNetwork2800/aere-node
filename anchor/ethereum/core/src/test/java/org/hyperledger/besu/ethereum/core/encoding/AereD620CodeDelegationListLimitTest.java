/*
 * Copyright contributors to Besu.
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
package org.hyperledger.besu.ethereum.core.encoding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.ethereum.GasLimitCalculator;
import org.hyperledger.besu.evm.gascalculator.GasCalculator;

import org.junit.jupiter.api.Test;

/**
 * AERE D-620 fg6x (2026-12-18, GHSA-fg6x-vrrf-7qff, upstream a154a53ceeac adapted): the longest EIP-7702 authorization list a
 * transaction received from a peer may carry, derived from the fork's gas rules. Our base has no intrinsic gas cap, so the bound is the
 * block gas limit and the transaction gas cap. Chain 2800 runs Osaka (EIP-7825: 16,777,216 gas per transaction) with a block gas limit of
 * 2^53 - 1, and an authorization costs 25,000 gas, so no valid transaction can carry more than 671 authorizations.
 */
class AereD620CodeDelegationListLimitTest {
  private static final long CHAIN_2800_BLOCK_GAS_LIMIT = 9_007_199_254_740_991L;
  private static final long OSAKA_TRANSACTION_GAS_CAP = 16_777_216L;
  private static final long COST_PER_AUTHORIZATION = 25_000L;

  private static CodeDelegationListLimit limit(
      final long costPerAuthorization, final long transactionGasCap, final long blockGasLimit) {
    final GasCalculator gasCalculator = mock(GasCalculator.class);
    when(gasCalculator.delegateCodeGasCost(1)).thenReturn(costPerAuthorization);
    final GasLimitCalculator gasLimitCalculator = mock(GasLimitCalculator.class);
    when(gasLimitCalculator.transactionGasLimitCap()).thenReturn(transactionGasCap);
    return CodeDelegationListLimit.forFork(gasCalculator, gasLimitCalculator, blockGasLimit);
  }

  @Test
  void osakaOnChain2800AllowsAtMost671Authorizations() {
    final CodeDelegationListLimit osaka =
        limit(COST_PER_AUTHORIZATION, OSAKA_TRANSACTION_GAS_CAP, CHAIN_2800_BLOCK_GAS_LIMIT);

    assertThat(osaka.maxCodeDelegations(OSAKA_TRANSACTION_GAS_CAP)).isEqualTo(671);
    // a gas limit above the cap (invalid anyway) cannot buy a longer list
    assertThat(osaka.maxCodeDelegations(Long.MAX_VALUE)).isEqualTo(671);
    // a negative long is a gas limit above 2^63, read as unsigned: still the cap
    assertThat(osaka.maxCodeDelegations(-1L)).isEqualTo(671);
    assertThat(osaka.maxCodeDelegations(25_000L)).isEqualTo(1);
    assertThat(osaka.maxCodeDelegations(24_999L)).isEqualTo(0);
  }

  @Test
  void withoutATransactionCapTheBlockGasLimitBounds() {
    final CodeDelegationListLimit prague = limit(COST_PER_AUTHORIZATION, Long.MAX_VALUE, 30_000_000L);

    assertThat(prague.maxCodeDelegations(Long.MAX_VALUE)).isEqualTo(1_200);
    assertThat(prague.maxCodeDelegations(30_000_000L)).isEqualTo(1_200);
  }

  @Test
  void aForkThatChargesNothingPredatesEip7702AndAcceptsNoList() {
    assertThat(limit(0L, OSAKA_TRANSACTION_GAS_CAP, CHAIN_2800_BLOCK_GAS_LIMIT).maxCodeDelegations(Long.MAX_VALUE))
        .isEqualTo(0);
  }

  @Test
  void aTransitionTakesTheLongerOfTheTwoLists() {
    final CodeDelegationListLimit prague = limit(COST_PER_AUTHORIZATION, Long.MAX_VALUE, 30_000_000L);
    final CodeDelegationListLimit osaka =
        limit(COST_PER_AUTHORIZATION, OSAKA_TRANSACTION_GAS_CAP, 30_000_000L);

    assertThat(osaka.or(prague).maxCodeDelegations(Long.MAX_VALUE)).isEqualTo(1_200);
    assertThat(prague.or(osaka).maxCodeDelegations(Long.MAX_VALUE)).isEqualTo(1_200);
  }

  @Test
  void unlimitedIsUnlimited() {
    assertThat(CodeDelegationListLimit.UNLIMITED.maxCodeDelegations(0L)).isEqualTo(Integer.MAX_VALUE);
  }
}
