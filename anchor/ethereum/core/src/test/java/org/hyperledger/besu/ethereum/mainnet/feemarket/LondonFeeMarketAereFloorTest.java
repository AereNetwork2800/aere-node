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
package org.hyperledger.besu.ethereum.mainnet.feemarket;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.feemarket.TransactionPriceCalculator;

import java.util.Optional;

import org.junit.jupiter.api.Test;

/**
 * Tests for the AERE fork-gated base-fee floor in {@link LondonFeeMarket}.
 *
 * <p>Proves: (a) fork UNSET is byte-behaviour-identical to upstream London (empty blocks decay to /
 * stay at the legacy 7-wei floor, no 1-Gwei clamp); (b) once the fork block N is set with a 1-Gwei
 * floor, empty blocks at/after N floor at EXACTLY 1 Gwei and never below; (c) the jump to >= 1 Gwei
 * happens exactly at block N (block N-1 is still legacy); (d) an over-target block still rises above
 * 1 Gwei via the normal EIP-1559 formula.
 */
public class LondonFeeMarketAereFloorTest {

  private static final long ONE_GWEI = 1_000_000_000L;
  private static final long GAS_TARGET = 15_000_000L;
  private static final long FORK_BLOCK = 100L;

  /** London fee market with an explicit AERE floor-fork configuration (bypasses global JVM config). */
  private static LondonFeeMarket market(final long aereForkBlock, final long aereFloorValueWei) {
    return new LondonFeeMarket(
        TransactionPriceCalculator.eip1559(),
        0L, // londonForkBlockNumber (kept off the tested block range)
        Optional.empty(),
        aereForkBlock,
        aereFloorValueWei);
  }

  // (a) UNSET fork => byte-identical to upstream: empty blocks decay to and stay at 7 wei, and no
  // value is ever clamped up to 1 Gwei.
  @Test
  public void forkUnset_emptyBlocksDecayToSevenWei_noClampToOneGwei() {
    final LondonFeeMarket unset = market(Long.MAX_VALUE, ONE_GWEI);

    // Decay many empty blocks from well above the floor: must settle at EXACTLY 7 wei.
    Wei baseFee = Wei.of(10_000L);
    for (int i = 0; i < 400; i++) {
      baseFee = unset.computeBaseFee(500L + i, baseFee, 0L, GAS_TARGET);
    }
    assertThat(baseFee).isEqualTo(Wei.of(7L));

    // Once at 7 wei it stays at 7 wei (never below), never jumps to 1 Gwei.
    assertThat(unset.computeBaseFee(9_000L, Wei.of(7L), 0L, GAS_TARGET)).isEqualTo(Wei.of(7L));

    // A mid-range empty-block value is NOT clamped up (proves the fork is a genuine no-op):
    // 1000 - 1000/8 = 1000 - 125 = 875 wei.
    assertThat(unset.computeBaseFee(9_000L, Wei.of(1_000L), 0L, GAS_TARGET))
        .isEqualTo(Wei.of(875L));
  }

  // (b) Fork ACTIVE => empty blocks at/after N floor at EXACTLY 1 Gwei and never drop below.
  @Test
  public void forkActive_emptyBlocksFloorAtExactlyOneGwei_neverBelow() {
    final LondonFeeMarket forked = market(FORK_BLOCK, ONE_GWEI);

    // Sanity: raw EIP-1559 decrease from 1 Gwei on an empty block would be 875M; clamp pins it.
    assertThat(forked.computeBaseFee(FORK_BLOCK + 1, Wei.of(ONE_GWEI), 0L, GAS_TARGET))
        .isEqualTo(Wei.of(ONE_GWEI));

    // Many consecutive empty blocks after the fork: stays EXACTLY at 1 Gwei each block.
    Wei baseFee = Wei.of(ONE_GWEI);
    for (int i = 0; i < 50; i++) {
      baseFee = forked.computeBaseFee(FORK_BLOCK + 1 + i, baseFee, 0L, GAS_TARGET);
      assertThat(baseFee).isEqualTo(Wei.of(ONE_GWEI));
    }

    // Even a pathologically low parent baseFee (7 wei) is clamped up to exactly 1 Gwei post-fork.
    assertThat(forked.computeBaseFee(FORK_BLOCK + 500, Wei.of(7L), 0L, GAS_TARGET))
        .isEqualTo(Wei.of(ONE_GWEI));
  }

  // (c) The jump to >= 1 Gwei happens exactly at the fork block N (N-1 is still legacy).
  @Test
  public void forkActivation_jumpHappensExactlyAtForkBlock() {
    final LondonFeeMarket forked = market(FORK_BLOCK, ONE_GWEI);

    // Block N-1 is pre-fork: legacy behaviour, a 7-wei empty-block parent stays at 7 wei.
    assertThat(forked.computeBaseFee(FORK_BLOCK - 1, Wei.of(7L), 0L, GAS_TARGET))
        .isEqualTo(Wei.of(7L));

    // Block N itself jumps to >= 1 Gwei even though the parent baseFee was only 7 wei.
    final Wei atForkBlock = forked.computeBaseFee(FORK_BLOCK, Wei.of(7L), 0L, GAS_TARGET);
    assertThat(atForkBlock).isEqualTo(Wei.of(ONE_GWEI));
    assertThat(atForkBlock.greaterOrEqualThan(Wei.of(ONE_GWEI))).isTrue();
  }

  // (d) An over-target (active) block still rises above 1 Gwei via the normal EIP-1559 formula,
  // and the clamp does not distort above-floor values (identical to the unset market's raw result).
  @Test
  public void forkActive_overTargetBlockRisesAboveOneGweiNormally() {
    final LondonFeeMarket forked = market(FORK_BLOCK, ONE_GWEI);
    final LondonFeeMarket unset = market(Long.MAX_VALUE, ONE_GWEI);

    final long parentGasUsed = 2 * GAS_TARGET; // over target => baseFee increases
    final Wei parent = Wei.of(ONE_GWEI);

    // EIP-1559 rise: 1Gwei + 1Gwei * (2T - T)/T / 8 = 1Gwei + 1Gwei/8 = 1_125_000_000 wei.
    final Wei rose = forked.computeBaseFee(FORK_BLOCK + 5, parent, parentGasUsed, GAS_TARGET);
    assertThat(rose).isEqualTo(Wei.of(1_125_000_000L));
    assertThat(rose.greaterOrEqualThan(Wei.of(ONE_GWEI))).isTrue();
    assertThat(rose).isNotEqualTo(Wei.of(ONE_GWEI)); // strictly above the floor

    // Above-floor values are unaffected by the clamp: identical to the unset (no-op) market.
    assertThat(rose)
        .isEqualTo(unset.computeBaseFee(FORK_BLOCK + 5, parent, parentGasUsed, GAS_TARGET));
  }
}
