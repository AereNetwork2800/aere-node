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
 *
 * Aere Network notice (Apache-2.0 section 4(b)): this file was added by Aere Network, 2026-09-28 (D-433), as the regression
 * test of the ported upstream fixes hyperledger/besu ffe8104ee2 (GHSA-p4h2-gvh4-pv6j) and b7f1387cb4.
 */
package org.hyperledger.besu.ethereum.mainnet;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.GWei;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockDataGenerator;
import org.hyperledger.besu.ethereum.core.Withdrawal;

import java.util.Collections;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.units.bigints.UInt64;
import org.junit.jupiter.api.Test;

/**
 * AERE D-433: on a BFT chain (QBFT on 2800 and 28001, Shanghai active from genesis) withdrawals are not applicable, and the
 * BFT schedule installs NotApplicableWithdrawals while keeping Shanghai's WithdrawalsProcessor. Before the port the validator
 * returned true for anything, so a single Byzantine proposer could put withdrawals in a block and every honest Besu node would
 * credit them as native balance. The port (upstream ffe8104ee2) refuses a non-empty list and a withdrawals root other than the
 * empty trie root.
 */
class AereD433BftWithdrawalsTest {

  private static final WithdrawalsValidator V = new WithdrawalsValidator.NotApplicableWithdrawals();

  @Test
  void aByzantineWithdrawalListAndItsRootAreRefused() {
    final List<Withdrawal> injected =
        List.of(new Withdrawal(UInt64.valueOf(1), UInt64.valueOf(2), Address.fromHexString("0x000000000000000000000000000000000000c0de"), GWei.of(11)));
    assertThat(V.validateWithdrawals(Optional.of(injected))).withFailMessage("a non-empty withdrawal list was accepted").isFalse();
    final BlockDataGenerator gen = new BlockDataGenerator();
    final Block withRoot =
        gen.block(BlockDataGenerator.BlockOptions.create().setWithdrawals(Optional.of(injected)).setWithdrawalsRoot(Hash.ZERO));
    assertThat(V.validateWithdrawalsRoot(withRoot)).withFailMessage("a withdrawals root other than the empty trie was accepted").isFalse();
    // upstream b7f1387cb4: a root in the header with NO withdrawals field in the body is malformed, even when the root is the empty one
    final Block noBody = gen.block(BlockDataGenerator.BlockOptions.create().setWithdrawals(Optional.empty()).setWithdrawalsRoot(Hash.EMPTY_TRIE_HASH));
    assertThat(V.validateWithdrawalsRoot(noBody)).withFailMessage("a header root without body withdrawals was accepted").isFalse();
  }

  @Test
  void theEmptyFormsAreStillAccepted() {
    // positive control: the blocks the chain actually carries (empty list, empty-trie root) and pre-Shanghai (absent)
    assertThat(V.validateWithdrawals(Optional.of(Collections.emptyList()))).isTrue();
    assertThat(V.validateWithdrawals(Optional.empty())).isTrue();
    final BlockDataGenerator gen = new BlockDataGenerator();
    assertThat(
            V.validateWithdrawalsRoot(
                gen.block(
                    BlockDataGenerator.BlockOptions.create()
                        .setWithdrawals(Optional.of(Collections.emptyList()))
                        .setWithdrawalsRoot(Hash.EMPTY_TRIE_HASH))))
        .isTrue();
  }
}
