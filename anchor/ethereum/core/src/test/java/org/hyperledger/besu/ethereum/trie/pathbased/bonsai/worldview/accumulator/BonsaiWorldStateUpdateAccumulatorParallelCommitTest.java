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
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0015-aere-pq-fleet-2r-rekey-and-upstream-fixes.patch.
 */
package org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview.accumulator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.spy;

import org.hyperledger.besu.config.GenesisConfig;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.ExecutionContextTestFixture;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.cache.CodeCache;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview.BonsaiWorldState;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview.BonsaiWorldStateUpdateAccumulator;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview.MissingCodeException;
import org.hyperledger.besu.evm.internal.EvmConfiguration;
import org.hyperledger.besu.evm.worldstate.WorldUpdater;
import org.hyperledger.besu.plugin.services.storage.DataStorageFormat;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.IntStream;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

/**
 * Aere port of upstream 976ca7ea0bdb (#182) on the base 26.4.0: the accumulator commits the updated
 * accounts in parallel, and a task that fails (here on a missing code) is rethrown only once the
 * others are done, so that the reset of the caller cannot run while they still write.
 */
class BonsaiWorldStateUpdateAccumulatorParallelCommitTest {

  private static final String GENESIS_CONFIG =
      "/org/hyperledger/besu/ethereum/mainnet/parallelization/genesis-it.json";
  private static final Bytes CODE = Bytes.fromHexString("0x600160005500");
  private static final Hash CODE_HASH = Hash.hash(CODE);
  private static final Bytes NEW_CODE = Bytes.fromHexString("0x5b00");
  // enough updated accounts for the parallel commit to spread them over several threads
  private static final List<Address> ACCOUNTS =
      IntStream.rangeClosed(1, 96)
          .mapToObj(i -> Address.fromHexString("0xa0" + String.format("%038x", i)))
          .toList();
  private static final Address FAILING = ACCOUNTS.get(0);

  @Test
  void failedCommitTaskIsRethrownOnceTheOthersAreDone() {
    final ExecutionContextTestFixture ctx =
        ExecutionContextTestFixture.builder(GenesisConfig.fromResource(GENESIS_CONFIG))
            .dataStorageFormat(DataStorageFormat.BONSAI)
            .build();
    final BonsaiWorldState worldState = (BonsaiWorldState) ctx.getStateArchive().getWorldState();
    final WorldUpdater setup = worldState.updater();
    ACCOUNTS.forEach(address -> setup.createAccount(address, 1L, Wei.ONE).setCode(CODE));
    setup.commit();
    worldState.persist(null);
    assertThat(worldState.get(FAILING).getCodeHash()).isEqualTo(CODE_HASH);

    // once the commit starts, the prior code read of one account fails at once, the others take a
    // while
    final AtomicBoolean inCommit = new AtomicBoolean();
    final BonsaiWorldState world = spy(worldState);
    doAnswer(
            invocation -> {
              if (inCommit.get()) {
                if (FAILING.equals(invocation.getArgument(0))) {
                  throw new MissingCodeException(FAILING, CODE_HASH);
                }
                Thread.sleep(20);
              }
              return invocation.callRealMethod();
            })
        .when(world)
        .getCode(any(), any());
    final BonsaiWorldStateUpdateAccumulator accumulator =
        new BonsaiWorldStateUpdateAccumulator(
            world,
            (address, account) -> {},
            (address, slot) -> {},
            EvmConfiguration.DEFAULT,
            new CodeCache());
    ACCOUNTS.forEach(address -> accumulator.getAccount(address).setCode(NEW_CODE));
    inCommit.set(true);

    assertThatThrownBy(accumulator::commit).isInstanceOf(MissingCodeException.class);
    // a reset right now would clear everything: no task still writes
    assertThat(
            ACCOUNTS.stream()
                .skip(1)
                .filter(
                    address -> {
                      final var code = accumulator.getCodeToUpdate().get(address);
                      return code == null || !NEW_CODE.equals(code.getUpdated());
                    })
                .toList())
        .as("accounts still being written when the failure was rethrown")
        .isEmpty();
  }
}
