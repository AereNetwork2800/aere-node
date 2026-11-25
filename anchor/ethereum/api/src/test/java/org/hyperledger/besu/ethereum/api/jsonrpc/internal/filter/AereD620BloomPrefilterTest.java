/*
 * Copyright contributors to the Aere Network.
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
package org.hyperledger.besu.ethereum.api.jsonrpc.internal.filter;

import static java.util.Collections.emptyList;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.LogsBloomFilter;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.parameters.BlockParameter;
import org.hyperledger.besu.ethereum.api.query.BlockchainQueries;
import org.hyperledger.besu.ethereum.api.query.LogsQuery;
import org.hyperledger.besu.ethereum.chain.BlockAddedEvent;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.LogWithMetadata;
import org.hyperledger.besu.ethereum.eth.transactions.TransactionPool;

import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * AERE D-620 (2026-11-12), GHSA-p6f8-q9mp-7mj9: upstream dc62887182c5 adds a bloom pre-filter to FilterManager.recordBlockEvent, which runs
 * on the block import path, and ships no test for it. These two tests pin it: a log filter whose address the block's logs bloom cannot
 * contain is not scanned at all (the event deliberately carries a log of that address, so a scan WOULD match it), and a filter whose
 * address the bloom does contain still receives the log (the pre-filter never drops a real match).
 */
@ExtendWith(MockitoExtension.class)
public class AereD620BloomPrefilterTest {

  private static final Address WATCHED =
      Address.fromHexString("0x00000000000000000000000000000000000000aa");

  @Mock private Blockchain blockchain;
  @Mock private BlockchainQueries blockchainQueries;
  @Mock private TransactionPool transactionPool;
  private FilterManager filterManager;

  @BeforeEach
  public void setUp() {
    when(blockchainQueries.getBlockchain()).thenReturn(blockchain);
    filterManager =
        new FilterManagerBuilder()
            .blockchainQueries(blockchainQueries)
            .transactionPool(transactionPool)
            .build();
  }

  @Test
  public void aFilterWhoseAddressTheBlockBloomCannotContainIsNotScanned() {
    final String filterId = installWatchingFilter();
    recordBlockWithBloom(LogsBloomFilter.empty());

    assertThat(filterManager.logsChanges(filterId)).isEmpty();
  }

  @Test
  public void aFilterWhoseAddressIsInTheBlockBloomStillReceivesTheLog() {
    final String filterId = installWatchingFilter();
    recordBlockWithBloom(LogsBloomFilter.builder().insertBytes(WATCHED.getBytes()).build());

    assertThat(filterManager.logsChanges(filterId)).hasSize(1);
  }

  private String installWatchingFilter() {
    return filterManager.installLogFilter(
        BlockParameter.LATEST, BlockParameter.LATEST, new LogsQuery(List.of(WATCHED), emptyList()));
  }

  private void recordBlockWithBloom(final LogsBloomFilter bloom) {
    final Block block =
        new Block(
            new BlockHeaderTestFixture().number(3L).logsBloom(bloom).buildHeader(),
            BlockBody.empty());
    final LogWithMetadata logOfWatched =
        new LogWithMetadata(
            0, 3L, block.getHash(), 0L, Hash.ZERO, 0, WATCHED, Bytes.EMPTY, emptyList(), false);
    filterManager.recordBlockEvent(
        BlockAddedEvent.createForHeadAdvancement(block, List.of(logOfWatched), emptyList()));
  }
}
