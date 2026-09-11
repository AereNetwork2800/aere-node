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
package org.hyperledger.besu.ethereum.api.query;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.MiningConfiguration;
import org.hyperledger.besu.ethereum.core.MutableWorldState;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSchedule;
import org.hyperledger.besu.ethereum.worldstate.WorldStateArchive;
import org.hyperledger.besu.ethereum.trie.pathbased.common.provider.WorldStateQueryParams;

import java.util.Optional;

import org.junit.jupiter.api.Test;

/**
 * AERE D-109: a query against a block that has just become the chain head can find no world state
 * for a few milliseconds. {@link BlockchainQueries#getAndMapWorldState(Hash, java.util.function.Function)}
 * must look again (a bounded number of times) near the head, and must NOT retry for old blocks,
 * where an empty result is the state window closing.
 */
public class AereHeadStateRetryTest {

  private static final Hash HASH = Hash.fromHexStringLenient("0x1234");

  private static BlockHeader headerAt(final long number) {
    final BlockHeader header = mock(BlockHeader.class);
    when(header.getNumber()).thenReturn(number);
    when(header.getHash()).thenReturn(HASH);
    when(header.getBlockHash()).thenReturn(HASH);
    when(header.getStateRoot()).thenReturn(Hash.EMPTY_TRIE_HASH);
    when(header.getParentHash()).thenReturn(Hash.ZERO);
    when(header.toLogString()).thenReturn("#" + number);
    return header;
  }

  private static BlockchainQueries queries(
      final Blockchain blockchain, final WorldStateArchive archive) {
    return new BlockchainQueries(
        mock(ProtocolSchedule.class), blockchain, archive, MiningConfiguration.newDefault());
  }

  @Test
  public void headBlockStateThatAppearsOnSecondLookIsReturned() {
    final Blockchain blockchain = mock(Blockchain.class);
    final WorldStateArchive archive = mock(WorldStateArchive.class);
    final BlockHeader head = headerAt(1000);
    when(blockchain.getBlockHeader(HASH)).thenReturn(Optional.of(head));
    when(blockchain.getChainHeadBlockNumber()).thenReturn(1000L);
    final MutableWorldState ws = mock(MutableWorldState.class);
    when(archive.getWorldState(any(WorldStateQueryParams.class)))
        .thenReturn(Optional.empty())
        .thenReturn(Optional.of(ws));

    final Optional<String> result =
        queries(blockchain, archive).getAndMapWorldState(HASH, w -> Optional.of("ok"));

    assertThat(result).contains("ok");
    verify(archive, times(2)).getWorldState(any(WorldStateQueryParams.class));
  }

  @Test
  public void oldBlockWithoutStateIsNotRetried() {
    // negative control: an old block gets exactly ONE look, and an empty answer stays empty
    final Blockchain blockchain = mock(Blockchain.class);
    final WorldStateArchive archive = mock(WorldStateArchive.class);
    final BlockHeader old = headerAt(1000);
    when(blockchain.getBlockHeader(HASH)).thenReturn(Optional.of(old));
    when(blockchain.getChainHeadBlockNumber()).thenReturn(5000L);
    when(archive.getWorldState(any(WorldStateQueryParams.class))).thenReturn(Optional.empty());

    final Optional<String> result =
        queries(blockchain, archive).getAndMapWorldState(HASH, w -> Optional.of("ok"));

    assertThat(result).isEmpty();
    verify(archive, times(1)).getWorldState(any(WorldStateQueryParams.class));
  }

  @Test
  public void headBlockThatNeverGetsStateStopsAfterBoundedRetries() {
    // the retry is bounded: a head block that never gets its state is asked 1 + 4 times, then empty
    final Blockchain blockchain = mock(Blockchain.class);
    final WorldStateArchive archive = mock(WorldStateArchive.class);
    final BlockHeader head = headerAt(1000);
    when(blockchain.getBlockHeader(HASH)).thenReturn(Optional.of(head));
    when(blockchain.getChainHeadBlockNumber()).thenReturn(1001L);
    when(archive.getWorldState(any(WorldStateQueryParams.class))).thenReturn(Optional.empty());

    final long t0 = System.nanoTime();
    final Optional<String> result =
        queries(blockchain, archive).getAndMapWorldState(HASH, w -> Optional.of("ok"));
    final long elapsedMs = (System.nanoTime() - t0) / 1_000_000;

    assertThat(result).isEmpty();
    verify(archive, times(5)).getWorldState(any(WorldStateQueryParams.class));
    // 50 + 100 + 150 + 300 ms of pauses, and nothing unbounded
    assertThat(elapsedMs).isBetween(550L, 5000L);
  }

  @Test
  public void stateFoundOnFirstLookIsReturnedWithoutWaiting() {
    final Blockchain blockchain = mock(Blockchain.class);
    final WorldStateArchive archive = mock(WorldStateArchive.class);
    final BlockHeader head = headerAt(1000);
    when(blockchain.getBlockHeader(HASH)).thenReturn(Optional.of(head));
    when(blockchain.getChainHeadBlockNumber()).thenReturn(1000L);
    when(archive.getWorldState(any(WorldStateQueryParams.class)))
        .thenReturn(Optional.of(mock(MutableWorldState.class)));

    final long t0 = System.nanoTime();
    final Optional<String> result =
        queries(blockchain, archive).getAndMapWorldState(HASH, w -> Optional.of("ok"));
    final long elapsedMs = (System.nanoTime() - t0) / 1_000_000;

    assertThat(result).contains("ok");
    verify(archive, times(1)).getWorldState(any(WorldStateQueryParams.class));
    assertThat(elapsedMs).isLessThan(50L);
  }
}
