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
package org.hyperledger.besu.ethereum.mainnet.parallelization;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.ACCOUNT_2;
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.ACCOUNT_GENESIS_1_KEYPAIR;
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.ACCOUNT_GENESIS_2_KEYPAIR;
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.CONTRACT_ADDRESS;
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.GENESIS_CONFIG;
import static org.hyperledger.besu.ethereum.storage.keyvalue.KeyValueSegmentIdentifier.CODE_STORAGE;

import org.hyperledger.besu.config.GenesisConfig;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.BlockProcessingResult;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.ExecutionContextTestFixture;
import org.hyperledger.besu.ethereum.core.MutableWorldState;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.mainnet.BalConfiguration;
import org.hyperledger.besu.ethereum.mainnet.BlockProcessor;
import org.hyperledger.besu.ethereum.mainnet.ImmutableBalConfiguration;
import org.hyperledger.besu.ethereum.mainnet.MainnetTransactionProcessor;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.BonsaiWorldStateProvider;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.cache.CodeCache;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.storage.BonsaiWorldStateKeyValueStorage;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview.BonsaiWorldState;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview.MissingCodeException;
import org.hyperledger.besu.ethereum.trie.pathbased.common.provider.WorldStateQueryParams;
import org.hyperledger.besu.evm.Code;
import org.hyperledger.besu.plugin.services.storage.DataStorageFormat;
import org.hyperledger.besu.plugin.services.storage.SegmentedKeyValueStorageTransaction;

import java.util.Optional;

import com.google.common.base.Throwables;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

/**
 * Aere port of upstream 976ca7ea0bdb (#182) on the base 26.4.0: a block calling a contract whose
 * code is missing from storage fails as a storage fault (never as an invalid block), and once the
 * code is healed the same block imports with the expected state root.
 */
class MissingCodeBlockImportTest extends AbstractParallelBlockProcessorIntegrationTest {

  private static final BalConfiguration OPTIMISTIC_CONFIG =
      ImmutableBalConfiguration.builder().isPerfectParallelizationEnabled(false).build();

  private final Address contract = Address.fromHexStringStrict(CONTRACT_ADDRESS);

  @Override
  protected String getVariantName() {
    return "Missing code";
  }

  @Override
  protected BalConfiguration getBalConfiguration() {
    return OPTIMISTIC_CONFIG;
  }

  @Override
  protected ParallelTransactionPreprocessing createParallelPreprocessing(
      final MainnetTransactionProcessor transactionProcessor) {
    return new ParallelTransactionPreprocessing(
        transactionProcessor, Runnable::run, OPTIMISTIC_CONFIG);
  }

  /** Caches no code, as a node with a cold cache, e.g. after a restart, reads it from storage. */
  @Override
  protected ExecutionContextTestFixture createFreshContext() {
    return ExecutionContextTestFixture.builder(GenesisConfig.fromResource(GENESIS_CONFIG))
        .dataStorageFormat(DataStorageFormat.BONSAI)
        .codeCache(
            new CodeCache() {
              @Override
              public void put(final Hash codeHash, final Code code) {}
            })
        .build();
  }

  @Test
  void healedBlockImportsWithTheExpectedStateRoot() {
    // the transfer is applied before the call fails, a replay must not apply it twice
    final Transaction transfer =
        createTransferTransaction(
            0, 1_000L, 300_000L, 0L, 5L, ACCOUNT_2, ACCOUNT_GENESIS_2_KEYPAIR);
    final Transaction call =
        createContractCallTransaction(
            0, contract, "setSlot1", ACCOUNT_GENESIS_1_KEYPAIR, Optional.of(42));
    final Hash stateRoot = discoverStateRoot(Wei.of(5), transfer, call);

    final ExecutionContextTestFixture ctx = createFreshContext();
    final BonsaiWorldStateProvider archive = (BonsaiWorldStateProvider) ctx.getStateArchive();
    final MutableWorldState worldState = archive.getWorldState();
    final Hash codeHash = worldState.get(contract).getCodeHash();
    final Bytes code = storage(archive).getCode(codeHash, contract.addressHash()).orElseThrow();
    removeCode(archive, contract, codeHash);
    final Block block = createBlock(ctx, stateRoot, Wei.of(5), transfer, call);
    final BlockProcessor processor = createSequentialProcessor(ctx);

    assertThatThrownBy(() -> process(processor, ctx, worldState, block))
        .isInstanceOf(MissingCodeException.class);

    archive.setCodeFetcher(hash -> Optional.of(code));
    assertThat(archive.healMissingCode(contract, codeHash)).isTrue();

    final BlockProcessingResult result = process(processor, ctx, worldState, block);
    assertThat(result.isSuccessful()).as(result.errorMessage.orElse("")).isTrue();
    assertThat(worldState.rootHash()).isEqualTo(stateRoot);
  }

  @Test
  void parallelImportFailsOnMissingCodeAsAStorageFault() {
    final ExecutionContextTestFixture ctx = createFreshContext();
    final BonsaiWorldStateProvider archive = (BonsaiWorldStateProvider) ctx.getStateArchive();
    removeCode(archive, contract, archive.getWorldState().get(contract).getCodeHash());
    // the parallel workers then read a parent state taken after the corruption
    advanceCanonicalChainWithOneEmptyBlock(ctx, Wei.of(5));
    final MutableWorldState worldState = archive.getWorldState();
    final Block block =
        createBlock(
            ctx,
            Hash.ZERO,
            Wei.of(5),
            createContractCallTransaction(
                0, contract, "setSlot1", ACCOUNT_GENESIS_1_KEYPAIR, Optional.of(42)));

    // thrown, or returned as the cause of the result: either way the block validator finds the
    // missing code in the causal chain, and never records an invalid block
    Throwable fault;
    try {
      final BlockProcessingResult result =
          process(createParallelProcessor(ctx), ctx, worldState, block);
      assertThat(result.isFailed()).isTrue();
      fault = result.causedBy().orElseThrow();
    } catch (final MissingCodeException e) {
      fault = e;
    }
    assertThat(Throwables.getCausalChain(fault))
        .anySatisfy(cause -> assertThat(cause).isInstanceOf(MissingCodeException.class));
  }

  @Test
  void healedCodeIsSeenByTheCachedWorldStates() throws Exception {
    final ExecutionContextTestFixture ctx = createFreshContext();
    final BonsaiWorldStateProvider archive = (BonsaiWorldStateProvider) ctx.getStateArchive();
    final Hash codeHash = archive.getWorldState().get(contract).getCodeHash();
    final Bytes code = storage(archive).getCode(codeHash, contract.addressHash()).orElseThrow();
    removeCode(archive, contract, codeHash);
    // the layer cached for this block is a snapshot taken without the code
    advanceCanonicalChainWithOneEmptyBlock(ctx, Wei.of(5));
    final BlockHeader head = ctx.getBlockchain().getChainHeadHeader();
    assertThatThrownBy(() -> cachedCode(archive, head, codeHash))
        .isInstanceOf(MissingCodeException.class);

    archive.setCodeFetcher(hash -> Optional.of(code));
    assertThat(archive.healMissingCode(contract, codeHash)).isTrue();

    assertThat(cachedCode(archive, head, codeHash)).contains(code);
  }

  private Optional<Bytes> cachedCode(
      final BonsaiWorldStateProvider archive, final BlockHeader header, final Hash codeHash)
      throws Exception {
    try (MutableWorldState worldState =
        archive
            .getWorldState(WorldStateQueryParams.withBlockHeaderAndNoUpdateNodeHead(header))
            .orElseThrow()) {
      return ((BonsaiWorldState) worldState).getCode(contract, codeHash);
    }
  }

  private BlockProcessingResult process(
      final BlockProcessor processor,
      final ExecutionContextTestFixture ctx,
      final MutableWorldState worldState,
      final Block block) {
    return processor.processBlock(ctx.getProtocolContext(), ctx.getBlockchain(), worldState, block);
  }

  private static BonsaiWorldStateKeyValueStorage storage(final BonsaiWorldStateProvider archive) {
    return (BonsaiWorldStateKeyValueStorage) archive.getWorldStateKeyValueStorage();
  }

  private static void removeCode(
      final BonsaiWorldStateProvider archive, final Address address, final Hash codeHash) {
    // the code is keyed by code hash or by account hash, depending on the storage
    final SegmentedKeyValueStorageTransaction tx =
        storage(archive).getComposedWorldStateStorage().startTransaction();
    tx.remove(CODE_STORAGE, codeHash.getBytes().toArrayUnsafe());
    tx.remove(CODE_STORAGE, address.addressHash().getBytes().toArrayUnsafe());
    tx.commit();
    assertThat(storage(archive).getCode(codeHash, address.addressHash())).isEmpty();
  }
}
