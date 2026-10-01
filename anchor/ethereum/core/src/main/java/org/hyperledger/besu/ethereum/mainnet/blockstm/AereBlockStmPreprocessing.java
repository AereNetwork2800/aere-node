/*
 * Copyright contributors to AERE Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.ethereum.mainnet.blockstm;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.mainnet.AbstractBlockProcessor.PreprocessingFunction;
import org.hyperledger.besu.ethereum.mainnet.MainnetTransactionProcessor;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList.BlockAccessListBuilder;
import org.hyperledger.besu.ethereum.mainnet.parallelization.PreprocessingContext;
import org.hyperledger.besu.ethereum.trie.pathbased.common.provider.PathBasedWorldStateProvider;
import org.hyperledger.besu.evm.blockhash.BlockHashLookup;

import java.util.List;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Preprocessing hook that runs AERE Block-STM optimistic parallel execution over the block's
 * transactions before the sequential commit loop. Occupies the same {@code PreprocessingFunction}
 * slot Besu uses for its built-in single-round parallelizer, but drives the AERE multi-version
 * Block-STM engine instead. A fresh {@link AereBlockStmEngine} is created per block, so no state
 * leaks between blocks.
 */
@SuppressWarnings("MissingSummary")
public class AereBlockStmPreprocessing implements PreprocessingFunction {

  private static final Logger LOG = LoggerFactory.getLogger(AereBlockStmPreprocessing.class);

  private final MainnetTransactionProcessor transactionProcessor;
  private final int numThreads;

  /**
   * @param transactionProcessor the EVM transaction processor
   * @param numThreads worker-pool size (typically NCPU)
   */
  public AereBlockStmPreprocessing(
      final MainnetTransactionProcessor transactionProcessor, final int numThreads) {
    this.transactionProcessor = transactionProcessor;
    this.numThreads = numThreads;
  }

  @Override
  public Optional<PreprocessingContext> run(
      final ProtocolContext protocolContext,
      final BlockHeader blockHeader,
      final List<Transaction> transactions,
      final Address miningBeneficiary,
      final BlockHashLookup blockHashLookup,
      final Wei blobGasPrice,
      final Optional<BlockAccessListBuilder> blockAccessListBuilder,
      final Optional<BlockAccessList> maybeBlockBal,
      final Optional<BlockHeader> maybeParentHeader) {

    if (!(protocolContext.getWorldStateArchive() instanceof PathBasedWorldStateProvider)) {
      // Block-STM multi-version view requires a Bonsai/path-based world state.
      return Optional.empty();
    }

    final AereBlockStmEngine engine = new AereBlockStmEngine(transactionProcessor, numThreads);
    engine.runAsyncBlock(
        protocolContext,
        blockHeader,
        transactions,
        miningBeneficiary,
        blockHashLookup,
        blobGasPrice,
        Runnable::run,
        blockAccessListBuilder,
        maybeParentHeader);

    final BlockStmStats stats = engine.stats();
    LOG.debug(
        "AERE Block-STM block #{}: txns={} threads={} exec={} valid={} aborts={} committedParallel={}"
            + " verified={}",
        blockHeader.getNumber(),
        stats.numTxns(),
        stats.numThreads(),
        stats.totalExecutions(),
        stats.totalValidations(),
        stats.totalAborts(),
        stats.committedParallel(),
        stats.verified());
    // Parseable single-line marker for the benchmark harness: the isolated EXECUTION-PHASE nanos
    // (worker pool only, excludes the flat-snapshot mint AND the downstream serial Bonsai trie
    // commit) plus the snapshot-mint nanos, per block. Gated on AERE_BLOCKSTM_STATS=1 so it is
    // silent in normal operation and only emitted during benchmarking.
    if ("1".equals(System.getenv("AERE_BLOCKSTM_STATS")) && stats.numTxns() > 0) {
      LOG.info(
          "AERE-BLOCKSTM-STATS blk={} n={} thr={} execNs={} snapNs={} exec={} aborts={}"
              + " committedParallel={} verified={}",
          blockHeader.getNumber(),
          stats.numTxns(),
          stats.numThreads(),
          stats.execPhaseNanos(),
          stats.snapshotNanos(),
          stats.totalExecutions(),
          stats.totalAborts(),
          stats.committedParallel(),
          stats.verified());
    }

    return Optional.of(new PreprocessingContext(engine));
  }
}
