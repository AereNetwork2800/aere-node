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
package org.hyperledger.besu.ethereum.mainnet.parallelization;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.ACCOUNT_2;
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.ACCOUNT_3;
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.ACCOUNT_4;
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.ACCOUNT_GENESIS_1_KEYPAIR;
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.ACCOUNT_GENESIS_2_KEYPAIR;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.BlockProcessingResult;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.ExecutionContextTestFixture;
import org.hyperledger.besu.ethereum.core.MutableWorldState;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.mainnet.AbstractBlockProcessor.PreprocessingFunction;
import org.hyperledger.besu.ethereum.mainnet.BlockProcessor;
import org.hyperledger.besu.ethereum.mainnet.MainnetTransactionProcessor;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSpec;
import org.hyperledger.besu.ethereum.mainnet.blockstm.AereBlockStmPreprocessing;
import org.hyperledger.besu.metrics.noop.NoOpMetricsSystem;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Smoke test proving AERE Block-STM parallel execution is serial-equivalent: a block processed
 * through the AERE Block-STM engine (a stock {@link MainnetParallelBlockProcessor} driven by {@link
 * AereBlockStmPreprocessing}) yields a state root bit-identical to sequential {@code
 * MainnetBlockProcessor} execution of the same block, and the parallel path is actually exercised.
 */
public class AereBlockStmSmokeTest extends AbstractParallelBlockProcessorIntegrationTest {

  @Override
  protected String getVariantName() {
    return "AERE Block-STM";
  }

  @Override
  protected ParallelTransactionPreprocessing createParallelPreprocessing(
      final MainnetTransactionProcessor transactionProcessor) {
    // Not used by this test; provided to satisfy the abstract base.
    return new ParallelTransactionPreprocessing(
        transactionProcessor, Runnable::run, getBalConfiguration());
  }

  private BlockProcessor stockParallelProcessor(final ExecutionContextTestFixture ctx) {
    final ProtocolSpec spec =
        ctx.getProtocolSchedule()
            .getByBlockHeader(new BlockHeaderTestFixture().number(0L).buildHeader());
    return new MainnetParallelBlockProcessor(
        spec.getTransactionProcessor(),
        spec.getTransactionReceiptFactory(),
        Wei.ZERO,
        BlockHeader::getCoinbase,
        true,
        ctx.getProtocolSchedule(),
        getBalConfiguration(),
        new NoOpMetricsSystem());
  }

  @Test
  @DisplayName("AERE Block-STM parallel root equals sequential root for independent transfers")
  void blockStmRootMatchesSequential() {
    final Transaction tx1 =
        createTransferTransaction(
            0, 1_000_000_000_000_000_000L, 300_000L, 0L, 5L, ACCOUNT_2, ACCOUNT_GENESIS_1_KEYPAIR);
    final Transaction tx2 =
        createTransferTransaction(
            0, 2_000_000_000_000_000_000L, 300_000L, 0L, 5L, ACCOUNT_3, ACCOUNT_GENESIS_2_KEYPAIR);
    final Transaction tx3 =
        createTransferTransaction(
            1, 3_000_000_000_000_000_000L, 300_000L, 0L, 5L, ACCOUNT_4, ACCOUNT_GENESIS_1_KEYPAIR);

    final Wei baseFee = Wei.of(5);
    final Transaction[] txs = {tx1, tx2, tx3};
    final Hash stateRoot = discoverStateRoot(baseFee, txs);

    // Sequential
    final ExecutionContextTestFixture seqCtx = createFreshContext();
    final MutableWorldState seqWs = seqCtx.getStateArchive().getWorldState();
    final Block seqBlock = createBlock(seqCtx, stateRoot, baseFee, txs);
    final BlockProcessor seqProcessor = createSequentialProcessor(seqCtx);
    final BlockProcessingResult seqResult =
        seqProcessor.processBlock(
            seqCtx.getProtocolContext(), seqCtx.getBlockchain(), seqWs, seqBlock);
    assertTrue(seqResult.isSuccessful(), "sequential processing failed");

    // Parallel via AERE Block-STM
    final ExecutionContextTestFixture parCtx = createFreshContext();
    final MutableWorldState parWs = parCtx.getStateArchive().getWorldState();
    final Block parBlock = createBlock(parCtx, stateRoot, baseFee, txs);
    final ProtocolSpec spec =
        parCtx
            .getProtocolSchedule()
            .getByBlockHeader(new BlockHeaderTestFixture().number(0L).buildHeader());
    final BlockProcessor parProcessor = stockParallelProcessor(parCtx);
    final PreprocessingFunction blockStm =
        new AereBlockStmPreprocessing(
            spec.getTransactionProcessor(), Runtime.getRuntime().availableProcessors());
    final BlockProcessingResult parResult =
        parProcessor.processBlock(
            parCtx.getProtocolContext(), parCtx.getBlockchain(), parWs, parBlock, blockStm);
    assertTrue(
        parResult.isSuccessful(),
        "AERE Block-STM processing failed: " + parResult.errorMessage.orElse("(no message)"));

    // Serial-equivalence: bit-identical 32-byte state root.
    assertThat(parWs.rootHash())
        .as("AERE Block-STM parallel state root must equal sequential")
        .isEqualTo(seqWs.rootHash());

    // The parallel path was actually exercised (outcomes consumed, not per-tx sequential fallback).
    assertParallelizationRecordedInResults(seqResult, parResult, txs.length);
  }
}
