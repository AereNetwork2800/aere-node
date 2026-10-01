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

import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.BlockProcessingResult;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.MutableWorldState;
import org.hyperledger.besu.ethereum.mainnet.AbstractBlockProcessor.PreprocessingFunction.NoPreprocessing;
import org.hyperledger.besu.ethereum.mainnet.AbstractBlockProcessor.TransactionReceiptFactory;
import org.hyperledger.besu.ethereum.mainnet.BalConfiguration;
import org.hyperledger.besu.ethereum.mainnet.BlockProcessor;
import org.hyperledger.besu.ethereum.mainnet.MainnetTransactionProcessor;
import org.hyperledger.besu.ethereum.mainnet.MiningBeneficiaryCalculator;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSchedule;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSpecBuilder;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;
import org.hyperledger.besu.ethereum.mainnet.parallelization.MainnetParallelBlockProcessor;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview.BonsaiWorldState;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview.BonsaiWorldStateUpdateAccumulator;
import org.hyperledger.besu.plugin.services.MetricsSystem;

import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * L1 block processor that executes a block's transactions with AERE Block-STM optimistic parallel
 * execution, committing in block order to produce a state root bit-identical to sequential
 * execution. It reuses Besu's parallel consume path ({@link MainnetParallelBlockProcessor}: the
 * overridden {@code getTransactionProcessingResult} pulls per-transaction results from the
 * preprocessing context) but swaps Besu's single-round parallelizer for the AERE multi-version
 * Block-STM engine via {@link AereBlockStmPreprocessing}.
 *
 * <p>Fork gate: this processor is selected only for the AERE {@code AerePQC} (FUTURE_EIPS) hard fork
 * and only when {@code AERE_BLOCKSTM=1}, so a single activation delivers PQC precompiles + EIP-2935
 * + parallel execution together. On any parallel-phase failure the whole block falls back to
 * sequential execution, so the processor can never persist an unverified state root.
 */
@SuppressWarnings("MissingSummary")
public class AereBlockStmProcessor extends MainnetParallelBlockProcessor {

  private static final Logger LOG = LoggerFactory.getLogger(AereBlockStmProcessor.class);
  private static final int NCPU = Runtime.getRuntime().availableProcessors();

  /**
   * @param transactionProcessor the EVM transaction processor
   * @param transactionReceiptFactory receipt factory
   * @param blockReward block reward
   * @param miningBeneficiaryCalculator beneficiary calculator
   * @param skipZeroBlockRewards whether to skip zero rewards
   * @param protocolSchedule the protocol schedule
   * @param balConfiguration BAL configuration
   * @param metricsSystem metrics
   */
  public AereBlockStmProcessor(
      final MainnetTransactionProcessor transactionProcessor,
      final TransactionReceiptFactory transactionReceiptFactory,
      final Wei blockReward,
      final MiningBeneficiaryCalculator miningBeneficiaryCalculator,
      final boolean skipZeroBlockRewards,
      final ProtocolSchedule protocolSchedule,
      final BalConfiguration balConfiguration,
      final MetricsSystem metricsSystem) {
    super(
        transactionProcessor,
        transactionReceiptFactory,
        blockReward,
        miningBeneficiaryCalculator,
        skipZeroBlockRewards,
        protocolSchedule,
        balConfiguration,
        metricsSystem);
  }

  @Override
  public BlockProcessingResult processBlock(
      final ProtocolContext protocolContext,
      final Blockchain blockchain,
      final MutableWorldState worldState,
      final Block block) {
    return processBlock(protocolContext, blockchain, worldState, block, Optional.empty());
  }

  @Override
  public BlockProcessingResult processBlock(
      final ProtocolContext protocolContext,
      final Blockchain blockchain,
      final MutableWorldState worldState,
      final Block block,
      final Optional<BlockAccessList> blockAccessList) {

    final BlockProcessingResult result =
        super.processBlock(
            protocolContext,
            blockchain,
            worldState,
            block,
            blockAccessList,
            new AereBlockStmPreprocessing(transactionProcessor, NCPU));

    if (result.isFailed()) {
      LOG.info(
          "AERE Block-STM processing failure for block #{} ({}); falling back to sequential",
          block.getHeader().getNumber(),
          block.getHash());
      if (worldState instanceof BonsaiWorldState) {
        ((BonsaiWorldStateUpdateAccumulator) worldState.updater()).reset();
      }
      return super.processBlock(
          protocolContext, blockchain, worldState, block, blockAccessList, new NoPreprocessing());
    }
    return result;
  }

  /** Builds {@link AereBlockStmProcessor}, mirroring Besu's parallel builder. */
  public static class AereBlockStmProcessorBuilder
      implements ProtocolSpecBuilder.BlockProcessorBuilder {

    private final MetricsSystem metricsSystem;

    /**
     * @param metricsSystem metrics
     */
    public AereBlockStmProcessorBuilder(final MetricsSystem metricsSystem) {
      this.metricsSystem = metricsSystem;
    }

    @Override
    public BlockProcessor apply(
        final MainnetTransactionProcessor transactionProcessor,
        final TransactionReceiptFactory transactionReceiptFactory,
        final Wei blockReward,
        final MiningBeneficiaryCalculator miningBeneficiaryCalculator,
        final boolean skipZeroBlockRewards,
        final ProtocolSchedule protocolSchedule,
        final BalConfiguration balConfiguration) {
      return new AereBlockStmProcessor(
          transactionProcessor,
          transactionReceiptFactory,
          blockReward,
          miningBeneficiaryCalculator,
          skipZeroBlockRewards,
          protocolSchedule,
          balConfiguration,
          metricsSystem);
    }
  }
}
