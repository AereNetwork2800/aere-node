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

/**
 * Aggregate statistics for one Block-STM run.
 *
 * @param numTxns transactions in the block
 * @param numThreads worker-pool size
 * @param totalExecutions total incarnations executed (excess over numTxns = re-executions)
 * @param totalValidations total validation tasks run
 * @param totalAborts validation failures that triggered re-execution
 * @param committedParallel transactions committed from a parallel outcome (not sequential fallback)
 * @param verified whether the run reached scheduler.done() with no hard failure
 * @param snapshotNanos wall-clock nanos spent building the flat base pre-snapshot (single Bonsai
 *     view mint + wrapper), excluded from the parallel execution phase
 * @param execPhaseNanos wall-clock nanos of the PARALLEL EXECUTION PHASE only (worker pool start to
 *     termination); excludes both the snapshot build and the downstream serial Bonsai trie commit
 */
@SuppressWarnings("MissingSummary")
public record BlockStmStats(
    int numTxns,
    int numThreads,
    int totalExecutions,
    int totalValidations,
    int totalAborts,
    int committedParallel,
    boolean verified,
    long snapshotNanos,
    long execPhaseNanos) {}
