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
import static org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockProcessorTestSupport.MINING_BENEFICIARY;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.hyperledger.besu.config.GenesisConfig;
import org.hyperledger.besu.config.JsonUtil;
import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.TransactionType;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.BlockProcessingResult;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.ExecutionContextTestFixture;
import org.hyperledger.besu.ethereum.core.MutableWorldState;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.mainnet.BlockProcessor;
import org.hyperledger.besu.ethereum.mainnet.MainnetTransactionProcessor;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSpec;
import org.hyperledger.besu.ethereum.mainnet.blockstm.AereBlockStmEngine;
import org.hyperledger.besu.ethereum.mainnet.blockstm.AereBlockStmPreprocessing;
import org.hyperledger.besu.ethereum.mainnet.blockstm.BlockStmStats;
import org.hyperledger.besu.ethereum.trie.pathbased.common.provider.WorldStateQueryParams;
import org.hyperledger.besu.evm.blockhash.BlockHashLookup;
import org.hyperledger.besu.metrics.noop.NoOpMetricsSystem;
import org.hyperledger.besu.plugin.services.storage.DataStorageFormat;

import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.units.bigints.UInt256;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * AERE Block-STM benchmark + verification harness (chain-independent, block-processor grain).
 *
 * <p>Proves serial-equivalence (parallel state root == sequential state root) for an independent
 * workload AND a genuine read/write-conflict workload (all transfers to one shared recipient, which
 * forces the multi-version scheduler to abort and re-execute), and measures parallel-vs-sequential
 * block execution time / TPS across worker counts. All numbers are written to {@code REPORT}.
 */
public class AereBlockStmBenchmarkTest extends AbstractParallelBlockProcessorIntegrationTest {

  private static final String BASE_GENESIS =
      "/org/hyperledger/besu/ethereum/mainnet/parallelization/genesis-it.json";
  private static final Path REPORT =
      Path.of(System.getProperty("java.io.tmpdir"), "blockstm_bench_results.txt");

  // Compute-heavy runtime: PUSH1 0 CALLDATALOAD (iters); loop { KECCAK256 32 bytes of mem; MSTORE };
  // then SSTORE slot0=1; STOP.  Iteration count is supplied per-tx via 32-byte calldata.
  private static final String COMPUTE_CODE =
      "0x6000355b60206000206000526001900380600357600160005500";

  private static final int MAX_SENDERS = 1024;
  private static final Wei BASE_FEE = Wei.of(5);

  private static GenesisConfig customGenesis;
  private static KeyPair[] senders;
  private static Address[] senderAddr;
  private final List<String> lines = new ArrayList<>();

  private static Address recipient(final int i) {
    return Address.fromHexString(String.format("0x%040x", 0x10000000L + i));
  }

  private static final Address SHARED_RECIPIENT =
      Address.fromHexString(String.format("0x%040x", 0x0DEAD001L));

  private static Address computeContract(final int i) {
    return Address.fromHexString(String.format("0x%040x", 0x20000000L + i));
  }

  @BeforeAll
  static void buildGenesis() throws Exception {
    final String baseText;
    try (InputStream is = AereBlockStmBenchmarkTest.class.getResourceAsStream(BASE_GENESIS)) {
      baseText = new String(is.readAllBytes(), StandardCharsets.UTF_8);
    }
    final ObjectNode root = JsonUtil.objectNodeFromString(baseText);
    final ObjectNode alloc = (ObjectNode) root.get("alloc");

    senders = new KeyPair[MAX_SENDERS];
    senderAddr = new Address[MAX_SENDERS];
    final String richBalance = "0x" + new BigInteger("1000000000000000000000000").toString(16);
    for (int i = 0; i < MAX_SENDERS; i++) {
      final String pkHex = String.format("%064x", i + 1);
      final KeyPair kp = ParallelBlockProcessorTestSupport.generateKeyPair(pkHex);
      senders[i] = kp;
      senderAddr[i] = Util.publicKeyToAddress(kp.getPublicKey());
      final ObjectNode acct = JsonUtil.createEmptyObjectNode();
      acct.put("balance", richBalance);
      alloc.set(senderAddr[i].getBytes().toUnprefixedHexString(), acct);

      final ObjectNode contract = JsonUtil.createEmptyObjectNode();
      contract.put("balance", "0");
      contract.put("code", COMPUTE_CODE);
      alloc.set(computeContract(i).getBytes().toUnprefixedHexString(), contract);
    }
    customGenesis = GenesisConfig.fromConfig(root);
    Files.write(
        REPORT,
        ("AERE BLOCK-STM BENCHMARK / VERIFICATION REPORT\n"
                + "generated on a scratch host (chain-independent block-processor grain)\n"
                + "cpus(reported)=" + Runtime.getRuntime().availableProcessors()
                + " loadAvg(start)="
                + String.format("%.2f", ManagementFactory.getOperatingSystemMXBean().getSystemLoadAverage())
                + "\n===============================================================\n")
            .getBytes(StandardCharsets.UTF_8),
        StandardOpenOption.CREATE,
        StandardOpenOption.TRUNCATE_EXISTING);
  }

  private void log(final String s) {
    lines.add(s);
    System.out.println("[BLOCKSTM-BENCH] " + s);
  }

  private void flush() throws Exception {
    Files.write(
        REPORT,
        (String.join("\n", lines) + "\n").getBytes(StandardCharsets.UTF_8),
        StandardOpenOption.APPEND);
    lines.clear();
  }

  @Override
  protected ExecutionContextTestFixture createFreshContext() {
    return ExecutionContextTestFixture.builder(customGenesis)
        .dataStorageFormat(DataStorageFormat.BONSAI)
        .build();
  }

  @Override
  protected String getVariantName() {
    return "AERE Block-STM Benchmark";
  }

  @Override
  protected ParallelTransactionPreprocessing createParallelPreprocessing(
      final MainnetTransactionProcessor transactionProcessor) {
    return new ParallelTransactionPreprocessing(
        transactionProcessor, Runnable::run, getBalConfiguration());
  }

  // ---- workloads ----------------------------------------------------------

  private Transaction[] independentTransfers(final int n) {
    final Transaction[] txs = new Transaction[n];
    for (int i = 0; i < n; i++) {
      txs[i] =
          createTransferTransaction(
              0, 1L, 100_000L, 0L, 5L, recipient(i).toHexString(), senders[i]);
    }
    return txs;
  }

  private Transaction[] lowConflictTransfers(final int n, final int pool) {
    // Distinct senders credit recipients drawn from a small pool -> occasional write-conflict on a
    // shared recipient balance (ERC20-style low contention). pool<n means ~ (n-pool)/n of txs share.
    final int p = Math.max(1, pool);
    final Transaction[] txs = new Transaction[n];
    for (int i = 0; i < n; i++) {
      txs[i] =
          createTransferTransaction(
              0, 1L, 100_000L, 0L, 5L, recipient(i % p).toHexString(), senders[i]);
    }
    return txs;
  }

  private Transaction[] conflictingTransfers(final int n) {
    // Every distinct sender credits ONE shared recipient -> read/write conflict on that balance.
    final Transaction[] txs = new Transaction[n];
    for (int i = 0; i < n; i++) {
      txs[i] =
          createTransferTransaction(
              0, 1L, 100_000L, 0L, 5L, SHARED_RECIPIENT.toHexString(), senders[i]);
    }
    return txs;
  }

  private Transaction[] independentCompute(final int n, final long iters) {
    final Bytes payload = UInt256.valueOf(iters).toBytes();
    final Transaction[] txs = new Transaction[n];
    for (int i = 0; i < n; i++) {
      txs[i] =
          Transaction.builder()
              .type(TransactionType.EIP1559)
              .nonce(0)
              .maxPriorityFeePerGas(Wei.ZERO)
              .maxFeePerGas(Wei.of(5))
              .gasLimit(30_000_000L)
              .to(computeContract(i))
              .value(Wei.ZERO)
              .payload(payload)
              .chainId(BigInteger.valueOf(42))
              .signAndBuild(senders[i]);
    }
    return txs;
  }

  // ---- block plumbing (configurable gas limit) ----------------------------

  private Block buildBlock(
      final BlockHeader parent,
      final Hash stateRoot,
      final long gasLimit,
      final Transaction[] txs) {
    final BlockHeader header =
        new BlockHeaderTestFixture()
            .number(parent.getNumber() + 1L)
            .parentHash(parent.getHash())
            .coinbase(MINING_BENEFICIARY)
            .stateRoot(stateRoot)
            .gasLimit(gasLimit)
            .baseFeePerGas(BASE_FEE)
            .buildHeader();
    final BlockBody body =
        new BlockBody(Arrays.asList(txs), Collections.emptyList(), Optional.empty());
    return new Block(header, body);
  }

  private Hash discover(final long gasLimit, final Transaction[] txs) {
    final ExecutionContextTestFixture ctx = createFreshContext();
    final BlockHeader parent = ctx.getBlockchain().getChainHeadHeader();
    final MutableWorldState ws =
        ctx.getStateArchive()
            .getWorldState(WorldStateQueryParams.withBlockHeaderAndUpdateNodeHead(parent))
            .orElseThrow();
    final Block block = buildBlock(parent, Hash.ZERO, gasLimit, txs);
    final BlockProcessor seq = createSequentialProcessor(ctx);
    final BlockProcessingResult r =
        seq.processBlock(ctx.getProtocolContext(), ctx.getBlockchain(), ws, block);
    if (r.isSuccessful()) {
      return ws.rootHash();
    }
    // Header stateRoot was ZERO, so processing "failed" on the root-mismatch check; recover the
    // real (calculated) root from the error message: the first non-zero 32-byte hex it contains.
    final String msg = r.errorMessage.orElseThrow();
    final java.util.regex.Matcher m =
        java.util.regex.Pattern.compile("0x[0-9a-fA-F]{64}").matcher(msg);
    while (m.find()) {
      final Hash h = Hash.fromHexString(m.group());
      if (!h.equals(Hash.ZERO)) {
        return h;
      }
    }
    throw new AssertionError("could not recover state root from: " + msg);
  }

  private BlockProcessor stockParallel(final ExecutionContextTestFixture ctx) {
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

  /** One timed sequential run. Returns [rootHex, nanos]. */
  private Object[] runSeq(final long gasLimit, final Hash stateRoot, final Transaction[] txs) {
    final ExecutionContextTestFixture ctx = createFreshContext();
    final BlockHeader parent = ctx.getBlockchain().getChainHeadHeader();
    final MutableWorldState ws =
        ctx.getStateArchive()
            .getWorldState(WorldStateQueryParams.withBlockHeaderAndUpdateNodeHead(parent))
            .orElseThrow();
    final Block block = buildBlock(parent, stateRoot, gasLimit, txs);
    final BlockProcessor seq = createSequentialProcessor(ctx);
    final long t0 = System.nanoTime();
    final BlockProcessingResult r =
        seq.processBlock(ctx.getProtocolContext(), ctx.getBlockchain(), ws, block);
    final long dt = System.nanoTime() - t0;
    assertTrue(r.isSuccessful(), "seq failed: " + r.errorMessage.orElse("?"));
    return new Object[] {ws.rootHash(), dt, r};
  }

  /** One timed AERE Block-STM parallel run at {@code workers}. Returns [rootHex, nanos, nbParallel]. */
  private Object[] runPar(
      final long gasLimit, final Hash stateRoot, final int workers, final Transaction[] txs) {
    final ExecutionContextTestFixture ctx = createFreshContext();
    final BlockHeader parent = ctx.getBlockchain().getChainHeadHeader();
    final MutableWorldState ws =
        ctx.getStateArchive()
            .getWorldState(WorldStateQueryParams.withBlockHeaderAndUpdateNodeHead(parent))
            .orElseThrow();
    final Block block = buildBlock(parent, stateRoot, gasLimit, txs);
    final ProtocolSpec spec =
        ctx.getProtocolSchedule()
            .getByBlockHeader(new BlockHeaderTestFixture().number(0L).buildHeader());
    final BlockProcessor par = stockParallel(ctx);
    final AereBlockStmPreprocessing pf =
        new AereBlockStmPreprocessing(spec.getTransactionProcessor(), workers);
    final long t0 = System.nanoTime();
    final BlockProcessingResult r =
        par.processBlock(ctx.getProtocolContext(), ctx.getBlockchain(), ws, block, pf);
    final long dt = System.nanoTime() - t0;
    assertTrue(r.isSuccessful(), "par failed: " + r.errorMessage.orElse("?"));
    return new Object[] {ws.rootHash(), dt, r.getNbParallelizedTransactions().orElse(0)};
  }

  /** Drive the engine directly to read scheduler statistics (executions / aborts / verified). */
  private BlockStmStats engineStats(final long gasLimit, final int workers, final Transaction[] txs) {
    final ExecutionContextTestFixture ctx = createFreshContext();
    final BlockHeader parent = ctx.getBlockchain().getChainHeadHeader();
    final Block block = buildBlock(parent, Hash.ZERO, gasLimit, txs);
    final AereBlockStmEngine engine =
        new AereBlockStmEngine(
            ctx.getProtocolSchedule()
                .getByBlockHeader(new BlockHeaderTestFixture().number(0L).buildHeader())
                .getTransactionProcessor(),
            workers);
    final BlockHashLookup zero = (frame, number) -> Hash.ZERO;
    engine.runAsyncBlock(
        ctx.getProtocolContext(),
        block.getHeader(),
        Arrays.asList(txs),
        MINING_BENEFICIARY,
        zero,
        Wei.ZERO,
        Runnable::run,
        Optional.empty(),
        Optional.of(parent));
    return engine.stats();
  }

  private static long median(final long[] a) {
    final long[] c = a.clone();
    Arrays.sort(c);
    return c[c.length / 2];
  }

  // ---- the suite ----------------------------------------------------------

  @Test
  void blockStmVerifyAndBenchmark() throws Exception {
    final int cpus = Runtime.getRuntime().availableProcessors();
    final int[] workerCounts = {1, 2, 4, 8, 16};

    // ===================== CORRECTNESS =====================
    log("");
    log("## PART 1 - CORRECTNESS (parallel root == sequential root)");

    // 1a. Independent transfers: expect zero aborts, executions == n.
    {
      final int n = 300;
      final Transaction[] txs = independentTransfers(n);
      final Hash root = discover(30_000_000L, txs);
      final Object[] seq = runSeq(30_000_000L, root, txs);
      final Object[] par = runPar(30_000_000L, root, cpus, txs);
      final Hash seqRoot = (Hash) seq[0];
      final Hash parRoot = (Hash) par[0];
      final int nbPar = (Integer) par[2];
      final BlockStmStats st = engineStats(30_000_000L, cpus, txs);
      assertThat(parRoot).as("independent parallel root == sequential").isEqualTo(seqRoot);
      log(String.format(
          "  [independent n=%d w=%d] parRoot==seqRoot: %s  root=%s", n, cpus,
          parRoot.equals(seqRoot), seqRoot.toHexString()));
      log(String.format(
          "      nbParallelized=%d  verified=%s  execs=%d (n=%d)  aborts=%d  committedParallel=%d",
          nbPar, st.verified(), st.totalExecutions(), st.numTxns(), st.totalAborts(),
          st.committedParallel()));
      assertThat(st.verified()).as("independent must verify").isTrue();
      assertThat(st.totalAborts()).as("independent must have zero aborts").isZero();
      assertThat(st.totalExecutions()).as("independent: one execution per tx").isEqualTo(n);
      assertThat(nbPar).as("parallel path exercised").isGreaterThan(0);
    }

    // 1b. Conflicting transfers (shared recipient): expect aborts>0, executions>n, root still equal.
    {
      final int n = 300;
      final Transaction[] txs = conflictingTransfers(n);
      final Hash root = discover(30_000_000L, txs);
      final Object[] seq = runSeq(30_000_000L, root, txs);
      final Object[] par = runPar(30_000_000L, root, cpus, txs);
      final Hash seqRoot = (Hash) seq[0];
      final Hash parRoot = (Hash) par[0];
      final int nbPar = (Integer) par[2];
      final BlockStmStats st = engineStats(30_000_000L, cpus, txs);
      assertThat(parRoot).as("CONFLICT parallel root == sequential").isEqualTo(seqRoot);
      log(String.format(
          "  [conflict    n=%d w=%d] parRoot==seqRoot: %s  root=%s", n, cpus,
          parRoot.equals(seqRoot), seqRoot.toHexString()));
      log(String.format(
          "      nbParallelized=%d  verified=%s  execs=%d (n=%d, re-exec=%d)  aborts=%d  committedParallel=%d",
          nbPar, st.verified(), st.totalExecutions(), st.numTxns(),
          st.totalExecutions() - st.numTxns(), st.totalAborts(), st.committedParallel()));
      assertThat(st.verified()).as("conflict must verify").isTrue();
      assertThat(st.totalAborts()).as("conflict must trigger re-execution (aborts>0)").isGreaterThan(0);
      assertThat(st.totalExecutions()).as("conflict re-executes (execs>n)").isGreaterThan(n);
    }

    // 1c. Independent compute contract calls: root equal, zero aborts.
    {
      final int n = 128;
      final long iters = 400;
      final Transaction[] txs = independentCompute(n, iters);
      final Hash root = discover(3_000_000_000L, txs);
      final Object[] seq = runSeq(3_000_000_000L, root, txs);
      final Object[] par = runPar(3_000_000_000L, root, cpus, txs);
      final Hash seqRoot = (Hash) seq[0];
      final Hash parRoot = (Hash) par[0];
      final BlockStmStats st = engineStats(3_000_000_000L, cpus, txs);
      assertThat(parRoot).as("compute parallel root == sequential").isEqualTo(seqRoot);
      log(String.format(
          "  [compute     n=%d w=%d iters=%d] parRoot==seqRoot: %s  root=%s", n, cpus, iters,
          parRoot.equals(seqRoot), seqRoot.toHexString()));
      log(String.format(
          "      verified=%s  execs=%d (n=%d)  aborts=%d  committedParallel=%d",
          st.verified(), st.totalExecutions(), st.numTxns(), st.totalAborts(),
          st.committedParallel()));
      assertThat(st.verified()).isTrue();
      assertThat(st.totalAborts()).isZero();
    }

    // 1d. Low-conflict transfers (recipient pool): root equal, verified (aborts allowed but rare).
    {
      final int n = 300;
      final Transaction[] txs = lowConflictTransfers(n, 270);
      final Hash root = discover(30_000_000L, txs);
      final Object[] seq = runSeq(30_000_000L, root, txs);
      final Object[] par = runPar(30_000_000L, root, cpus, txs);
      final Hash seqRoot = (Hash) seq[0];
      final Hash parRoot = (Hash) par[0];
      final int nbPar = (Integer) par[2];
      final BlockStmStats st = engineStats(30_000_000L, cpus, txs);
      assertThat(parRoot).as("low-conflict parallel root == sequential").isEqualTo(seqRoot);
      log(String.format(
          "  [low-conflict n=%d w=%d pool=270] parRoot==seqRoot: %s  root=%s", n, cpus,
          parRoot.equals(seqRoot), seqRoot.toHexString()));
      log(String.format(
          "      nbParallelized=%d  verified=%s  execs=%d (n=%d, re-exec=%d)  aborts=%d  committedParallel=%d",
          nbPar, st.verified(), st.totalExecutions(), st.numTxns(),
          st.totalExecutions() - st.numTxns(), st.totalAborts(), st.committedParallel()));
      assertThat(st.verified()).as("low-conflict must verify").isTrue();
    }
    flush();

    // ===================== THROUGHPUT =====================
    final int warmup = 3;
    final int measure = 5;

    // Workload A: independent transfers.
    runThroughput(
        "PART 2A - THROUGHPUT: independent transfers", 1000, 30_000_000L,
        independentTransfers(1000), workerCounts, warmup, measure);

    // Workload A': independent compute-heavy calls (execution-bound; best case for parallelism).
    runThroughput(
        "PART 2B - THROUGHPUT: independent compute calls (iters=800)", 256, 3_000_000_000L,
        independentCompute(256, 800), workerCounts, warmup, measure);

    // Workload C: high-conflict transfers (all to one recipient) - expect no speedup.
    runThroughput(
        "PART 2C - THROUGHPUT: high-conflict transfers (shared recipient)", 500, 30_000_000L,
        conflictingTransfers(500), workerCounts, warmup, measure);

    // Workload D: low-conflict transfers (recipient pool=900 of 1000) - ERC20-style ~10% contention.
    runThroughput(
        "PART 2D - THROUGHPUT: low-conflict transfers (recipient pool=900)", 1000, 30_000_000L,
        lowConflictTransfers(1000, 900), workerCounts, warmup, measure);

    // ===================== ISOLATED EXECUTION PHASE =====================
    // The real Block-STM test: time ONLY the parallel execution phase (engine.runAsyncBlock, i.e.
    // the flat-snapshot base reads + concurrent EVM execution + MV bookkeeping), measured INSIDE the
    // engine (execPhaseNanos), with the serial Bonsai trie commit excluded entirely. Execution-bound
    // independent compute calls so there is real work to parallelize; scaling vs w=1 is the proof.
    runExecPhase(
        "PART 3A - EXECUTION PHASE (isolated): independent compute calls (iters=800)",
        256, 3_000_000_000L, independentCompute(256, 800), workerCounts, warmup, measure);
    runExecPhase(
        "PART 3B - EXECUTION PHASE (isolated): independent compute calls (iters=3000, heavy)",
        256, 3_000_000_000L, independentCompute(256, 3000), workerCounts, warmup, measure);

    log("");
    log("loadAvg(end)="
        + String.format("%.2f", ManagementFactory.getOperatingSystemMXBean().getSystemLoadAverage()));
    log("=============================== END ===============================");
    flush();
  }

  private void runThroughput(
      final String title,
      final int n,
      final long gasLimit,
      final Transaction[] txs,
      final int[] workerCounts,
      final int warmup,
      final int measure)
      throws Exception {
    log("");
    log("## " + title + "  (n=" + n + " txs)");
    final Hash root = discover(gasLimit, txs);

    // Sequential baseline.
    for (int i = 0; i < warmup; i++) {
      runSeq(gasLimit, root, txs);
    }
    final long[] seqT = new long[measure];
    for (int i = 0; i < measure; i++) {
      seqT[i] = (Long) runSeq(gasLimit, root, txs)[1];
    }
    final long seqMed = median(seqT);
    final double seqMs = seqMed / 1e6;
    final double seqTps = n / (seqMed / 1e9);
    log(String.format(
        "  SEQUENTIAL (MainnetBlockProcessor): %8.3f ms   %10.0f tx/s", seqMs, seqTps));
    log("  worker |  median ms |     tx/s | speedup vs seq | scaling vs w=1");
    log("  -------+------------+----------+----------------+---------------");

    double par1Ms = Double.NaN;
    for (final int w : workerCounts) {
      for (int i = 0; i < warmup; i++) {
        runPar(gasLimit, root, w, txs);
      }
      final long[] pt = new long[measure];
      int nbPar = 0;
      for (int i = 0; i < measure; i++) {
        final Object[] r = runPar(gasLimit, root, w, txs);
        pt[i] = (Long) r[1];
        nbPar = (Integer) r[2];
      }
      final long med = median(pt);
      final double ms = med / 1e6;
      final double tps = n / (med / 1e9);
      if (w == 1) {
        par1Ms = ms;
      }
      log(String.format(
          "  %6d | %10.3f | %8.0f | %13.2fx | %12.2fx   (nbParallel=%d)",
          w, ms, tps, seqMs / ms, par1Ms / ms, nbPar));
    }
    flush();
  }

  /**
   * Measures the ISOLATED parallel execution phase across worker counts. Drives the engine directly
   * (runAsyncBlock) and reads {@code execPhaseNanos} recorded INSIDE the engine (worker pool start ->
   * termination), so the flat-snapshot mint and the downstream serial Bonsai trie commit are both
   * excluded. Scaling vs w=1 of this number is the direct test of whether Block-STM execution
   * parallelism works once the per-worker snapshot overhead is removed.
   */
  private void runExecPhase(
      final String title,
      final int n,
      final long gasLimit,
      final Transaction[] txs,
      final int[] workerCounts,
      final int warmup,
      final int measure)
      throws Exception {
    log("");
    log("## " + title + "  (n=" + n + " txs)");
    log("  worker |  exec-phase ms | snapshot ms |    exec tx/s | scaling vs w=1 | verified");
    log("  -------+----------------+-------------+--------------+----------------+---------");

    double w1Ms = Double.NaN;
    for (final int w : workerCounts) {
      for (int i = 0; i < warmup; i++) {
        engineStats(gasLimit, w, txs);
      }
      final long[] execT = new long[measure];
      final long[] snapT = new long[measure];
      boolean verified = true;
      for (int i = 0; i < measure; i++) {
        final BlockStmStats st = engineStats(gasLimit, w, txs);
        execT[i] = st.execPhaseNanos();
        snapT[i] = st.snapshotNanos();
        verified = verified && st.verified();
      }
      final long execMed = median(execT);
      final long snapMed = median(snapT);
      final double execMs = execMed / 1e6;
      final double snapMs = snapMed / 1e6;
      final double tps = n / (execMed / 1e9);
      if (w == 1) {
        w1Ms = execMs;
      }
      assertThat(verified).as("exec-phase run must verify at w=" + w).isTrue();
      log(String.format(
          "  %6d | %14.3f | %11.3f | %12.0f | %13.2fx  | %s",
          w, execMs, snapMs, tps, w1Ms / execMs, verified));
    }
    flush();
  }
}
