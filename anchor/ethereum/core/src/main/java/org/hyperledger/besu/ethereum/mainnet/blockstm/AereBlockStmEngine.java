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
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.MutableWorldState;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.mainnet.MainnetTransactionProcessor;
import org.hyperledger.besu.ethereum.mainnet.TransactionValidationParams;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList.BlockAccessListBuilder;
import org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelBlockTransactionProcessor;
import org.hyperledger.besu.ethereum.processing.TransactionProcessingResult;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview.BonsaiWorldState;
import org.hyperledger.besu.evm.account.Account;
import org.hyperledger.besu.evm.account.MutableAccount;
import org.hyperledger.besu.evm.blockhash.BlockHashLookup;
import org.hyperledger.besu.evm.tracing.OperationTracer;
import org.hyperledger.besu.evm.worldstate.WorldUpdater;
import org.hyperledger.besu.plugin.services.metrics.Counter;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.units.bigints.UInt256;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE Block-STM optimistic parallel execution engine, wired into Besu's block-processing
 * preprocessing hook. Faithful realisation of the AERE Rust Block-STM (Gelashvili et al. 2022):
 * {@link Scheduler} + {@link MvMemory} drive a worker pool that runs the block's transactions
 * concurrently against a multi-version world view ({@link MvBaseLayer}/{@link MvAccount}), captures
 * read/write sets, re-executes conflicting transactions, and yields per-transaction outcomes that
 * the block processor commits IN BLOCK ORDER — producing a state root bit-identical to sequential
 * execution.
 *
 * <p>Safety: any transaction whose parallel outcome is missing, unsuccessful, or produced by a run
 * that did not reach {@code scheduler.done()} falls back to Besu's sequential execution in the block
 * loop (see {@link #getProcessingResult}). The engine can never commit an unverified result.
 */
@SuppressWarnings("MissingSummary")
public class AereBlockStmEngine extends ParallelBlockTransactionProcessor {

  private static final Logger LOG = LoggerFactory.getLogger(AereBlockStmEngine.class);
  private static final long PARALLEL_TIMEOUT_SECONDS = 60;

  private final MainnetTransactionProcessor transactionProcessor;
  private final int numThreads;

  // Populated by runAsyncBlock, consumed in block order by getProcessingResult.
  private volatile MvOutcome[] outcomes;
  private volatile boolean success = false;
  private final AtomicInteger totalExecutions = new AtomicInteger();
  private final AtomicInteger totalValidations = new AtomicInteger();
  private final AtomicInteger totalAborts = new AtomicInteger();
  private final AtomicInteger committedParallel = new AtomicInteger();

  // Execution-phase instrumentation (see BlockStmStats): snapshotNanos = time to mint the single
  // parent Bonsai view + flat pre-snapshot wrapper; execPhaseNanos = the PARALLEL EXECUTION PHASE
  // (worker pool start -> termination) in isolation. Neither includes the downstream serial Bonsai
  // trie commit, which happens in the block processor after this preprocessing returns.
  private volatile long snapshotNanos = 0L;
  private volatile long execPhaseNanos = 0L;

  /**
   * @param transactionProcessor the mainnet transaction processor (EVM)
   * @param numThreads worker-pool size (typically NCPU)
   */
  public AereBlockStmEngine(
      final MainnetTransactionProcessor transactionProcessor, final int numThreads) {
    this.transactionProcessor = transactionProcessor;
    this.numThreads = Math.max(1, numThreads);
  }

  /** Per-transaction net outcome captured by the parallel phase. */
  private static final class MvOutcome {
    final Map<MvKey, Object> writes;
    final Set<MvKey> writeKeys;
    final List<Map.Entry<Address, Map<UInt256, UInt256>>> storageByAddr;
    final Map<Address, long[]> nonceByAddr; // addr -> [nonce] if written
    final Map<Address, Wei> balanceByAddr; // addr -> balance if written
    final Map<Address, Bytes> codeByAddr; // addr -> code if written
    final Set<Address> deleted;
    Wei beneficiaryDelta = Wei.ZERO;
    TransactionProcessingResult result;

    MvOutcome() {
      this.writes = new HashMap<>();
      this.writeKeys = new HashSet<>();
      this.storageByAddr = new ArrayList<>();
      this.nonceByAddr = new HashMap<>();
      this.balanceByAddr = new HashMap<>();
      this.codeByAddr = new HashMap<>();
      this.deleted = new HashSet<>();
    }
  }

  // ---- shared per-block execution state ----
  private MvMemory mv;
  private Scheduler scheduler;
  private List<Transaction> txns;
  private BlockHeader blockHeader;
  private Address beneficiary;
  private BlockHashLookup blockHashLookup;
  private Wei blobGasPrice;
  private Object[] slotLocks;
  private Map<MvKey, MvMemory.ReadDescriptor>[] lastReads;
  private Set<MvKey>[] lastWriteKeys;
  private final AtomicBoolean hardFail = new AtomicBoolean(false);

  @Override
  @SuppressWarnings({"unchecked", "rawtypes"})
  public void runAsyncBlock(
      final ProtocolContext protocolContext,
      final BlockHeader header,
      final List<Transaction> transactions,
      final Address miningBeneficiary,
      final BlockHashLookup blockHashLookupParam,
      final Wei blobGasPriceParam,
      final java.util.concurrent.Executor executorUnused,
      final Optional<BlockAccessListBuilder> blockAccessListBuilder,
      final Optional<BlockHeader> maybeParentHeader) {

    final int n = transactions.size();
    outcomes = new MvOutcome[n];
    success = false;
    if (n == 0 || maybeParentHeader.isEmpty()) {
      return;
    }

    // AERE Block-STM Track B: FLAT immutable base pre-snapshot shared lock-free by all workers.
    // Iteration 1 gave each worker its OWN frozen BonsaiWorldState and re-walked the parent trie on
    // every base read (task bottleneck #2: per-worker Bonsai-view minting + layered-trie traversal
    // per read). Here we mint the parent Bonsai view exactly ONCE, wrap it in a FlatBaseSnapshot
    // that materialises each base value ONCE into an in-memory ConcurrentHashMap, and hand the SAME
    // snapshot to every worker. Hot-path base reads become lock-free O(1) hashmap lookups with no
    // trie traversal and no per-worker view. The base state is immutable for the round, so all
    // workers observe identical parent values and serial equivalence holds (parallelRoot ==
    // sequentialRoot). snapshotNanos captures this one-time mint separately from execPhaseNanos.
    final long snapT0 = System.nanoTime();
    final List<BonsaiWorldState> openStates = new ArrayList<>(1);
    try {
      final BonsaiWorldState ws =
          getWorldState(protocolContext, maybeParentHeader.get()).orElse(null);
      if (ws == null) {
        return; // success stays false -> sequential fallback
      }
      ws.disableCacheMerkleTrieLoader();
      openStates.add(ws);
      final BaseReader sharedBase = new FlatBaseSnapshot(ws);
      this.snapshotNanos = System.nanoTime() - snapT0;

      this.mv = new MvMemory();
      this.scheduler = new Scheduler(n);
      this.txns = transactions;
      this.blockHeader = header;
      this.beneficiary = miningBeneficiary;
      this.blockHashLookup = blockHashLookupParam;
      this.blobGasPrice = blobGasPriceParam;
      this.slotLocks = new Object[n];
      this.lastReads = new Map[n];
      this.lastWriteKeys = new Set[n];
      for (int i = 0; i < n; i++) {
        slotLocks[i] = new Object();
        lastWriteKeys[i] = new HashSet<>();
      }
      hardFail.set(false);

      // EXECUTION PHASE (timed in isolation from the snapshot mint above and from the downstream
      // serial Bonsai trie commit that runs after this method returns). All workers share the one
      // FlatBaseSnapshot; its hot-path reads are lock-free, so distinct-key base reads never contend.
      final long execT0 = System.nanoTime();
      final ExecutorService pool = Executors.newFixedThreadPool(numThreads);
      try {
        for (int t = 0; t < numThreads; t++) {
          pool.execute(() -> worker(sharedBase));
        }
        pool.shutdown();
        final boolean finished = pool.awaitTermination(PARALLEL_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        if (!finished) {
          pool.shutdownNow();
        }
        this.execPhaseNanos = System.nanoTime() - execT0;
        success = finished && scheduler.done() && !hardFail.get();
      } catch (final InterruptedException ie) {
        Thread.currentThread().interrupt();
        pool.shutdownNow();
        this.execPhaseNanos = System.nanoTime() - execT0;
        success = false;
      }
      if (!success) {
        LOG.info(
            "AERE Block-STM: parallel phase did not verify (done={}, hardFail={}); block falls back"
                + " to sequential per-transaction execution",
            scheduler.done(),
            hardFail.get());
      }
    } catch (final RuntimeException ex) {
      LOG.info("AERE Block-STM: parallel preprocessing error; sequential fallback", ex);
      success = false;
    } finally {
      for (final BonsaiWorldState ws : openStates) {
        try {
          ws.close();
        } catch (final Exception ignored) {
          // best-effort close
        }
      }
    }
  }

  private void worker(final BaseReader base) {
    try {
      Scheduler.Task task = scheduler.nextTask();
      while (!hardFail.get()) {
        switch (task.kind()) {
          case DONE:
            return;
          case NO_TASK:
            task = scheduler.nextTask();
            break;
          case EXECUTION:
            task = tryExecute(base, task.idx(), task.inc());
            break;
          case VALIDATION:
            task = tryValidate(task.idx(), task.inc());
            break;
          default:
            return;
        }
      }
    } catch (final Throwable th) {
      hardFail.set(true);
      LOG.debug("AERE Block-STM worker aborted", th);
    }
  }

  private Scheduler.Task tryExecute(final BaseReader base, final int idx, final int inc) {
    while (true) {
      if (hardFail.get()) {
        return Scheduler.Task.NO_TASK;
      }
      final MvContext ctx = new MvContext(idx, mv, base, beneficiary);
      final MvBaseLayer baseLayer = new MvBaseLayer(ctx);
      final WorldUpdater txUpdater = baseLayer.updater();
      totalExecutions.incrementAndGet();

      TransactionProcessingResult res = null;
      try {
        res =
            transactionProcessor.processTransaction(
                txUpdater,
                blockHeader,
                txns.get(idx).detachedCopy(),
                beneficiary,
                OperationTracer.NO_TRACING,
                blockHashLookup,
                TransactionValidationParams.processingBlock(),
                blobGasPrice,
                Optional.empty());
      } catch (final RuntimeException ex) {
        if (ctx.blockedOn < 0) {
          throw ex; // genuine failure -> worker aborts -> sequential fallback
        }
        // else: a routed read parked; fall through to dependency handling
      }

      if (ctx.blockedOn >= 0) {
        final int blocking = ctx.blockedOn;
        if (scheduler.addDependency(idx, blocking)) {
          return Scheduler.Task.NO_TASK; // parked
        }
        continue; // dependency already resolved; re-run same incarnation
      }

      final MvOutcome outcome = harvest(ctx, baseLayer, txUpdater, res);
      final Set<MvKey> prevKeys;
      synchronized (slotLocks[idx]) {
        prevKeys = lastWriteKeys[idx];
      }
      final boolean wroteNewPath = mv.applyWriteSet(idx, inc, outcome.writes, prevKeys);
      synchronized (slotLocks[idx]) {
        lastReads[idx] = ctx.reads;
        lastWriteKeys[idx] = outcome.writeKeys;
        outcomes[idx] = outcome;
      }
      return scheduler.finishExecution(idx, inc, wroteNewPath);
    }
  }

  private Scheduler.Task tryValidate(final int idx, final int inc) {
    totalValidations.incrementAndGet();
    final Map<MvKey, MvMemory.ReadDescriptor> reads;
    synchronized (slotLocks[idx]) {
      reads = lastReads[idx];
    }
    boolean valid = true;
    if (reads != null) {
      for (final Map.Entry<MvKey, MvMemory.ReadDescriptor> e : reads.entrySet()) {
        final MvMemory.ReadResult now = mv.read(e.getKey(), idx);
        final boolean matches = !now.isBlocked() && e.getValue().sameProvenance(now.descriptor());
        if (!matches) {
          valid = false;
          break;
        }
      }
    }
    final boolean aborted = !valid && scheduler.tryValidationAbort(idx, inc);
    if (aborted) {
      totalAborts.incrementAndGet();
      final Set<MvKey> keys;
      synchronized (slotLocks[idx]) {
        keys = lastWriteKeys[idx];
      }
      if (keys != null) {
        mv.markEstimates(idx, keys);
      }
    }
    return scheduler.finishValidation(idx, aborted);
  }

  private MvOutcome harvest(
      final MvContext ctx,
      final MvBaseLayer baseLayer,
      final WorldUpdater txUpdater,
      final TransactionProcessingResult res) {
    final MvOutcome o = new MvOutcome();
    o.result = res;

    for (final Account acct : txUpdater.getTouchedAccounts()) {
      final Address a = acct.getAddress();
      final MvAccount seed = baseLayer.materializedAccount(a);
      final long seedNonce = seed == null ? 0L : seed.seededNonce();
      final Wei seedBalance = seed == null ? Wei.ZERO : seed.seededBalance();
      final Hash seedCodeHash = seed == null ? Hash.EMPTY : seed.seededCodeHash();

      final long nonce = acct.getNonce();
      if (nonce != seedNonce) {
        o.nonceByAddr.put(a, new long[] {nonce});
        final MvKey k = MvKey.nonce(a);
        o.writes.put(k, Long.valueOf(nonce));
        o.writeKeys.add(k);
      }

      if (ctx.isBeneficiary(a)) {
        final Wei bal = acct.getBalance();
        o.beneficiaryDelta = bal.subtract(seedBalance);
      } else {
        final Wei bal = acct.getBalance();
        if (!bal.equals(seedBalance)) {
          o.balanceByAddr.put(a, bal);
          final MvKey k = MvKey.balance(a);
          o.writes.put(k, bal);
          o.writeKeys.add(k);
        }
      }

      final Hash codeHash = acct.getCodeHash();
      if (!codeHash.equals(seedCodeHash)) {
        final Bytes code = acct.getCode();
        o.codeByAddr.put(a, code);
        final MvKey k = MvKey.code(a);
        o.writes.put(k, code);
        o.writeKeys.add(k);
      }

      final Map<UInt256, UInt256> updated =
          (acct instanceof MutableAccount) ? ((MutableAccount) acct).getUpdatedStorage() : null;
      if (updated != null && !updated.isEmpty()) {
        final Map<UInt256, UInt256> copy = new HashMap<>(updated);
        o.storageByAddr.add(Map.entry(a, copy));
        for (final Map.Entry<UInt256, UInt256> se : copy.entrySet()) {
          final MvKey k = MvKey.storage(a, se.getKey());
          o.writes.put(k, se.getValue());
          o.writeKeys.add(k);
        }
      }
    }

    for (final Address d : txUpdater.getDeletedAccountAddresses()) {
      o.deleted.add(d);
      // reflect clearing in MVMemory so higher transactions read cleared state
      final MvKey bk = MvKey.balance(d);
      final MvKey nk = MvKey.nonce(d);
      final MvKey ck = MvKey.code(d);
      o.writes.put(bk, Wei.ZERO);
      o.writes.put(nk, Long.valueOf(0L));
      o.writes.put(ck, Bytes.EMPTY);
      o.writeKeys.add(bk);
      o.writeKeys.add(nk);
      o.writeKeys.add(ck);
    }
    return o;
  }

  /**
   * Commit phase: called by the block processor in strict block order (location 0..n-1) on the real
   * world state. Applies transaction {@code location}'s parallel outcome and returns its result, or
   * empty to request sequential re-execution for this transaction.
   */
  @Override
  public Optional<TransactionProcessingResult> getProcessingResult(
      final MutableWorldState worldState,
      final Address miningBeneficiary,
      final Transaction transaction,
      final int location,
      final Optional<Counter> confirmedParallelizedTransactionCounter,
      final Optional<Counter> conflictingButCachedTransactionCounter) {

    if (!success || outcomes == null || location >= outcomes.length) {
      return Optional.empty();
    }
    final MvOutcome o = outcomes[location];
    if (o == null || o.result == null || !o.result.isSuccessful()) {
      return Optional.empty();
    }
    try {
      final WorldUpdater updater = worldState.updater();
      // deletions win over writes for the same address
      for (final Map.Entry<Address, Wei> e : o.balanceByAddr.entrySet()) {
        if (!o.deleted.contains(e.getKey())) {
          updater.getOrCreate(e.getKey()).setBalance(e.getValue());
        }
      }
      for (final Map.Entry<Address, long[]> e : o.nonceByAddr.entrySet()) {
        if (!o.deleted.contains(e.getKey())) {
          updater.getOrCreate(e.getKey()).setNonce(e.getValue()[0]);
        }
      }
      for (final Map.Entry<Address, Bytes> e : o.codeByAddr.entrySet()) {
        if (!o.deleted.contains(e.getKey())) {
          updater.getOrCreate(e.getKey()).setCode(e.getValue());
        }
      }
      for (final Map.Entry<Address, Map<UInt256, UInt256>> e : o.storageByAddr) {
        if (o.deleted.contains(e.getKey())) {
          continue;
        }
        final MutableAccount ra = updater.getOrCreate(e.getKey());
        for (final Map.Entry<UInt256, UInt256> se : e.getValue().entrySet()) {
          ra.setStorageValue(se.getKey(), se.getValue());
        }
      }
      if (!o.beneficiaryDelta.isZero()) {
        updater.getOrCreate(miningBeneficiary).incrementBalance(o.beneficiaryDelta);
      }
      for (final Address d : o.deleted) {
        updater.deleteAccount(d);
      }
      updater.commit();
      committedParallel.incrementAndGet();
      confirmedParallelizedTransactionCounter.ifPresent(Counter::inc);
      o.result.setIsProcessedInParallel(Optional.of(Boolean.TRUE));
      return Optional.of(o.result);
    } catch (final RuntimeException ex) {
      LOG.info("AERE Block-STM: commit of tx {} failed; sequential fallback", location, ex);
      return Optional.empty();
    }
  }

  @Override
  protected org.hyperledger.besu.ethereum.mainnet.parallelization.ParallelizedTransactionContext
      runTransaction(
          final ProtocolContext protocolContext,
          final BlockHeader header,
          final int transactionLocation,
          final Transaction transaction,
          final Address miningBeneficiary,
          final BlockHashLookup blockHashLookupParam,
          final Wei blobGasPriceParam,
          final Optional<BlockAccessListBuilder> blockAccessListBuilder,
          final Optional<BlockHeader> maybeParentHeader) {
    // Unused: AERE Block-STM overrides runAsyncBlock wholesale.
    return null;
  }

  /** @return whether the last parallel run verified (reached done with no hard failure). */
  public boolean lastRunSucceeded() {
    return success;
  }

  /** @return Block-STM statistics for the last run. */
  public BlockStmStats stats() {
    return new BlockStmStats(
        outcomes == null ? 0 : outcomes.length,
        numThreads,
        totalExecutions.get(),
        totalValidations.get(),
        totalAborts.get(),
        committedParallel.get(),
        success,
        snapshotNanos,
        execPhaseNanos);
  }

  /** @return wall-clock nanos of the last parallel EXECUTION PHASE (worker pool only). */
  public long execPhaseNanos() {
    return execPhaseNanos;
  }

  /** @return wall-clock nanos spent building the last flat base pre-snapshot. */
  public long snapshotNanos() {
    return snapshotNanos;
  }
}
