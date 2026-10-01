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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The Block-STM collaborative scheduler (Gelashvili et al. 2022, Algorithm 3). Faithful Java port of
 * the AERE Rust {@code scheduler.rs}.
 *
 * <p>Hands out EXECUTION and VALIDATION tasks to a worker pool. Two cursors ({@code executionIdx},
 * {@code validationIdx}) drive it; validation of a lower index always takes priority over execution
 * of a higher one. When a transaction aborts or writes a new path, the relevant cursor is decreased
 * so the affected range is revisited. The block is done when both cursors have passed the end AND no
 * task is in flight AND no decrease happened during the check. Dependencies are handled without
 * condvars via parking on the blocker's dependency list.
 */
@SuppressWarnings("MissingSummary")
public class Scheduler {

  /** Task type handed to a worker. */
  public enum TaskKind {
    /** Run incarnation {@code inc} of transaction {@code idx}. */
    EXECUTION,
    /** Re-check {@code idx}'s read set. */
    VALIDATION,
    /** No task available right now; retry. */
    NO_TASK,
    /** Block fully executed & validated. */
    DONE
  }

  /** A unit of work, or a control signal. */
  public static final class Task {
    /** Shared NO_TASK singleton. */
    public static final Task NO_TASK = new Task(TaskKind.NO_TASK, -1, -1);
    /** Shared DONE singleton. */
    public static final Task DONE = new Task(TaskKind.DONE, -1, -1);

    final TaskKind kind;
    final int idx;
    final int inc;

    Task(final TaskKind kind, final int idx, final int inc) {
      this.kind = kind;
      this.idx = idx;
      this.inc = inc;
    }

    /** @return the task kind */
    public TaskKind kind() {
      return kind;
    }

    /** @return the transaction index */
    public int idx() {
      return idx;
    }

    /** @return the incarnation */
    public int inc() {
      return inc;
    }
  }

  private enum StatusKind {
    READY_TO_EXECUTE,
    EXECUTING,
    SUSPENDED,
    EXECUTED,
    ABORTING
  }

  private static final class Status {
    StatusKind kind;
    int inc;

    Status(final StatusKind kind, final int inc) {
      this.kind = kind;
      this.inc = inc;
    }
  }

  private final int numTxns;
  private final AtomicInteger executionIdx = new AtomicInteger(0);
  private final AtomicInteger validationIdx = new AtomicInteger(0);
  private final AtomicInteger decreaseCnt = new AtomicInteger(0);
  private final AtomicInteger numActiveTasks = new AtomicInteger(0);
  private final AtomicBoolean done = new AtomicBoolean(false);
  private final Status[] status;
  private final ReentrantLock[] statusLocks;
  private final List<Integer>[] dependencies;
  private final ReentrantLock[] depLocks;

  /**
   * New scheduler over {@code numTxns} transactions.
   *
   * @param numTxns transaction count
   */
  @SuppressWarnings({"unchecked", "rawtypes"})
  public Scheduler(final int numTxns) {
    this.numTxns = numTxns;
    this.status = new Status[numTxns];
    this.statusLocks = new ReentrantLock[numTxns];
    this.dependencies = new List[numTxns];
    this.depLocks = new ReentrantLock[numTxns];
    for (int i = 0; i < numTxns; i++) {
      status[i] = new Status(StatusKind.READY_TO_EXECUTE, 0);
      statusLocks[i] = new ReentrantLock();
      dependencies[i] = new ArrayList<>();
      depLocks[i] = new ReentrantLock();
    }
  }

  /** @return true once the block is fully executed & validated. */
  public boolean done() {
    return done.get();
  }

  private void decreaseExecutionIdx(final int target) {
    executionIdx.getAndUpdate(cur -> Math.min(cur, target));
    decreaseCnt.incrementAndGet();
  }

  private void decreaseValidationIdx(final int target) {
    validationIdx.getAndUpdate(cur -> Math.min(cur, target));
    decreaseCnt.incrementAndGet();
  }

  private void checkDone() {
    final int observed = decreaseCnt.get();
    if (executionIdx.get() >= numTxns
        && validationIdx.get() >= numTxns
        && numActiveTasks.get() == 0
        && decreaseCnt.get() == observed) {
      done.set(true);
    }
  }

  private Task tryIncarnate(final int idx) {
    if (idx < numTxns) {
      statusLocks[idx].lock();
      try {
        if (status[idx].kind == StatusKind.READY_TO_EXECUTE) {
          final int inc = status[idx].inc;
          status[idx].kind = StatusKind.EXECUTING;
          return new Task(TaskKind.EXECUTION, idx, inc);
        }
      } finally {
        statusLocks[idx].unlock();
      }
    }
    numActiveTasks.decrementAndGet();
    return null;
  }

  private Task nextVersionToExecute() {
    if (executionIdx.get() >= numTxns) {
      checkDone();
      return null;
    }
    numActiveTasks.incrementAndGet();
    final int idx = executionIdx.getAndIncrement();
    return tryIncarnate(idx);
  }

  private Task nextVersionToValidate() {
    if (validationIdx.get() >= numTxns) {
      checkDone();
      return null;
    }
    numActiveTasks.incrementAndGet();
    final int idx = validationIdx.getAndIncrement();
    if (idx < numTxns) {
      statusLocks[idx].lock();
      try {
        if (status[idx].kind == StatusKind.EXECUTED) {
          return new Task(TaskKind.VALIDATION, idx, status[idx].inc);
        }
      } finally {
        statusLocks[idx].unlock();
      }
    }
    numActiveTasks.decrementAndGet();
    return null;
  }

  /**
   * Main entry point workers spin on.
   *
   * @return a task, NO_TASK (retry), or DONE
   */
  public Task nextTask() {
    int idle = 0;
    while (true) {
      if (done.get()) {
        return Task.DONE;
      }
      final int v = validationIdx.get();
      final int e = executionIdx.get();
      Task task = (v < e) ? nextVersionToValidate() : nextVersionToExecute();
      if (task == null && v < e) {
        // The preferred lower-index validation had nothing runnable (its target is still
        // EXECUTING on another worker). Rather than busy-draining validationIdx while pending
        // independent EXECUTION tasks sit ungrabbed (which starved real parallel work and made
        // the execution phase anti-scale with worker count), try to grab a pending execution.
        // This is scheduling-order only: executing any READY incarnation in any order is already
        // permitted by Block-STM, and read-set validation still re-checks and re-executes on any
        // conflict, so the committed result stays bit-identical to sequential.
        task = nextVersionToExecute();
      }
      if (task != null) {
        return task;
      }
      if (done.get()) {
        return Task.DONE;
      }
      // Nothing runnable right now: back off so idle workers stop ping-ponging the shared
      // cursors/locks across cores (that cache-line contention slows the workers doing real
      // execution). Pure CPU hint / brief park; does not alter task selection or ordering.
      if (++idle < 128) {
        Thread.onSpinWait();
      } else {
        java.util.concurrent.locks.LockSupport.parkNanos(Math.min((idle - 127) * 512L, 50_000L));
      }
    }
  }

  /**
   * Register that {@code idx} depends on {@code blocking} (it read {@code blocking}'s ESTIMATE).
   *
   * @param idx the reader
   * @param blocking the blocker
   * @return true if {@code idx} was parked (caller drops the task); false if {@code blocking}
   *     already finished (caller re-executes {@code idx})
   */
  public boolean addDependency(final int idx, final int blocking) {
    statusLocks[blocking].lock();
    try {
      if (status[blocking].kind == StatusKind.EXECUTED) {
        return false;
      }
      depLocks[blocking].lock();
      try {
        dependencies[blocking].add(idx);
      } finally {
        depLocks[blocking].unlock();
      }
      statusLocks[idx].lock();
      try {
        if (status[idx].kind == StatusKind.EXECUTING) {
          status[idx].kind = StatusKind.SUSPENDED;
        }
      } finally {
        statusLocks[idx].unlock();
      }
    } finally {
      statusLocks[blocking].unlock();
    }
    numActiveTasks.decrementAndGet();
    return true;
  }

  private void resume(final int idx) {
    statusLocks[idx].lock();
    try {
      if (status[idx].kind == StatusKind.SUSPENDED) {
        status[idx].kind = StatusKind.READY_TO_EXECUTE;
      }
    } finally {
      statusLocks[idx].unlock();
    }
  }

  private void setReadyAfterAbort(final int idx) {
    statusLocks[idx].lock();
    try {
      if (status[idx].kind == StatusKind.ABORTING) {
        status[idx].kind = StatusKind.READY_TO_EXECUTE;
        status[idx].inc = status[idx].inc + 1;
      }
    } finally {
      statusLocks[idx].unlock();
    }
  }

  private void setExecuted(final int idx, final int inc) {
    statusLocks[idx].lock();
    try {
      status[idx].kind = StatusKind.EXECUTED;
      status[idx].inc = inc;
    } finally {
      statusLocks[idx].unlock();
    }
  }

  /**
   * Called after an execution task completes.
   *
   * @param idx transaction
   * @param inc incarnation
   * @param wroteNewPath whether the written key-set changed vs the previous incarnation
   * @return a follow-up task (inheriting the active-task unit) or NO_TASK (releasing it)
   */
  public Task finishExecution(final int idx, final int inc, final boolean wroteNewPath) {
    setExecuted(idx, inc);

    final List<Integer> deps;
    depLocks[idx].lock();
    try {
      deps = new ArrayList<>(dependencies[idx]);
      dependencies[idx].clear();
    } finally {
      depLocks[idx].unlock();
    }
    if (!deps.isEmpty()) {
      final int minDep = Collections.min(deps);
      for (final int d : deps) {
        resume(d);
      }
      decreaseExecutionIdx(minDep);
    }

    if (validationIdx.get() > idx) {
      if (wroteNewPath) {
        decreaseValidationIdx(idx);
        numActiveTasks.decrementAndGet();
        return Task.NO_TASK;
      } else {
        return new Task(TaskKind.VALIDATION, idx, inc);
      }
    } else {
      numActiveTasks.decrementAndGet();
      return Task.NO_TASK;
    }
  }

  /**
   * Attempt to win the right to abort {@code idx} at {@code inc}.
   *
   * @param idx transaction
   * @param inc incarnation
   * @return true iff this caller flipped EXECUTED(inc) -> ABORTING(inc)
   */
  public boolean tryValidationAbort(final int idx, final int inc) {
    statusLocks[idx].lock();
    try {
      if (status[idx].kind == StatusKind.EXECUTED && status[idx].inc == inc) {
        status[idx].kind = StatusKind.ABORTING;
        return true;
      }
      return false;
    } finally {
      statusLocks[idx].unlock();
    }
  }

  /**
   * Called after a validation task.
   *
   * @param idx transaction
   * @param aborted whether validation failed AND this caller won {@link #tryValidationAbort}
   * @return a follow-up execution task (inheriting the active-task unit) or NO_TASK (releasing it)
   */
  public Task finishValidation(final int idx, final boolean aborted) {
    if (aborted) {
      setReadyAfterAbort(idx);
      decreaseValidationIdx(idx + 1);
      if (executionIdx.get() > idx) {
        final Task t = tryIncarnate(idx);
        return t == null ? Task.NO_TASK : t;
      }
    }
    numActiveTasks.decrementAndGet();
    return Task.NO_TASK;
  }
}
