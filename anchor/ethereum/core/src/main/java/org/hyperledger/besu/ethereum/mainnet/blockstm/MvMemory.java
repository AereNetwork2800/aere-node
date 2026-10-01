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

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Multi-version shared memory (MVMemory). Faithful Java port of the AERE Rust {@code mvmemory.rs}
 * (Gelashvili et al. 2022).
 *
 * <p>For every {@link MvKey}, MVMemory keeps an ordered map {@code txnIndex -> Cell}, where a cell
 * is either a concrete value written by that transaction's latest incarnation, or an ESTIMATE
 * placeholder (a marker that a lower transaction previously wrote here but is currently being
 * re-executed, so its value is not trustworthy).
 *
 * <p>A read by transaction {@code i} for key {@code k} returns the entry of the HIGHEST transaction
 * {@code j < i} that wrote {@code k}. That is what makes speculative parallel execution
 * serial-equivalent: transaction {@code i} always observes the writes of all lower-indexed
 * transactions that have run, and nothing from higher ones.
 *
 * <p>Storage is sharded across many independent locks keyed by a hash of the key, so
 * non-conflicting transactions touch disjoint locks and run without contention.
 */
@SuppressWarnings("MissingSummary")
public class MvMemory {

  private static final int SHARDS = 256;

  /** What a read observed, recorded into the reader's read set for later validation. */
  public enum DescKind {
    /** Nothing below the reader wrote this key: it came from base state. */
    BASE,
    /** It was written by some (txnIndex, incarnation). */
    VERSION
  }

  /** A read-set descriptor: BASE, or VERSION(txnIndex, incarnation). */
  public static final class ReadDescriptor {
    /** Shared BASE singleton. */
    public static final ReadDescriptor BASE = new ReadDescriptor(DescKind.BASE, -1, -1);

    private final DescKind kind;
    private final int txnIndex;
    private final int incarnation;

    private ReadDescriptor(final DescKind kind, final int txnIndex, final int incarnation) {
      this.kind = kind;
      this.txnIndex = txnIndex;
      this.incarnation = incarnation;
    }

    static ReadDescriptor version(final int txnIndex, final int incarnation) {
      return new ReadDescriptor(DescKind.VERSION, txnIndex, incarnation);
    }

    /** @return true if this descriptor is a BASE read. */
    public boolean isBase() {
      return kind == DescKind.BASE;
    }

    boolean sameProvenance(final ReadDescriptor other) {
      if (kind != other.kind) {
        return false;
      }
      if (kind == DescKind.BASE) {
        return true;
      }
      return txnIndex == other.txnIndex && incarnation == other.incarnation;
    }
  }

  /** Live read outcome: OK(descriptor,value) or BLOCKED(blockingTxn). */
  public static final class ReadResult {
    final boolean blocked;
    final int blockingTxn;
    final ReadDescriptor descriptor;
    final Object value;

    private ReadResult(
        final boolean blocked,
        final int blockingTxn,
        final ReadDescriptor descriptor,
        final Object value) {
      this.blocked = blocked;
      this.blockingTxn = blockingTxn;
      this.descriptor = descriptor;
      this.value = value;
    }

    static ReadResult ok(final ReadDescriptor d, final Object v) {
      return new ReadResult(false, -1, d, v);
    }

    static ReadResult blocked(final int blockingTxn) {
      return new ReadResult(true, blockingTxn, null, null);
    }

    /** @return true if this read hit an ESTIMATE and the reader must park. */
    public boolean isBlocked() {
      return blocked;
    }

    /** @return the blocking txn index (valid iff {@link #isBlocked()}). */
    public int blockingTxn() {
      return blockingTxn;
    }

    /** @return the observed provenance descriptor (valid iff not blocked). */
    public ReadDescriptor descriptor() {
      return descriptor;
    }

    /** @return the observed value, or null for a BASE read (caller falls back to base state). */
    public Object value() {
      return value;
    }
  }

  private static final class Cell {
    final boolean estimate;
    final int incarnation;
    final Object value;

    private Cell(final boolean estimate, final int incarnation, final Object value) {
      this.estimate = estimate;
      this.incarnation = incarnation;
      this.value = value;
    }

    static Cell value(final int inc, final Object v) {
      return new Cell(false, inc, v);
    }

    static final Cell ESTIMATE = new Cell(true, -1, null);
  }

  private final ReentrantLock[] locks = new ReentrantLock[SHARDS];
  // shard -> (key -> (txnIndex -> Cell))
  private final Map<MvKey, TreeMap<Integer, Cell>>[] shards;

  /** New empty MVMemory. */
  @SuppressWarnings({"unchecked", "rawtypes"})
  public MvMemory() {
    shards = new Map[SHARDS];
    for (int i = 0; i < SHARDS; i++) {
      locks[i] = new ReentrantLock();
      shards[i] = new HashMap<>();
    }
  }

  /**
   * Read the value visible to {@code txnIdx}: the highest entry strictly below it.
   *
   * @param key the key
   * @param txnIdx the reading transaction index
   * @return the read result
   */
  public ReadResult read(final MvKey key, final int txnIdx) {
    final int s = key.shard(SHARDS);
    locks[s].lock();
    try {
      final TreeMap<Integer, Cell> versions = shards[s].get(key);
      if (versions != null) {
        final Map.Entry<Integer, Cell> e = versions.lowerEntry(txnIdx);
        if (e != null) {
          final Cell cell = e.getValue();
          if (cell.estimate) {
            return ReadResult.blocked(e.getKey());
          }
          return ReadResult.ok(ReadDescriptor.version(e.getKey(), cell.incarnation), cell.value);
        }
      }
      return ReadResult.ok(ReadDescriptor.BASE, null);
    } finally {
      locks[s].unlock();
    }
  }

  /**
   * Install {@code txnIdx}'s new write set (incarnation {@code inc}); remove stale entries the
   * previous incarnation wrote but this one no longer does. Returns true if the written key-SET
   * changed (a key added or removed) — Block-STM's "wrote a new path", which triggers revalidation
   * of the suffix.
   *
   * @param txnIdx the writing transaction
   * @param inc the incarnation
   * @param writes the new write set
   * @param prevKeys the keys written by the previous incarnation
   * @return whether the written key-set changed
   */
  public boolean applyWriteSet(
      final int txnIdx,
      final int inc,
      final Map<MvKey, Object> writes,
      final Set<MvKey> prevKeys) {
    for (final Map.Entry<MvKey, Object> w : writes.entrySet()) {
      final MvKey k = w.getKey();
      final int s = k.shard(SHARDS);
      locks[s].lock();
      try {
        shards[s].computeIfAbsent(k, kk -> new TreeMap<>()).put(txnIdx, Cell.value(inc, w.getValue()));
      } finally {
        locks[s].unlock();
      }
    }
    boolean removedAny = false;
    for (final MvKey k : prevKeys) {
      if (!writes.containsKey(k)) {
        final int s = k.shard(SHARDS);
        locks[s].lock();
        try {
          final TreeMap<Integer, Cell> versions = shards[s].get(k);
          if (versions != null) {
            versions.remove(txnIdx);
          }
        } finally {
          locks[s].unlock();
        }
        removedAny = true;
      }
    }
    boolean addedAny = false;
    for (final MvKey k : writes.keySet()) {
      if (!prevKeys.contains(k)) {
        addedAny = true;
        break;
      }
    }
    return addedAny || removedAny;
  }

  /**
   * Convert all of {@code txnIdx}'s current writes (over {@code keys}) into ESTIMATE placeholders,
   * so any concurrent higher transaction that reads one of these keys blocks on {@code txnIdx}
   * instead of consuming a soon-to-be-wrong value.
   *
   * @param txnIdx the aborted transaction
   * @param keys its written keys
   */
  public void markEstimates(final int txnIdx, final Set<MvKey> keys) {
    for (final MvKey k : keys) {
      final int s = k.shard(SHARDS);
      locks[s].lock();
      try {
        final TreeMap<Integer, Cell> versions = shards[s].get(k);
        if (versions != null && versions.containsKey(txnIdx)) {
          versions.put(txnIdx, Cell.ESTIMATE);
        }
      } finally {
        locks[s].unlock();
      }
    }
  }
}
