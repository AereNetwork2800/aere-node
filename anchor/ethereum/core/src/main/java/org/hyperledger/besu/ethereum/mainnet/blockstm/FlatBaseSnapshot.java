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
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview.BonsaiWorldState;
import org.hyperledger.besu.evm.account.Account;

import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.units.bigints.UInt256;

/**
 * A FLAT, immutable, in-memory pre-snapshot of the parent-block base world state, shared lock-free
 * by every Block-STM worker.
 *
 * <p>Iteration-1 gave each worker its OWN frozen {@link BonsaiWorldState} view and routed every base
 * read through a layered-trie traversal. Two costs dominated cheap-tx blocks and capped scaling on
 * execution-bound blocks (task bottleneck #2): (1) minting {@code numThreads} BonsaiWorldState
 * snapshots per block, and (2) re-walking the parent trie on every read, on every worker, on every
 * re-execution incarnation, even for keys already seen.
 *
 * <p>This snapshot mints the parent Bonsai view exactly ONCE. Each distinct base value (account
 * facet triple, or one storage slot) is materialised the first time any worker touches it and cached
 * in a {@link ConcurrentHashMap}; every subsequent read by any worker/incarnation is a lock-free
 * O(1) hashmap lookup with no trie traversal. Cold loads (cache misses) route through the single
 * shared BonsaiWorldState and are serialised on {@link #loadLock} because a BonsaiWorldState is not
 * safe for concurrent {@code get}; this cold path is one-time-per-key and negligible for
 * execution-bound workloads, and the hot path is fully lock-free.
 *
 * <p>Serial-equivalence is preserved: the base state is immutable for the whole parallel round, so
 * every worker observes identical parent values regardless of load order (parallelRoot ==
 * sequentialRoot). An account is materialised as a whole {@link Shell} (existence + nonce + balance
 * + code) in one trie hit, so the common pattern of reading several facets of the same account costs
 * a single traversal.
 */
@SuppressWarnings("MissingSummary")
final class FlatBaseSnapshot implements BaseReader {

  /** Immutable materialised account facet triple. */
  private static final class Shell {
    final boolean exists;
    final long nonce;
    final Wei balance;
    final Bytes code;

    Shell(final boolean exists, final long nonce, final Wei balance, final Bytes code) {
      this.exists = exists;
      this.nonce = nonce;
      this.balance = balance;
      this.code = code;
    }
  }

  private static final Shell ABSENT = new Shell(false, 0L, Wei.ZERO, Bytes.EMPTY);

  /** Composite key for a materialised storage slot. */
  private static final class SlotKey {
    private final Address address;
    private final UInt256 slot;
    private final int hash;

    SlotKey(final Address address, final UInt256 slot) {
      this.address = address;
      this.slot = slot;
      this.hash = Objects.hash(address, slot);
    }

    @Override
    public boolean equals(final Object o) {
      if (this == o) {
        return true;
      }
      if (!(o instanceof SlotKey)) {
        return false;
      }
      final SlotKey k = (SlotKey) o;
      return address.equals(k.address) && slot.equals(k.slot);
    }

    @Override
    public int hashCode() {
      return hash;
    }
  }

  private final BonsaiWorldState bws;
  private final Object loadLock = new Object();
  private final ConcurrentHashMap<Address, Shell> accounts = new ConcurrentHashMap<>();
  private final ConcurrentHashMap<SlotKey, UInt256> storage = new ConcurrentHashMap<>();

  FlatBaseSnapshot(final BonsaiWorldState bws) {
    this.bws = bws;
  }

  private Shell shell(final Address a) {
    final Shell hit = accounts.get(a); // lock-free hot path
    if (hit != null) {
      return hit;
    }
    synchronized (loadLock) {
      final Shell again = accounts.get(a);
      if (again != null) {
        return again;
      }
      final Account acct = bws.get(a);
      final Shell shell =
          acct == null
              ? ABSENT
              : new Shell(true, acct.getNonce(), acct.getBalance(), acct.getCode());
      accounts.put(a, shell);
      return shell;
    }
  }

  @Override
  public boolean accountExists(final Address address) {
    return shell(address).exists;
  }

  @Override
  public long getNonce(final Address address) {
    return shell(address).nonce;
  }

  @Override
  public Wei getBalance(final Address address) {
    return shell(address).balance;
  }

  @Override
  public Bytes getCode(final Address address) {
    return shell(address).code;
  }

  @Override
  public UInt256 getStorageValue(final Address address, final UInt256 slot) {
    final SlotKey key = new SlotKey(address, slot);
    final UInt256 hit = storage.get(key); // lock-free hot path
    if (hit != null) {
      return hit;
    }
    synchronized (loadLock) {
      final UInt256 again = storage.get(key);
      if (again != null) {
        return again;
      }
      final Account acct = bws.get(address);
      final UInt256 value = acct == null ? UInt256.ZERO : acct.getStorageValue(slot);
      storage.put(key, value);
      return value;
    }
  }
}
