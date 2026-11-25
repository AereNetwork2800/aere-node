/*
 * Copyright contributors to Besu / AERE Network.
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
 */
package org.hyperledger.besu.ethereum.eth.transactions.layered;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.eth.transactions.PendingTransaction;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSchedule;
import org.hyperledger.besu.ethereum.trie.pathbased.common.provider.WorldStateQueryParams;
import org.hyperledger.besu.evm.account.Account;
import org.hyperledger.besu.evm.worldstate.WorldState;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE-D416 (2026-11-11): evicts from the layered pool a pending transaction whose sender cannot pay its upfront cost (gas limit
 * times max fee per gas, plus value, plus blob gas) at the chain head for N consecutive imported blocks, and remembers the hash of
 * an evicted REMOTE transaction so that a neighbour still holding it cannot bring it back while it is still unpayable.
 *
 * <p>Why: the layered pool admits such transactions (the pool validation params skip the balance check), never evicts by age
 * ({@code LayeredPendingTransactions.evictOldTransactions} is empty) and only demotes them at every block, so on chain 2800 seven
 * transactions of zero-balance senders stayed in every Besu pool from September (D-416), re-announced by every neighbour after
 * every restart.
 *
 * <p>Rules (from the internal design of D-416):
 *
 * <ul>
 *   <li>One observation per imported block above the last judged height. A transaction is UNPAYABLE when the balance read at the
 *       head is below ITS OWN upfront cost (never the cumulative cost of its siblings): +1. PAYABLE: the counter is forgotten. A
 *       state that cannot be read is UNKNOWN: the counter does not move (a failed read is never a zero balance).
 *   <li>Eviction at {@code remoteBlocks} for a remote transaction, at {@code localBlocks} for a local one (received through the
 *       node's own RPC), through the caller's remover (the pool's own INVALIDATED path).
 *   <li>The memory holds evicted REMOTE hashes, bounded in time and in number (oldest first). A remote re-admission of a
 *       remembered hash is refused only while the sender still cannot pay it; once payable it is admitted and forgotten. A local
 *       submission is never refused and removes the hash from the memory.
 * </ul>
 *
 * <p>Not consensus: nothing here judges a block, a header or a consensus message.
 */
public class AereUnpayableEviction {
  private static final Logger LOG = LoggerFactory.getLogger(AereUnpayableEviction.class);

  /** At least 3 h at the 0.5 s QBFT block period of chain 2800 (geth keeps non-executable txs 3 h). */
  public static final long DEFAULT_REMOTE_BLOCKS = 21_600L;

  /** Four times the remote window: at least 12 h at 0.5 s (the legacy Besu pool kept any tx 13 h). */
  public static final long DEFAULT_LOCAL_BLOCKS = 86_400L;

  /** Covers the longest measured serial rollout on 2800 (under 2 days) plus the local window. */
  public static final long DEFAULT_MEMORY_HOURS = 72L;

  /** Eleven times the largest pool measured on our chains (882 txs per validator, 28001 load bench). */
  public static final int DEFAULT_MEMORY_MAX = 10_000;

  public static final String PROP_DISABLE = "aere.txpool.unpayableEviction.disable";
  public static final String PROP_BLOCKS = "aere.txpool.unpayableEviction.blocks";
  public static final String PROP_LOCAL_BLOCKS = "aere.txpool.unpayableEviction.localBlocks";
  public static final String PROP_MEMORY_HOURS = "aere.txpool.unpayableEviction.memoryHours";
  public static final String PROP_MEMORY_MAX = "aere.txpool.unpayableEviction.memoryMax";

  private static final long SUMMARY_INTERVAL_MILLIS = 60_000L;
  private static final int SUMMARY_HASHES = 3;

  /** Balances of the given senders read from ONE state of the given head; empty when that state cannot be read. */
  @FunctionalInterface
  public interface BalanceSource {
    Optional<Map<Address, Wei>> balancesAt(final BlockHeader head, final Set<Address> senders);
  }

  private final boolean enabled;
  private final long remoteBlocks;
  private final long localBlocks;
  private final long memoryTtlMillis;
  private final int memoryMax;
  private final BalanceSource balanceSource;
  private final Function<Transaction, Wei> upfrontCost;
  private final LongSupplier clockMillis;

  private final Map<Hash, Long> unpayableObservations = new HashMap<>();
  // insertion order = eviction order: a re-eviction is removed and put again, so the eldest entry is always the oldest one
  private final LinkedHashMap<Hash, Long> evictedRemote = new LinkedHashMap<>();
  private long lastJudgedNumber = -1L;

  private long evictedSinceSummary = 0L;
  private long evictedLocalSinceSummary = 0L;
  private long refusedSinceSummary = 0L;
  private long unknownBlocksSinceSummary = 0L;
  private final List<Hash> summaryHashes = new ArrayList<>();
  private long lastSummaryMillis;

  public AereUnpayableEviction(
      final long remoteBlocks,
      final long localBlocks,
      final long memoryTtlMillis,
      final int memoryMax,
      final BalanceSource balanceSource,
      final Function<Transaction, Wei> upfrontCost,
      final LongSupplier clockMillis) {
    this(true, remoteBlocks, localBlocks, memoryTtlMillis, memoryMax, balanceSource, upfrontCost, clockMillis);
  }

  private AereUnpayableEviction(
      final boolean enabled,
      final long remoteBlocks,
      final long localBlocks,
      final long memoryTtlMillis,
      final int memoryMax,
      final BalanceSource balanceSource,
      final Function<Transaction, Wei> upfrontCost,
      final LongSupplier clockMillis) {
    this.enabled = enabled;
    this.remoteBlocks = remoteBlocks;
    this.localBlocks = localBlocks;
    this.memoryTtlMillis = memoryTtlMillis;
    this.memoryMax = memoryMax;
    this.balanceSource = balanceSource;
    this.upfrontCost = upfrontCost;
    this.clockMillis = clockMillis;
    this.lastSummaryMillis = clockMillis.getAsLong();
  }

  /** The rule switched off: no state read, no counter, no memory (the upstream behaviour). */
  public static AereUnpayableEviction disabled() {
    return new AereUnpayableEviction(
        false, 1L, 1L, 0L, 0, (head, senders) -> Optional.empty(), tx -> Wei.ZERO, () -> 0L);
  }

  /**
   * The production instance, configured from the system properties; an invalid value refuses the start (it is never silently
   * replaced by the default).
   */
  public static AereUnpayableEviction create(
      final ProtocolSchedule protocolSchedule, final ProtocolContext protocolContext) {
    return create(protocolSchedule, protocolContext, System::getProperty);
  }

  /** The same, with the properties read through {@code properties} (null = not set); the probes give a map, never the JVM's. */
  static AereUnpayableEviction create(
      final ProtocolSchedule protocolSchedule,
      final ProtocolContext protocolContext,
      final Function<String, String> properties) {
    if (Boolean.parseBoolean(properties.apply(PROP_DISABLE))) {
      LOG.info("AERE-D416 unpayable eviction DISABLED by {}", PROP_DISABLE);
      return disabled();
    }
    final long remote = positiveLong(properties, PROP_BLOCKS, DEFAULT_REMOTE_BLOCKS);
    final long local = positiveLong(properties, PROP_LOCAL_BLOCKS, DEFAULT_LOCAL_BLOCKS);
    final long hours = positiveLong(properties, PROP_MEMORY_HOURS, DEFAULT_MEMORY_HOURS);
    final long max = positiveLong(properties, PROP_MEMORY_MAX, DEFAULT_MEMORY_MAX);
    if (max > Integer.MAX_VALUE) {
      throw new IllegalArgumentException("AERE-D416: " + PROP_MEMORY_MAX + " too large: " + max);
    }
    final Blockchain blockchain = protocolContext.getBlockchain();
    LOG.info(
        "AERE-D416 unpayable eviction armed: remote after {} blocks, local after {} blocks, memory {} h / {} entries",
        remote,
        local,
        hours,
        max);
    return new AereUnpayableEviction(
        remote,
        local,
        hours * 3_600_000L,
        (int) max,
        worldStateBalances(protocolContext),
        tx ->
            tx.getUpfrontCost(
                protocolSchedule
                    .getByBlockHeader(blockchain.getChainHeadHeader())
                    .getGasCalculator()
                    .blobGasCost(tx.getBlobCount())),
        System::currentTimeMillis);
  }

  private static long positiveLong(
      final Function<String, String> properties, final String property, final long defaultValue) {
    final String raw = properties.apply(property);
    if (raw == null) {
      return defaultValue;
    }
    final long value;
    try {
      value = Long.parseLong(raw.trim());
    } catch (final NumberFormatException e) {
      throw new IllegalArgumentException("AERE-D416: " + property + " is not a number: " + raw, e);
    }
    if (value < 1) {
      throw new IllegalArgumentException("AERE-D416: " + property + " must be at least 1, is " + value);
    }
    return value;
  }

  /** Reads all the senders from ONE head state; any failure (open or read) is UNKNOWN, never a zero balance. */
  static BalanceSource worldStateBalances(final ProtocolContext protocolContext) {
    return (head, senders) -> {
      try (final WorldState state =
          protocolContext
              .getWorldStateArchive()
              .getWorldState(WorldStateQueryParams.withBlockHeaderAndNoUpdateNodeHead(head))
              .orElse(null)) {
        if (state == null) {
          return Optional.empty();
        }
        final Map<Address, Wei> balances = HashMap.newHashMap(senders.size());
        for (final Address sender : senders) {
          final Account account = state.get(sender);
          balances.put(sender, account == null ? Wei.ZERO : account.getBalance());
        }
        return Optional.of(balances);
      } catch (final Exception e) {
        LOG.debug("AERE-D416 head state {} not readable: {}", head.toLogString(), e.toString());
        return Optional.empty();
      }
    };
  }

  public boolean isEnabled() {
    return enabled;
  }

  /**
   * One observation of the pool at a newly imported head (called with the pool lock held, after the layers processed the block).
   *
   * @param head the imported head
   * @param pending every pending transaction of every layer, read before any removal of this call
   * @param remover removes one pending transaction from the pool
   * @return the evicted transactions
   */
  public synchronized List<PendingTransaction> onBlockAdded(
      final BlockHeader head,
      final List<PendingTransaction> pending,
      final Consumer<PendingTransaction> remover) {
    if (!enabled || head.getNumber() <= lastJudgedNumber) {
      return List.of();
    }
    lastJudgedNumber = head.getNumber();
    final long now = clockMillis.getAsLong();
    expireMemory(now);
    final Set<Hash> present = HashSet.newHashSet(pending.size());
    final Set<Address> senders = new HashSet<>();
    for (final PendingTransaction ptx : pending) {
      present.add(ptx.getHash());
      senders.add(ptx.getSender());
    }
    unpayableObservations.keySet().retainAll(present);
    if (pending.isEmpty()) {
      return List.of();
    }
    final Optional<Map<Address, Wei>> maybeBalances = balanceSource.balancesAt(head, senders);
    if (maybeBalances.isEmpty()) {
      unknownBlocksSinceSummary++;
      summarize(now);
      return List.of();
    }
    final Map<Address, Wei> balances = maybeBalances.get();
    final List<PendingTransaction> toEvict = new ArrayList<>();
    for (final PendingTransaction ptx : pending) {
      final Wei balance = balances.get(ptx.getSender());
      if (balance == null) {
        continue; // not read for this sender: UNKNOWN, the counter does not move
      }
      final Hash hash = ptx.getHash();
      if (balance.compareTo(upfrontCost.apply(ptx.getTransaction())) >= 0) {
        unpayableObservations.remove(hash);
        continue;
      }
      final long observed = unpayableObservations.merge(hash, 1L, Long::sum);
      final long limit = ptx.isReceivedFromLocalSource() ? localBlocks : remoteBlocks;
      if (observed >= limit) {
        toEvict.add(ptx);
      }
    }
    for (final PendingTransaction ptx : toEvict) {
      remover.accept(ptx);
      unpayableObservations.remove(ptx.getHash());
      evictedSinceSummary++;
      if (ptx.isReceivedFromLocalSource()) {
        evictedLocalSinceSummary++;
      } else {
        remember(ptx.getHash(), now);
      }
      if (summaryHashes.size() < SUMMARY_HASHES) {
        summaryHashes.add(ptx.getHash());
      }
      LOG.atDebug()
          .setMessage("AERE-D416 evicted unpayable {} tx {} at block {}")
          .addArgument(() -> ptx.isReceivedFromLocalSource() ? "local" : "remote")
          .addArgument(ptx::toTraceLog)
          .addArgument(head::getNumber)
          .log();
    }
    summarize(now);
    return toEvict;
  }

  /**
   * Whether a transaction about to be added must be refused (called with the pool lock held): only a REMOTE transaction this node
   * evicted, still remembered, whose sender still cannot pay it with the account read for this admission.
   */
  public synchronized boolean refuseReadmission(
      final PendingTransaction pendingTransaction, final Optional<Account> maybeSenderAccount) {
    if (!enabled) {
      return false;
    }
    final Hash hash = pendingTransaction.getHash();
    if (pendingTransaction.isReceivedFromLocalSource()) {
      evictedRemote.remove(hash);
      return false;
    }
    expireMemory(clockMillis.getAsLong());
    if (!evictedRemote.containsKey(hash)) {
      return false;
    }
    final Wei balance = maybeSenderAccount.map(Account::getBalance).orElse(Wei.ZERO);
    if (balance.compareTo(upfrontCost.apply(pendingTransaction.getTransaction())) >= 0) {
      evictedRemote.remove(hash);
      return false;
    }
    refusedSinceSummary++;
    return true;
  }

  private void remember(final Hash hash, final long now) {
    evictedRemote.remove(hash);
    evictedRemote.put(hash, now);
    while (evictedRemote.size() > memoryMax) {
      final Iterator<Hash> eldest = evictedRemote.keySet().iterator();
      eldest.next();
      eldest.remove();
    }
  }

  private void expireMemory(final long now) {
    final Iterator<Map.Entry<Hash, Long>> it = evictedRemote.entrySet().iterator();
    while (it.hasNext()) {
      if (now - it.next().getValue() < memoryTtlMillis) {
        return;
      }
      it.remove();
    }
  }

  private void summarize(final long now) {
    if (now - lastSummaryMillis < SUMMARY_INTERVAL_MILLIS) {
      return;
    }
    if (evictedSinceSummary > 0 || refusedSinceSummary > 0 || unknownBlocksSinceSummary > 0) {
      LOG.info(
          "AERE-D416 unpayable eviction: evicted {} (local {}), refused re-admissions {}, unreadable head states {}, memory {}"
              + " entries, first evicted {}",
          evictedSinceSummary,
          evictedLocalSinceSummary,
          refusedSinceSummary,
          unknownBlocksSinceSummary,
          evictedRemote.size(),
          summaryHashes);
    }
    evictedSinceSummary = 0L;
    evictedLocalSinceSummary = 0L;
    refusedSinceSummary = 0L;
    unknownBlocksSinceSummary = 0L;
    summaryHashes.clear();
    lastSummaryMillis = now;
  }

  /** For the probes: whether the memory holds this hash (after expiry at the current clock). */
  synchronized boolean remembers(final Hash hash) {
    expireMemory(clockMillis.getAsLong());
    return evictedRemote.containsKey(hash);
  }

  /** For the probes: the number of remembered hashes. */
  synchronized int memorySize() {
    return evictedRemote.size();
  }

  /** For the probes: unpayable observations counted for this hash. */
  synchronized long observations(final Hash hash) {
    return unpayableObservations.getOrDefault(hash, 0L);
  }
}
