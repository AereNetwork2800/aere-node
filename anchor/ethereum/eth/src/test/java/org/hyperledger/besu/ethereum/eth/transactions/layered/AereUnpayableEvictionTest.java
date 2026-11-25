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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.MutableWorldState;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.eth.transactions.PendingTransaction;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSchedule;
import org.hyperledger.besu.ethereum.trie.pathbased.common.provider.WorldStateQueryParams;
import org.hyperledger.besu.ethereum.worldstate.WorldStateArchive;
import org.hyperledger.besu.evm.account.Account;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

/**
 * AERE-D416 (2026-11-11): the rule alone (criterion, window, unknown reads, memory). The pools that re-send each other the
 * transaction are in AereUnpayableEvictionPoolsTest.
 */
public class AereUnpayableEvictionTest extends BaseTransactionPoolTest {
  private static final long N = 3;
  private static final long N_LOCAL = 6;
  private static final long TTL = 1_000L;
  private static final KeyPair KEYS3 = SIGNATURE_ALGORITHM.generateKeyPair();
  private static final Address SENDER3 = Util.publicKeyToAddress(KEYS3.getPublicKey());

  private final Map<Address, Wei> world = new HashMap<>();
  private final AtomicBoolean unreadable = new AtomicBoolean(false);
  private final AtomicLong clock = new AtomicLong(1_000_000L);
  private final List<PendingTransaction> pool = new ArrayList<>();
  private final List<PendingTransaction> removed = new ArrayList<>();

  private AereUnpayableEviction rule(final int memoryMax) {
    return new AereUnpayableEviction(
        N,
        N_LOCAL,
        TTL,
        memoryMax,
        (head, senders) -> {
          if (unreadable.get()) {
            return Optional.empty();
          }
          final Map<Address, Wei> m = new HashMap<>();
          senders.forEach(s -> m.put(s, world.getOrDefault(s, Wei.ZERO)));
          return Optional.of(m);
        },
        tx -> tx.getUpfrontCost(0L),
        clock::get);
  }

  private static BlockHeader header(final long number) {
    final BlockHeader h = mock(BlockHeader.class);
    when(h.getNumber()).thenReturn(number);
    when(h.toLogString()).thenReturn("#" + number);
    return h;
  }

  // 2026-11-11 (D-416): a head the world-state archive can be asked for. WorldStateQueryParams.withBlockHeader reads the header's state
  // root and hash (Optional.of(getStateRoot())); with the bare mock above that threw before the archive was asked, the rule caught it as
  // UNKNOWN, and u12's first read was empty for a reason of the fixture, not of the rule (measured on the full run, 17:51Z).
  private static BlockHeader headerCuStare(final long number) {
    final BlockHeader h = header(number);
    when(h.getStateRoot()).thenReturn(Hash.EMPTY_TRIE_HASH);
    when(h.getBlockHash()).thenReturn(Hash.ZERO);
    return h;
  }

  private void block(final AereUnpayableEviction rule, final long number) {
    rule.onBlockAdded(
        header(number),
        List.copyOf(pool),
        ptx -> {
          pool.remove(ptx);
          removed.add(ptx);
        });
  }

  private static Optional<Account> account(final Wei balance) {
    final Account a = mock(Account.class);
    when(a.getBalance()).thenReturn(balance);
    return Optional.of(a);
  }

  private static Wei cost(final Transaction tx) {
    return tx.getUpfrontCost(0L);
  }

  @Test
  public void u1UnpayableRemoteIsEvictedAtExactlyN() {
    final AereUnpayableEviction rule = rule(10);
    final PendingTransaction bad = new PendingTransaction.Remote(createEIP1559Transaction(0, KEYS1, 1));
    world.put(SENDER1, cost(bad.getTransaction()).subtract(Wei.ONE));
    pool.add(bad);
    for (long k = 1; k < N; k++) {
      block(rule, k);
    }
    assertThat(pool).containsExactly(bad);
    assertThat(rule.observations(bad.getHash())).isEqualTo(N - 1);
    block(rule, N);
    assertThat(pool).isEmpty();
    assertThat(removed).containsExactly(bad);
    assertThat(rule.remembers(bad.getHash())).isTrue();
  }

  @Test
  public void u2PayableTransactionIsNeverTouched() {
    final AereUnpayableEviction rule = rule(10);
    final PendingTransaction good = new PendingTransaction.Remote(createEIP1559Transaction(0, KEYS2, 1));
    world.put(SENDER2, cost(good.getTransaction())); // exactly the cost: payable
    pool.add(good);
    for (long k = 1; k <= 4 * N; k++) {
      block(rule, k);
    }
    assertThat(pool).containsExactly(good);
    assertThat(removed).isEmpty();
    assertThat(rule.observations(good.getHash())).isZero();
  }

  @Test
  public void u3FundedInBetweenIsNotEvicted() {
    final AereUnpayableEviction rule = rule(10);
    final PendingTransaction funded = new PendingTransaction.Remote(createEIP1559Transaction(0, KEYS3, 1));
    pool.add(funded);
    block(rule, 1);
    block(rule, 2);
    world.put(SENDER3, cost(funded.getTransaction()));
    for (long k = 3; k <= 3 * N; k++) {
      block(rule, k);
    }
    assertThat(pool).containsExactly(funded);
    assertThat(removed).isEmpty();
    assertThat(rule.observations(funded.getHash())).isZero();
  }

  @Test
  public void u4UnreadableStateNeverCountsAsZero() {
    final AereUnpayableEviction rule = rule(10);
    final PendingTransaction bad = new PendingTransaction.Remote(createEIP1559Transaction(0, KEYS1, 1));
    pool.add(bad);
    block(rule, 1);
    unreadable.set(true);
    for (long k = 2; k <= 2 + 4 * N; k++) {
      block(rule, k);
    }
    assertThat(pool).containsExactly(bad);
    assertThat(rule.observations(bad.getHash())).isEqualTo(1L);
    unreadable.set(false);
    block(rule, 100);
    block(rule, 101);
    assertThat(pool).isEmpty();
  }

  @Test
  public void u5SameHeightCountsOnce() {
    final AereUnpayableEviction rule = rule(10);
    final PendingTransaction bad = new PendingTransaction.Remote(createEIP1559Transaction(0, KEYS1, 1));
    pool.add(bad);
    block(rule, 5);
    block(rule, 5);
    block(rule, 4);
    assertThat(rule.observations(bad.getHash())).isEqualTo(1L);
    assertThat(pool).containsExactly(bad);
  }

  @Test
  public void u6LocalUsesTheLongerWindowAndIsNotRemembered() {
    final AereUnpayableEviction rule = rule(10);
    final PendingTransaction local = new PendingTransaction.Local(createEIP1559Transaction(0, KEYS1, 1));
    pool.add(local);
    for (long k = 1; k < N_LOCAL; k++) {
      block(rule, k);
    }
    assertThat(pool).containsExactly(local);
    block(rule, N_LOCAL);
    assertThat(pool).isEmpty();
    assertThat(rule.remembers(local.getHash())).isFalse();
    // a local resubmission is never refused
    assertThat(rule.refuseReadmission(local, account(Wei.ZERO))).isFalse();
  }

  @Test
  public void u7MemoryRefusesOnlyWhileUnpayable() {
    final AereUnpayableEviction rule = rule(10);
    final Transaction tx = createEIP1559Transaction(0, KEYS1, 1);
    pool.add(new PendingTransaction.Remote(tx));
    for (long k = 1; k <= N; k++) {
      block(rule, k);
    }
    assertThat(pool).isEmpty();
    final PendingTransaction again = new PendingTransaction.Remote(tx);
    assertThat(rule.refuseReadmission(again, Optional.empty())).isTrue();
    assertThat(rule.refuseReadmission(again, account(cost(tx).subtract(Wei.ONE)))).isTrue();
    // funded meanwhile: admitted, and forgotten
    assertThat(rule.refuseReadmission(again, account(cost(tx)))).isFalse();
    assertThat(rule.remembers(tx.getHash())).isFalse();
    // a different (never evicted) transaction of the same zero-balance sender is not refused: upstream admission unchanged
    final PendingTransaction other = new PendingTransaction.Remote(createEIP1559Transaction(1, KEYS1, 1));
    assertThat(rule.refuseReadmission(other, Optional.empty())).isFalse();
  }

  @Test
  public void u7bLocalSubmissionOfARememberedHashIsAdmittedAndForgotten() {
    final AereUnpayableEviction rule = rule(10);
    final Transaction tx = createEIP1559Transaction(0, KEYS1, 1);
    pool.add(new PendingTransaction.Remote(tx));
    for (long k = 1; k <= N; k++) {
      block(rule, k);
    }
    assertThat(rule.remembers(tx.getHash())).isTrue();
    assertThat(rule.refuseReadmission(new PendingTransaction.Local(tx), Optional.empty())).isFalse();
    assertThat(rule.remembers(tx.getHash())).isFalse();
  }

  @Test
  public void u8MemoryExpiresAfterItsTime() {
    final AereUnpayableEviction rule = rule(10);
    final Transaction tx = createEIP1559Transaction(0, KEYS1, 1);
    pool.add(new PendingTransaction.Remote(tx));
    for (long k = 1; k <= N; k++) {
      block(rule, k);
    }
    clock.addAndGet(TTL - 1);
    assertThat(rule.refuseReadmission(new PendingTransaction.Remote(tx), Optional.empty())).isTrue();
    clock.addAndGet(1);
    assertThat(rule.refuseReadmission(new PendingTransaction.Remote(tx), Optional.empty())).isFalse();
    assertThat(rule.memorySize()).isZero();
  }

  @Test
  public void u9MemoryIsBoundedInNumberOldestFirst() {
    final AereUnpayableEviction rule = rule(2);
    final Transaction t0 = createEIP1559Transaction(0, KEYS1, 1);
    final Transaction t1 = createEIP1559Transaction(0, KEYS2, 1);
    final Transaction t2 = createEIP1559Transaction(0, KEYS3, 1);
    long k = 1;
    for (final Transaction t : List.of(t0, t1, t2)) {
      pool.add(new PendingTransaction.Remote(t));
      for (long i = 0; i < N; i++) {
        block(rule, k++);
      }
      clock.incrementAndGet();
    }
    assertThat(removed).hasSize(3);
    assertThat(rule.memorySize()).isEqualTo(2);
    assertThat(rule.remembers(t0.getHash())).isFalse();
    assertThat(rule.remembers(t1.getHash())).isTrue();
    assertThat(rule.remembers(t2.getHash())).isTrue();
  }

  @Test
  public void u10DisabledDoesNothing() {
    final AereUnpayableEviction rule = AereUnpayableEviction.disabled();
    final PendingTransaction bad = new PendingTransaction.Remote(createEIP1559Transaction(0, KEYS1, 1));
    pool.add(bad);
    for (long k = 1; k <= 10 * N_LOCAL; k++) {
      block(rule, k);
    }
    assertThat(pool).containsExactly(bad);
    assertThat(rule.refuseReadmission(bad, Optional.empty())).isFalse();
    assertThat(rule.isEnabled()).isFalse();
  }

  @Test
  public void u11ConfigurationFromPropertiesRefusesInvalidValues() {
    final ProtocolSchedule schedule = mock(ProtocolSchedule.class);
    final ProtocolContext context = mock(ProtocolContext.class);
    when(context.getBlockchain()).thenReturn(mock(MutableBlockchain.class));
    // a map, never the JVM properties: other probes of the module build pools in the same JVM
    final Map<String, String> props = new HashMap<>();
    assertThat(AereUnpayableEviction.create(schedule, context, props::get).isEnabled()).isTrue();
    props.put(AereUnpayableEviction.PROP_DISABLE, "true");
    assertThat(AereUnpayableEviction.create(schedule, context, props::get).isEnabled()).isFalse();
    props.remove(AereUnpayableEviction.PROP_DISABLE);
    props.put(AereUnpayableEviction.PROP_BLOCKS, "0");
    assertThatThrownBy(() -> AereUnpayableEviction.create(schedule, context, props::get))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("must be at least 1");
    props.put(AereUnpayableEviction.PROP_BLOCKS, "x");
    assertThatThrownBy(() -> AereUnpayableEviction.create(schedule, context, props::get))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("is not a number");
    props.put(AereUnpayableEviction.PROP_BLOCKS, "21600");
    props.put(AereUnpayableEviction.PROP_MEMORY_MAX, "-5");
    assertThatThrownBy(() -> AereUnpayableEviction.create(schedule, context, props::get))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(AereUnpayableEviction.PROP_MEMORY_MAX);
  }

  @Test
  public void u12WorldStateBalancesFailureIsUnknownNotZero() {
    final Address absent = Address.fromHexString("0x00000000000000000000000000000000000000aa");
    final ProtocolContext context = mock(ProtocolContext.class);
    final WorldStateArchive archive = mock(WorldStateArchive.class);
    when(context.getWorldStateArchive()).thenReturn(archive);
    final MutableWorldState state = mock(MutableWorldState.class);
    final Account acc = mock(Account.class);
    when(acc.getBalance()).thenReturn(Wei.of(7));
    when(state.get(SENDER1)).thenReturn(acc);
    doReturn(Optional.of(state)).when(archive).getWorldState(any(WorldStateQueryParams.class));
    final AereUnpayableEviction.BalanceSource source = AereUnpayableEviction.worldStateBalances(context);
    final Optional<Map<Address, Wei>> read = source.balancesAt(headerCuStare(1), Set.of(SENDER1, absent));
    assertThat(read).isPresent();
    assertThat(read.get()).containsEntry(SENDER1, Wei.of(7)).containsEntry(absent, Wei.ZERO);
    // the upstream race (D-416): the head state closes under the reader
    doThrow(new IllegalStateException("Storage is marked to close or has already closed"))
        .when(archive)
        .getWorldState(any(WorldStateQueryParams.class));
    assertThat(source.balancesAt(headerCuStare(2), Set.of(SENDER1))).isEmpty();
    doReturn(Optional.empty()).when(archive).getWorldState(any(WorldStateQueryParams.class));
    assertThat(source.balancesAt(headerCuStare(3), Set.of(SENDER1))).isEmpty();
  }
}
