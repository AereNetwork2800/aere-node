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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.MiningConfiguration;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.eth.transactions.BlobCache;
import org.hyperledger.besu.ethereum.eth.transactions.ImmutableTransactionPoolConfiguration;
import org.hyperledger.besu.ethereum.eth.transactions.PendingTransaction;
import org.hyperledger.besu.ethereum.eth.transactions.TransactionPoolConfiguration;
import org.hyperledger.besu.ethereum.eth.transactions.TransactionPoolMetrics;
import org.hyperledger.besu.ethereum.eth.transactions.TransactionPoolReplacementHandler;
import org.hyperledger.besu.ethereum.mainnet.feemarket.FeeMarket;
import org.hyperledger.besu.evm.account.Account;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.BiFunction;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE-D416 (2026-11-11): three REAL layered pools (BaseFee -> Ready -> Sparse -> End) that re-send each other their whole pool
 * at every block, as TransactionPool.handleConnect does for every newly connected peer. Nodes A and B run the rule (N = 3, local
 * N = 6); node C runs it switched off (a neighbour on the old binary): the fixture can EXPRESS the attack, a neighbour that still
 * holds the transaction and offers it again at every block. The upstream receive filter (PeerTransactionTracker) is not in the
 * fixture on purpose: these are exactly the cases in which it no longer filters (after a restart, after the peers that saw the
 * hash disconnected, after its LRU dropped the hash).
 */
public class AereUnpayableEvictionPoolsTest extends BaseTransactionPoolTest {
  private static final long N = 3;
  private static final long N_LOCAL = 6;
  private static final Wei BASE_FEE = Wei.of(100);
  private static final KeyPair KEYS3 = SIGNATURE_ALGORITHM.generateKeyPair();
  private static final Address SENDER3 = Util.publicKeyToAddress(KEYS3.getPublicKey());

  private final Map<Address, Wei> world = new HashMap<>();
  private final TransactionPoolConfiguration poolConf =
      ImmutableTransactionPoolConfiguration.builder().build();
  private TransactionPoolMetrics txPoolMetrics;
  private LayeredPendingTransactions nodeA;
  private LayeredPendingTransactions nodeB;
  private LayeredPendingTransactions nodeC;

  private static BlockHeader header(final long number) {
    final BlockHeader h = mock(BlockHeader.class);
    when(h.getNumber()).thenReturn(number);
    when(h.getBaseFee()).thenReturn(Optional.of(BASE_FEE));
    when(h.toLogString()).thenReturn("#" + number);
    return h;
  }

  private AbstractPrioritizedTransactions layers() {
    final BiFunction<PendingTransaction, PendingTransaction, Boolean> replacementTester =
        (t1, t2) ->
            new TransactionPoolReplacementHandler(poolConf.getPriceBump(), poolConf.getBlobPriceBump())
                .shouldReplace(t1, t2, header(0));
    final SparseTransactions sparse =
        new SparseTransactions(
            poolConf, ethScheduler, new EndLayer(txPoolMetrics), txPoolMetrics, replacementTester, new BlobCache());
    final ReadyTransactions ready =
        new ReadyTransactions(poolConf, ethScheduler, sparse, txPoolMetrics, replacementTester, new BlobCache());
    return new BaseFeePrioritizedTransactions(
        poolConf,
        () -> header(0),
        ethScheduler,
        ready,
        txPoolMetrics,
        replacementTester,
        FeeMarket.london(0L),
        new BlobCache(),
        MiningConfiguration.newDefault().setMinTransactionGasPrice(DEFAULT_MIN_GAS_PRICE),
        senderBalanceChecker);
  }

  private AereUnpayableEviction rule() {
    return new AereUnpayableEviction(
        N,
        N_LOCAL,
        3_600_000L,
        100,
        (head, senders) -> {
          final Map<Address, Wei> m = new HashMap<>();
          senders.forEach(s -> m.put(s, world.getOrDefault(s, Wei.ZERO)));
          return Optional.of(m);
        },
        tx -> tx.getUpfrontCost(0L),
        System::currentTimeMillis);
  }

  @BeforeEach
  public void setupPools() {
    txPoolMetrics = new TransactionPoolMetrics(metricsSystem);
    nodeA = new LayeredPendingTransactions(poolConf, layers(), ethScheduler, rule());
    nodeB = new LayeredPendingTransactions(poolConf, layers(), ethScheduler, rule());
    nodeC = new LayeredPendingTransactions(poolConf, layers(), ethScheduler, AereUnpayableEviction.disabled());
  }

  private Optional<Account> account(final Address sender) {
    final Account a = mock(Account.class);
    when(a.getNonce()).thenReturn(0L);
    when(a.getBalance()).thenReturn(world.getOrDefault(sender, Wei.ZERO));
    return Optional.of(a);
  }

  private void addRemote(final LayeredPendingTransactions node, final Transaction tx) {
    node.addTransaction(new PendingTransaction.Remote(tx), account(tx.getSender()));
  }

  /** Every node offers its whole pool to every other node (TransactionPool.handleConnect skips what the target already has). */
  private void gossip() {
    final List<LayeredPendingTransactions> nodes = List.of(nodeA, nodeB, nodeC);
    for (final LayeredPendingTransactions from : nodes) {
      for (final PendingTransaction ptx : from.getPendingTransactions()) {
        for (final LayeredPendingTransactions to : nodes) {
          if (to != from && !to.containsTransaction(ptx.getTransaction())) {
            addRemote(to, ptx.getTransaction());
          }
        }
      }
    }
  }

  private void block(final long number) {
    for (final LayeredPendingTransactions node : List.of(nodeA, nodeB, nodeC)) {
      node.manageBlockAdded(header(number), List.of(), List.of(), FeeMarket.london(0L));
    }
  }

  @Test
  public void p1NeighbourStillHoldingItCannotBringItBack() {
    final Transaction bad = createEIP1559Transaction(0, KEYS1, 1); // SENDER1: zero balance
    final Transaction good = createEIP1559Transaction(0, KEYS2, 1);
    world.put(SENDER2, Wei.fromEth(1));
    for (final LayeredPendingTransactions node : List.of(nodeA, nodeB, nodeC)) {
      addRemote(node, bad);
      addRemote(node, good);
    }
    for (long k = 1; k <= 4 * N; k++) {
      gossip();
      if (k > N) {
        assertThat(nodeA.containsTransaction(bad)).as("A holds the unpayable tx after gossip at block %d", k).isFalse();
        assertThat(nodeB.containsTransaction(bad)).as("B holds the unpayable tx after gossip at block %d", k).isFalse();
      } else {
        assertThat(nodeA.containsTransaction(bad)).as("A evicted before N, block %d", k).isTrue();
      }
      block(k);
    }
    assertThat(nodeC.containsTransaction(bad)).as("the fixture expresses the attack: C still holds it").isTrue();
    for (final LayeredPendingTransactions node : List.of(nodeA, nodeB, nodeC)) {
      assertThat(node.containsTransaction(good)).as("payable tx untouched").isTrue();
    }
  }

  @Test
  public void p2FundedInBetweenStaysInEveryPool() {
    final Transaction funded = createEIP1559Transaction(0, KEYS3, 1);
    for (final LayeredPendingTransactions node : List.of(nodeA, nodeB, nodeC)) {
      addRemote(node, funded);
    }
    // 2026-11-11 (D-416): "stays" is checked after EACH unpayable block, not only at the end: node C (rule off) re-sends the tx once it
    // is funded, so a rule that evicted it early would still show it present at the end (the plantation "window 0" stayed green).
    for (long k = 1; k <= 2; k++) {
      gossip();
      block(k);
      for (final LayeredPendingTransactions node : List.of(nodeA, nodeB)) {
        assertThat(node.containsTransaction(funded))
            .as("unpayable for %d block(s), under N=%d: still kept", k, N)
            .isTrue();
      }
    }
    world.put(SENDER3, Wei.fromEth(1));
    for (long k = 3; k <= 4 * N; k++) {
      gossip();
      block(k);
    }
    for (final LayeredPendingTransactions node : List.of(nodeA, nodeB, nodeC)) {
      assertThat(node.containsTransaction(funded)).as("funded meanwhile: kept").isTrue();
    }
  }

  @Test
  public void p3LocalKeepsTheLongerWindowWhileRemoteCopiesAreEvicted() {
    final Transaction tx = createEIP1559Transaction(0, KEYS1, 1); // zero balance
    nodeA.addTransaction(new PendingTransaction.Local(tx), account(SENDER1));
    for (long k = 1; k < N_LOCAL; k++) {
      gossip();
      if (k > N) {
        assertThat(nodeB.containsTransaction(tx)).as("B keeps a remote copy after block %d", k).isFalse();
      }
      block(k);
    }
    assertThat(nodeA.containsTransaction(tx)).as("A keeps its local tx before N_local").isTrue();
    gossip();
    block(N_LOCAL);
    assertThat(nodeA.containsTransaction(tx)).as("A evicts its local tx at N_local").isFalse();
    // a local resubmission through the node's RPC is admitted again
    nodeA.addTransaction(new PendingTransaction.Local(tx), account(SENDER1));
    assertThat(nodeA.containsTransaction(tx)).as("local resubmission admitted").isTrue();
  }
}
