/*
 * Copyright contributors to Besu.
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
package org.hyperledger.besu.ethereum.eth.messages;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.CodeDelegation;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.TransactionType;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.core.encoding.CodeDelegationListLimit;
import org.hyperledger.besu.ethereum.eth.manager.peertask.MalformedRlpFromPeerException;
import org.hyperledger.besu.ethereum.eth.manager.peertask.task.GetPooledTransactionsFromPeerTask;
import org.hyperledger.besu.ethereum.rlp.RLPException;

import java.math.BigInteger;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * AERE D-620 fg6x (2026-12-18, GHSA-fg6x-vrrf-7qff, upstream a154a53ceeac adapted): an EIP-7702 transaction received from a PEER, in a
 * Transactions message or a PooledTransactions reply, is refused when its authorization list is longer than the limit, and the limit
 * reaches the decoder on every peer path (the messages and the GetPooledTransactions task). A message built from transactions already in
 * memory (decoded under a looser limit) is checked too. The block path keeps no limit: a block is judged by consensus, not by this bound.
 */
class AereD620CodeDelegationGossipLimitTest {
  private static final SignatureAlgorithm SIGNATURE_ALGORITHM =
      SignatureAlgorithmFactory.getInstance();
  private static final KeyPair KEYS = SIGNATURE_ALGORITHM.generateKeyPair();
  private static final CodeDelegationListLimit AT_MOST_TWO = gasLimit -> 2;

  private static Transaction setCodeTransaction(final int authorizations) {
    final CodeDelegation delegation =
        new org.hyperledger.besu.ethereum.core.CodeDelegation(
            BigInteger.ONE,
            Address.fromHexString("0x0000000000000000000000000000000000001000"),
            0,
            SIGNATURE_ALGORITHM.createCodeDelegationSignature(
                BigInteger.ONE, BigInteger.ONE, (byte) 0));
    return Transaction.builder()
        .type(TransactionType.DELEGATE_CODE)
        .chainId(BigInteger.ONE)
        .nonce(0)
        .maxPriorityFeePerGas(Wei.of(1))
        .maxFeePerGas(Wei.of(1))
        .gasLimit(100_000)
        .to(Address.ZERO)
        .value(Wei.ZERO)
        .payload(org.apache.tuweni.bytes.Bytes.EMPTY)
        .accessList(List.of())
        .codeDelegations(Collections.nCopies(authorizations, delegation))
        .signAndBuild(KEYS);
  }

  @Test
  void transactionsMessageFromAPeerRefusesAListOverTheLimit() {
    final TransactionsMessage message =
        TransactionsMessage.create(List.of(setCodeTransaction(3)));

    assertThatThrownBy(() -> message.transactions(10, AT_MOST_TWO))
        .isInstanceOf(RLPException.class)
        .hasMessageContaining("maximum permitted size of 2");
  }

  @Test
  void transactionsMessageFromAPeerAcceptsAListAtTheLimit() {
    final TransactionsMessage message =
        TransactionsMessage.create(List.of(setCodeTransaction(2)));

    assertThat(message.transactions(10, AT_MOST_TWO)).hasSize(1);
  }

  @Test
  void pooledTransactionsFromAPeerRefuseAListOverTheLimit() {
    final PooledTransactionsMessage message =
        PooledTransactionsMessage.createUnsafe(
            PooledTransactionsMessage.create(List.of(setCodeTransaction(3))).getData());

    assertThatThrownBy(() -> message.transactions(10, AT_MOST_TWO))
        .isInstanceOf(RLPException.class)
        .hasMessageContaining("maximum permitted size of 2");
    assertThat(
            PooledTransactionsMessage.createUnsafe(
                    PooledTransactionsMessage.create(List.of(setCodeTransaction(3))).getData())
                .transactions(10))
        .hasSize(1);
  }

  @Test
  void pooledTransactionsAlreadyInMemoryAreCheckedToo() {
    final PooledTransactionsMessage message =
        PooledTransactionsMessage.create(List.of(setCodeTransaction(3)));

    assertThatThrownBy(() -> message.transactions(10, AT_MOST_TWO))
        .isInstanceOf(RLPException.class)
        .hasMessageContaining("maximum permitted size of 2");
  }

  @Test
  void theGetPooledTransactionsTaskPassesTheLimitToTheDecoder() throws Exception {
    final Transaction transaction = setCodeTransaction(3);
    final List<Hash> hashes = List.of(transaction.getHash());
    final PooledTransactionsMessage reply =
        PooledTransactionsMessage.createUnsafe(
            PooledTransactionsMessage.create(List.of(transaction)).getData());

    assertThatThrownBy(
            () -> new GetPooledTransactionsFromPeerTask(hashes, AT_MOST_TWO).processResponse(reply, Set.of()))
        .isInstanceOf(MalformedRlpFromPeerException.class);
    assertThat(
            new GetPooledTransactionsFromPeerTask(hashes)
                .processResponse(
                    PooledTransactionsMessage.createUnsafe(
                        PooledTransactionsMessage.create(List.of(transaction)).getData()),
                    Set.of()))
        .hasSize(1);
  }
}
