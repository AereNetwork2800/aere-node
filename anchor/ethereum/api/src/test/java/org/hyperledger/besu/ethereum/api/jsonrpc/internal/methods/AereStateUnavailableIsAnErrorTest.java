/*
 * Copyright contributors to Hyperledger Besu.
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
package org.hyperledger.besu.ethereum.api.jsonrpc.internal.methods;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.JsonRpcRequest;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.JsonRpcRequestContext;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.JsonRpcErrorResponse;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.JsonRpcResponse;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.JsonRpcSuccessResponse;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.RpcErrorType;
import org.hyperledger.besu.ethereum.api.query.BlockchainQueries;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.eth.transactions.TransactionPool;

import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.units.bigints.UInt256;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE D-FAZA2-04: when the world state for the requested block is not available, the four state
 * methods answer with the WORLD_STATE_UNAVAILABLE error, never with a bare null (or a nonce of 0).
 * When the state IS available they answer as before.
 */
public class AereStateUnavailableIsAnErrorTest {

  private static final Address ADDR = Address.fromHexString("0x1111111111111111111111111111111111111111");
  private static final Hash BLOCK_HASH = Hash.fromHexStringLenient("0xabcd");
  private static final long HEAD = 1000L;

  private BlockchainQueries queries;

  @BeforeEach
  public void setUp() {
    queries = mock(BlockchainQueries.class);
    // the numeric block parameter path: number -> hash
    when(queries.headBlockNumber()).thenReturn(HEAD);
    when(queries.getBlockHashByNumber(HEAD)).thenReturn(Optional.of(BLOCK_HASH));
    final BlockHeader header = mock(BlockHeader.class);
    when(header.getBlockHash()).thenReturn(BLOCK_HASH);
    when(queries.getBlockHeaderByNumber(HEAD)).thenReturn(Optional.of(header));
    when(queries.getBlockHeaderByHash(BLOCK_HASH)).thenReturn(Optional.of(header));
  }

  private static JsonRpcRequestContext request(final String method, final Object... params) {
    return new JsonRpcRequestContext(new JsonRpcRequest("2.0", method, params));
  }

  private static void assertWorldStateUnavailable(final JsonRpcResponse response) {
    assertThat(response).isInstanceOf(JsonRpcErrorResponse.class);
    assertThat(((JsonRpcErrorResponse) response).getErrorType())
        .isEqualTo(RpcErrorType.WORLD_STATE_UNAVAILABLE);
  }

  private static Object result(final JsonRpcResponse response) {
    assertThat(response).isInstanceOf(JsonRpcSuccessResponse.class);
    return ((JsonRpcSuccessResponse) response).getResult();
  }

  @Test
  public void getCodeWithoutStateIsAnError() {
    when(queries.getCode(any(Address.class), any(Hash.class))).thenReturn(Optional.empty());
    final EthGetCode method = new EthGetCode(queries);
    assertWorldStateUnavailable(method.response(request("eth_getCode", ADDR.toHexString(), "0x3e8")));
  }

  @Test
  public void getCodeWithStateAnswersAsBefore() {
    when(queries.getCode(any(Address.class), any(Hash.class))).thenReturn(Optional.of(Bytes.fromHexString("0x6001")));
    final EthGetCode method = new EthGetCode(queries);
    assertThat(result(method.response(request("eth_getCode", ADDR.toHexString(), "0x3e8")))).isEqualTo("0x6001");
  }

  @Test
  public void getBalanceWithoutStateIsAnError() {
    when(queries.accountBalance(any(Address.class), any(Hash.class))).thenReturn(Optional.empty());
    final EthGetBalance method = new EthGetBalance(queries);
    assertWorldStateUnavailable(method.response(request("eth_getBalance", ADDR.toHexString(), "0x3e8")));
  }

  @Test
  public void getBalanceWithStateAnswersAsBefore() {
    when(queries.accountBalance(any(Address.class), any(Hash.class))).thenReturn(Optional.of(Wei.of(7)));
    final EthGetBalance method = new EthGetBalance(queries);
    assertThat(result(method.response(request("eth_getBalance", ADDR.toHexString(), "0x3e8")))).isEqualTo("0x7");
  }

  @Test
  public void getStorageAtWithoutStateIsAnError() {
    when(queries.storageAt(any(Address.class), any(UInt256.class), any(Hash.class))).thenReturn(Optional.empty());
    final EthGetStorageAt method = new EthGetStorageAt(queries);
    assertWorldStateUnavailable(method.response(request("eth_getStorageAt", ADDR.toHexString(), "0x0", "0x3e8")));
  }

  @Test
  public void getStorageAtWithStateAnswersAsBefore() {
    when(queries.storageAt(any(Address.class), any(UInt256.class), any(Hash.class))).thenReturn(Optional.of(UInt256.valueOf(5)));
    final EthGetStorageAt method = new EthGetStorageAt(queries);
    assertThat(result(method.response(request("eth_getStorageAt", ADDR.toHexString(), "0x0", "0x3e8"))))
        .isEqualTo(UInt256.valueOf(5).toHexString());
  }

  @Test
  public void getTransactionCountWithoutStateIsAnErrorNotZero() {
    when(queries.getTransactionCountIfStateAvailable(any(Address.class), any(Hash.class))).thenReturn(Optional.empty());
    final EthGetTransactionCount method = new EthGetTransactionCount(queries, mock(TransactionPool.class));
    assertWorldStateUnavailable(method.response(request("eth_getTransactionCount", ADDR.toHexString(), "0x3e8")));
  }

  @Test
  public void getTransactionCountWithStateAnswersAsBefore() {
    when(queries.getTransactionCountIfStateAvailable(any(Address.class), any(Hash.class))).thenReturn(Optional.of(3L));
    final EthGetTransactionCount method = new EthGetTransactionCount(queries, mock(TransactionPool.class));
    assertThat(result(method.response(request("eth_getTransactionCount", ADDR.toHexString(), "0x3e8")))).isEqualTo("0x3");
  }
}
