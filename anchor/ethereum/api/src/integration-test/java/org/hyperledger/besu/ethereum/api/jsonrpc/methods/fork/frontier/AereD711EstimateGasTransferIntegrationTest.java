/*
 * Copyright contributors to the Aere Network.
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
package org.hyperledger.besu.ethereum.api.jsonrpc.methods.fork.frontier;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.api.jsonrpc.BlockchainImporter;
import org.hyperledger.besu.ethereum.api.jsonrpc.JsonRpcTestMethodsFactory;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.JsonRpcRequest;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.JsonRpcRequestContext;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.methods.JsonRpcMethod;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.JsonRpcErrorResponse;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.JsonRpcResponse;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.RpcErrorType;
import org.hyperledger.besu.ethereum.transaction.CallParameter;
import org.hyperledger.besu.ethereum.transaction.ImmutableCallParameter;
import org.hyperledger.besu.testutil.BlockTestUtil;

import java.nio.charset.StandardCharsets;

import com.google.common.io.Resources;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * AERE D-711 (2026-12-06), beside the port of upstream 24e41153c13f (#11272): the defect itself, on
 * the real eth_estimateGas method over the test chain. A wallet estimating a transfer of more than
 * the sender holds, with no gas price in the call (what wallets send), got an internal error with a
 * Java stack trace in the answer: the validator let the call through (gas may be underpriced), and
 * the transfer underflowed deep in message processing. Asked here as a wallet asks it; the answer
 * must be the insufficient funds error (-32004), which a wallet can show.
 */
public class AereD711EstimateGasTransferIntegrationTest {

  private static JsonRpcTestMethodsFactory BLOCKCHAIN;

  @BeforeAll
  public static void setUpOnce() throws Exception {
    final String genesisJson =
        Resources.toString(BlockTestUtil.getTestGenesisUrl(), StandardCharsets.UTF_8);

    BLOCKCHAIN =
        new JsonRpcTestMethodsFactory(
            new BlockchainImporter(BlockTestUtil.getTestBlockchainUrl(), genesisJson));
  }

  @Test
  public void transferAboveTheBalanceIsAnInsufficientFundsErrorNotAnInternalOne() {
    final JsonRpcMethod method = BLOCKCHAIN.methods().get("eth_estimateGas");
    final CallParameter callParameter =
        ImmutableCallParameter.builder()
            .sender(Address.fromHexString("0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b"))
            .to(Address.fromHexString("0x8888f1f195afa192cfee860698584c030f4c9db1"))
            .value(Wei.fromHexString("0xffffffffffffffffffffffffffffffff"))
            .build();

    final JsonRpcResponse response =
        method.response(
            new JsonRpcRequestContext(
                new JsonRpcRequest("2.0", "eth_estimateGas", new Object[] {callParameter})));

    assertThat(response)
        .as("the estimate of a transfer above the balance is answered with an error")
        .isInstanceOf(JsonRpcErrorResponse.class);
    final JsonRpcErrorResponse error = (JsonRpcErrorResponse) response;
    assertThat(error.getErrorType())
        .as("the estimate of a transfer above the balance names insufficient funds")
        .isEqualTo(RpcErrorType.INSUFFICIENT_FUNDS_FOR_TRANSFER);
    assertThat(error.getError().getCode()).isEqualTo(-32004);
  }
}
