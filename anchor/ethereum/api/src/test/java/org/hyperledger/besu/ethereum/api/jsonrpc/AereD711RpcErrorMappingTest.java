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
package org.hyperledger.besu.ethereum.api.jsonrpc;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.RpcErrorType;
import org.hyperledger.besu.ethereum.transaction.TransactionInvalidReason;

import org.junit.jupiter.api.Test;

/**
 * AERE D-711 (2026-12-06), beside the port of upstream 24e41153c13f (#11272): the last link of the
 * repair on the JSON-RPC side. The converter falls back to INTERNAL_ERROR for a reason it does not
 * name, so without its own case the new reason would reach a wallet as "Internal error" again
 * (without the stack trace, but still not something a wallet can show). Upstream's converter test
 * was only renamed by the commit; this one asks for the new mapping, with the code wallets already
 * read for insufficient funds (-32004).
 */
class AereD711RpcErrorMappingTest {

  @Test
  void transferTheSenderCannotCoverIsItsOwnRpcErrorNotAnInternalOne() {
    final RpcErrorType converted =
        JsonRpcErrorConverter.convertTransactionInvalidReason(
            TransactionInvalidReason.INSUFFICIENT_FUNDS_FOR_TRANSFER);

    assertThat(converted)
        .as("a transfer the sender cannot cover is its own RPC error")
        .isEqualTo(RpcErrorType.INSUFFICIENT_FUNDS_FOR_TRANSFER);
    assertThat(converted.getCode()).isEqualTo(-32004);
    assertThat(converted.getMessage()).isEqualTo("Insufficient funds for transfer");
  }

  @Test
  void gasTheSenderCannotCoverKeepsItsCode() {
    final RpcErrorType converted =
        JsonRpcErrorConverter.convertTransactionInvalidReason(
            TransactionInvalidReason.UPFRONT_GAS_COST_EXCEEDS_BALANCE);

    assertThat(converted).isEqualTo(RpcErrorType.TRANSACTION_UPFRONT_GAS_COST_EXCEEDS_BALANCE);
    assertThat(converted.getCode()).isEqualTo(-32004);
  }
}
