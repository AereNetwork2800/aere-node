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
package org.hyperledger.besu.ethereum.api.jsonrpc.internal.results;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.AerePqAlgorithm;
import org.hyperledger.besu.datatypes.AerePqAuthorization;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.TransactionType;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.api.jsonrpc.websocket.subscription.pending.PendingTransactionDetailResult;
import org.hyperledger.besu.ethereum.core.Transaction;

import java.math.BigInteger;
import java.util.List;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

/**
 * AERE D-678 (AIP-20, changed 2026-11-22): the JSON form of a type-0x50 transaction carries v, r,
 * s and yParity as zero. It has no secp256k1 signature, and until this change the four fields were
 * left out; client libraries in wide use refuse a transaction object without them (measured:
 * ethers 6.16.0 failed on any block that held such a transaction). A classical transaction keeps
 * the fields of its own signature.
 */
class AerePqTransactionJsonTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final List<String> SIGNATURE_FIELDS = List.of("v", "r", "s", "yParity");

  private static Transaction postQuantum() {
    final byte[] publicKey = new byte[AerePqAlgorithm.ML_DSA_65.publicKeyLength()];
    final byte[] signature = new byte[AerePqAlgorithm.ML_DSA_65.signatureLength()];
    publicKey[0] = 0x5a;
    signature[0] = 0x3c;
    return Transaction.builder()
        .chainId(BigInteger.valueOf(28001))
        .nonce(7)
        .maxPriorityFeePerGas(Wei.of(1_000_000_000L))
        .maxFeePerGas(Wei.of(3_000_000_000L))
        .gasLimit(180_176)
        .to(Address.fromHexString("0x00000000000000000000000000000000000000aa"))
        .value(Wei.of(5))
        .payload(Bytes.EMPTY)
        .pqAuthorization(
            new AerePqAuthorization(
                AerePqAlgorithm.ML_DSA_65, Bytes.wrap(publicKey), Bytes.wrap(signature)))
        .build();
  }

  private static Transaction classical() {
    return Transaction.builder()
        .type(TransactionType.EIP1559)
        .chainId(BigInteger.valueOf(28001))
        .nonce(0)
        .maxPriorityFeePerGas(Wei.ONE)
        .maxFeePerGas(Wei.ONE)
        .gasLimit(21_000)
        .to(Address.ZERO)
        .value(Wei.ZERO)
        .payload(Bytes.EMPTY)
        .signAndBuild(SignatureAlgorithmFactory.getInstance().generateKeyPair());
  }

  private static void assertZeroSignatureFields(final JsonNode json) {
    for (final String field : SIGNATURE_FIELDS) {
      assertThat(json.has(field)).as("the field %s is present", field).isTrue();
      assertThat(json.get(field).isTextual()).as("the field %s is a string", field).isTrue();
      assertThat(json.get(field).asText()).as("the field %s", field).isEqualTo("0x0");
    }
  }

  @Test
  void aType0x50TransactionCarriesZeroSignatureFieldsInTheResultOfTheEthMethods() {
    final Transaction tx = postQuantum();
    assertThat(tx.getType()).isEqualTo(TransactionType.AERE_PQ);
    final JsonNode json = MAPPER.valueToTree(new TransactionPendingResult(tx));
    assertThat(json.get("type").asText()).isEqualTo("0x50");
    assertZeroSignatureFields(json);
    // the rest of the form is what AIP-20 says it is, and the sender is the derived one
    assertThat(json.get("from").asText()).isEqualTo(tx.getSender().getBytes().toHexString());
    assertThat(json.get("algId").asText()).isEqualTo("0x2");
    assertThat(json.get("pqPublicKey").asText())
        .hasSize(2 + 2 * AerePqAlgorithm.ML_DSA_65.publicKeyLength());
    assertThat(json.get("pqSignature").asText())
        .hasSize(2 + 2 * AerePqAlgorithm.ML_DSA_65.signatureLength());
    assertThat(json.get("value").asText()).isEqualTo("0x5");
  }

  @Test
  void aType0x50TransactionCarriesZeroSignatureFieldsInThePendingSubscription() {
    final JsonNode json = MAPPER.valueToTree(new PendingTransactionDetailResult(postQuantum()));
    assertThat(json.get("type").asText()).isEqualTo("0x50");
    assertZeroSignatureFields(json);
  }

  @Test
  void aClassicalTransactionKeepsTheFieldsOfItsOwnSignature() {
    final Transaction tx = classical();
    for (final JsonNode json :
        List.<JsonNode>of(
            MAPPER.valueToTree(new TransactionPendingResult(tx)),
            MAPPER.valueToTree(new PendingTransactionDetailResult(tx)))) {
      assertThat(json.get("r").asText()).isEqualTo(Quantity.create(tx.getR()));
      assertThat(json.get("s").asText()).isEqualTo(Quantity.create(tx.getS()));
      assertThat(json.get("r").asText()).isNotEqualTo("0x0");
      assertThat(json.get("yParity").asText()).isEqualTo(Quantity.create(tx.getYParity()));
      assertThat(json.get("v").asText()).isEqualTo(Quantity.create(tx.getYParity()));
      assertThat(json.has("algId")).isFalse();
    }
  }
}
