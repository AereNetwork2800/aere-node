/*
 * Copyright contributors to the AERE Network.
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
package org.hyperledger.besu.ethereum.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.AerePqAlgorithm;
import org.hyperledger.besu.datatypes.AerePqAuthorization;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.TransactionType;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.encoding.EncodingContext;
import org.hyperledger.besu.ethereum.core.encoding.TransactionDecoder;
import org.hyperledger.besu.ethereum.core.encoding.TransactionEncoder;
import org.hyperledger.besu.ethereum.mainnet.AerePqTransactionSupport;
import org.hyperledger.besu.ethereum.mainnet.AereRekeySupport;
import org.hyperledger.besu.ethereum.mainnet.ValidationResult;
import org.hyperledger.besu.ethereum.transaction.TransactionInvalidReason;
import org.hyperledger.besu.evm.account.Account;
import org.hyperledger.besu.evm.worldstate.AereKeyRecord;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * AIP-27 against the vectors written by the reference tool (aips/aip27-conformitate/rekey.mjs):
 * every verdict and every reason must be the reference's, case by case.
 */
public class AereRekeyTest {

  private static JsonNode vectors() throws IOException {
    try (InputStream in =
        AereRekeyTest.class.getClassLoader().getResourceAsStream("aere/rekey/vectors.json")) {
      assertThat(in).as("the AIP-27 vectors are on the test classpath").isNotNull();
      return new ObjectMapper().readTree(in);
    }
  }

  private static Bytes hex(final JsonNode n) {
    return Bytes.fromHexString(n.asText());
  }

  @AfterEach
  void neverActiveAgain() {
    AereKeyRecord.setForkBlockForTesting(Long.MAX_VALUE);
  }

  /** The type a vector names (0x00 is a legacy transaction, FRONTIER in Besu); 0x02 when it names none. */
  private static TransactionType typeOf(final JsonNode c) {
    final int b = c.has("type") ? Integer.decode(c.get("type").asText()) : 0x02;
    return TransactionType.fromEthSerializedType((byte) b).orElseThrow();
  }

  /** A transaction as the processor sees it at execution: the sender is already known. */
  private static Transaction rekeyTransaction(final JsonNode c) {
    return Transaction.builder()
        .type(TransactionType.EIP1559)
        .chainId(new BigInteger(c.get("chainId").asText()))
        .nonce(Long.parseLong(c.get("nonce").asText()))
        .maxPriorityFeePerGas(Wei.ONE)
        .maxFeePerGas(Wei.ONE)
        .gasLimit(1_000_000L)
        .to(Address.fromHexString(c.get("to").asText()))
        .value(Wei.of(new BigInteger(c.get("value").asText())))
        .payload(hex(c.get("data")))
        .sender(Address.fromHexString(c.get("sender").asText()))
        .signature(
            SignatureAlgorithmFactory.getInstance()
                .createSignature(BigInteger.ONE, BigInteger.ONE, (byte) 0))
        .build();
  }

  @Test
  void everyRekeyVectorGetsTheReferenceVerdictAndReason() throws IOException {
    int judged = 0;
    int contractCalls = 0;
    for (final JsonNode c : vectors().get("rekey")) {
      if (c.get("depth").asInt() != 0) {
        // a call from a contract never reaches the verdict: the processor judges only a
        // top-level transaction, and a call to the empty rekey address changes nothing
        contractCalls++;
        continue;
      }
      final AereRekeySupport.Verdict v =
          AereRekeySupport.judge(
              typeOf(c),
              c.get("chainId").isNull()
                  ? Optional.empty()
                  : Optional.of(new BigInteger(c.get("chainId").asText())),
              Address.fromHexString(c.get("sender").asText()),
              Long.parseLong(c.get("nonce").asText()),
              Wei.of(new BigInteger(c.get("value").asText())),
              hex(c.get("data")));
      if (c.has("type") && "0x02".equals(c.get("type").asText())) {
        // the transaction object gives the same verdict as its fields
        assertThat(AereRekeySupport.judge(rekeyTransaction(c)).reason())
            .as(c.get("name").asText())
            .isEqualTo(v.reason());
      }
      final JsonNode e = c.get("expect");
      assertThat(v.ok()).as(c.get("name").asText()).isEqualTo(e.get("ok").asBoolean());
      assertThat(v.reason()).as(c.get("name").asText()).isEqualTo(e.get("reason").asText());
      if (v.ok()) {
        assertThat(v.record()).as(c.get("name").asText()).isEqualTo(hex(e.get("record")));
        assertThat(v.gas()).isPositive();
      }
      judged++;
    }
    assertThat(judged).as("rekey vectors judged").isEqualTo(40);
    assertThat(contractCalls).as("contract-call vectors (one per algorithm)").isEqualTo(3);
  }

  @Test
  void aReplacementIsAnAttemptOnlyFromTheHeightAndOnlyToTheRekeyAddress() throws IOException {
    final Transaction t = rekeyTransaction(vectors().get("rekey").get(0));
    assertThat(AereRekeySupport.isRekeyAttempt(t, 0)).as("property absent: never").isFalse();
    AereKeyRecord.setForkBlockForTesting(100);
    assertThat(AereRekeySupport.isRekeyAttempt(t, 99)).as("below the height").isFalse();
    assertThat(AereRekeySupport.isRekeyAttempt(t, 100)).as("at the height").isTrue();
  }

  private static AerePqAuthorization authorization(final JsonNode c, final Bytes signature) {
    final JsonNode f = c.get("fields");
    return new AerePqAuthorization(
        AerePqAlgorithm.byId(f.get("alg").asInt()).orElseThrow(),
        hex(f.get("publicKey")),
        signature,
        Address.fromHexString(f.get("sender").asText()));
  }

  private static Transaction type51(final JsonNode c) {
    final JsonNode f = c.get("fields");
    return Transaction.builder()
        .type(TransactionType.AERE_PQ_REKEYED)
        .chainId(new BigInteger(f.get("chainId").asText()))
        .nonce(Long.parseLong(f.get("nonce").asText()))
        .maxPriorityFeePerGas(Wei.of(new BigInteger(f.get("maxPriorityFeePerGas").asText())))
        .maxFeePerGas(Wei.of(new BigInteger(f.get("maxFeePerGas").asText())))
        .gasLimit(Long.parseLong(f.get("gasLimit").asText()))
        .to(Address.fromHexString(f.get("to").asText()))
        .value(Wei.of(new BigInteger(f.get("value").asText())))
        .payload(hex(f.get("data")))
        .pqAuthorization(authorization(c, hex(c.get("signature"))))
        .build();
  }

  private static Account withCode(final Bytes code) {
    final Account a = mock(Account.class);
    when(a.getCode()).thenReturn(code);
    return a;
  }

  @Test
  void everyType51VectorGetsTheReferenceVerdictAndReason() throws IOException {
    int n = 0;
    for (final JsonNode c : vectors().get("tx51")) {
      final String name = c.get("name").asText();
      final Transaction t = type51(c);
      assertThat(t.getType()).as(name).isEqualTo(TransactionType.AERE_PQ_REKEYED);
      assertThat(t.getPqSigningHash()).as(name + ": signing hash").isEqualTo(hex(c.get("signingHash")));
      assertThat(t.getSender())
          .as(name + ": the sender is the named one")
          .isEqualTo(Address.fromHexString(c.get("fields").get("sender").asText()));
      final String reason;
      if (!AerePqTransactionSupport.validateAuthorization(t).isValid()) {
        reason = "signature-invalid";
      } else {
        final ValidationResult<TransactionInvalidReason> r =
            AereRekeySupport.validateRekeyedSender(t, withCode(hex(c.get("senderCode"))));
        final String m = r.isValid() ? "valid" : r.getErrorMessage();
        reason = m.indexOf(':') < 0 ? m : m.substring(0, m.indexOf(':'));
      }
      assertThat(reason).as(name).isEqualTo(c.get("expect").get("reason").asText());
      n++;
    }
    assertThat(n).as("type-0x51 vectors").isEqualTo(27);
  }

  @Test
  void theValidType51BytesDecodeToTheNamedSenderAndRoundTrip() throws IOException {
    int n = 0;
    for (final JsonNode c : vectors().get("tx51")) {
      if (!c.has("raw") || c.get("raw").isNull()) {
        continue;
      }
      final Bytes raw = hex(c.get("raw"));
      final Transaction t = TransactionDecoder.decodeOpaqueBytes(raw, EncodingContext.BLOCK_BODY);
      assertThat(t.getType()).isEqualTo(TransactionType.AERE_PQ_REKEYED);
      assertThat(t.getHash().getBytes()).isEqualTo(hex(c.get("hash")));
      assertThat(t.getSender())
          .isEqualTo(Address.fromHexString(c.get("fields").get("sender").asText()));
      assertThat(TransactionEncoder.encodeOpaqueBytes(t, EncodingContext.BLOCK_BODY)).isEqualTo(raw);
      assertThat(AerePqTransactionSupport.validateAuthorization(t).isValid()).isTrue();
      // the same bytes with the type byte turned into 0x50 no longer carry a valid signature
      final Bytes as50 = Bytes.concatenate(Bytes.of((byte) 0x50), raw.slice(1));
      boolean refused;
      try {
        refused =
            !AerePqTransactionSupport.validateAuthorization(
                    TransactionDecoder.decodeOpaqueBytes(as50, EncodingContext.BLOCK_BODY))
                .isValid();
      } catch (final RuntimeException e) {
        refused = true;
      }
      assertThat(refused).as("a 0x51 body read as 0x50 is refused").isTrue();
      n++;
    }
    assertThat(n).as("valid raw type-0x51 vectors, one per algorithm").isEqualTo(3);
  }

  @Test
  void theRecordIsRecognisedExactlyAsTheReferenceRecognisesIt() throws IOException {
    int n = 0;
    for (final JsonNode c : vectors().get("ecrecover")) {
      final boolean hidden = "0x".equals(c.get("expect").asText());
      assertThat(AereKeyRecord.isRecord(hex(c.get("code")))).as(c.get("name").asText()).isEqualTo(hidden);
      n++;
    }
    assertThat(n).isEqualTo(8);
  }

  @Test
  void aRecordReadsAsNoCodeOnlyWhereTheRuleIsConfigured() throws IOException {
    final Bytes record = hex(vectors().get("ecrecover").get(0).get("code"));
    assertThat(AereKeyRecord.isRecord(record)).isTrue();
    assertThat(AereKeyRecord.hidesCode(withCode(record)))
        .as("property absent: a node without AIP-27 behaves as before")
        .isFalse();
    AereKeyRecord.setForkBlockForTesting(0);
    assertThat(AereKeyRecord.hidesCode(withCode(record))).isTrue();
    assertThat(AereKeyRecord.hidesCode(withCode(Bytes.fromHexString("0x6000"))))
        .as("ordinary code is not hidden")
        .isFalse();
  }

  @Test
  void aReplacementPaysTheVerificationOfTheKeyItNamesAsIntrinsicGas() throws IOException {
    int checked = 0;
    for (final JsonNode c : vectors().get("rekey")) {
      // the intrinsic gas depends only on the data; the vector without a chain id (a legacy
      // transaction, refused for that) cannot be built as the transaction below, and the
      // verdict test covers it
      if (c.get("chainId").isNull()) {
        continue;
      }
      final Transaction t = rekeyTransaction(c);
      final Bytes d = t.getPayload();
      // the vector with empty data names no algorithm and pays nothing extra
      final long expected =
          d.isEmpty()
              ? 0L
              : AerePqAlgorithm.byId(Byte.toUnsignedInt(d.get(0)))
                  .map(AerePqAlgorithm::verifyGas)
                  .orElse(0L);
      assertThat(AereRekeySupport.intrinsicGas(t)).as(c.get("name").asText()).isEqualTo(expected);
      checked++;
    }
    assertThat(checked)
        .as("every vector but the one without a chain id")
        .isEqualTo(vectors().get("rekey").size() - 1);
  }
}
