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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.datatypes.AerePqAlgorithm;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.BlobType;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.TransactionType;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.GasLimitCalculator;
import org.hyperledger.besu.ethereum.core.encoding.EncodingContext;
import org.hyperledger.besu.ethereum.core.encoding.TransactionDecoder;
import org.hyperledger.besu.ethereum.core.encoding.TransactionEncoder;
import org.hyperledger.besu.ethereum.mainnet.AerePqTransactionSupport;
import org.hyperledger.besu.ethereum.mainnet.MainnetTransactionValidator;
import org.hyperledger.besu.ethereum.mainnet.TransactionValidationParams;
import org.hyperledger.besu.ethereum.mainnet.ValidationResult;
import org.hyperledger.besu.ethereum.mainnet.feemarket.FeeMarket;
import org.hyperledger.besu.ethereum.transaction.TransactionInvalidReason;
import org.hyperledger.besu.evm.gascalculator.OsakaGasCalculator;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

/**
 * AIP-20 conformance on the Besu-derived client, against the vectors produced by the reference tooling
 * (`tools/pqtx/pqtx.mjs vectors`, @noble/post-quantum): the same bytes must decode to the same sender and
 * hash, verify under Bouncy Castle's ML-DSA, be charged the AIP-20 gas, and every negative vector must be
 * refused for the reason the vector names. Two independent ML-DSA implementations agreeing on the same
 * signature is the cross-client property the AIP requires.
 */
class AerePqTransactionTest {

  private static final BigInteger CHAIN_ID = BigInteger.valueOf(28001);

  private static String vector(final String id) throws IOException {
    try (InputStream in =
        AerePqTransactionTest.class.getResourceAsStream("/aere/pqtx/" + id + ".json")) {
      assertThat(in).as("vector " + id + " on the test classpath").isNotNull();
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
  }

  private static String field(final String json, final String name) {
    final Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
    assertThat(m.find()).as("field " + name).isTrue();
    return m.group(1);
  }

  private static Transaction decode(final String rawHex) {
    return TransactionDecoder.decodeOpaqueBytes(
        Bytes.fromHexString(rawHex), EncodingContext.POOLED_TRANSACTION);
  }

  private static MainnetTransactionValidator validator() {
    return new MainnetTransactionValidator(
        new OsakaGasCalculator(),
        GasLimitCalculator.constant(),
        FeeMarket.london(0L),
        true,
        Optional.of(CHAIN_ID),
        Set.of(TransactionType.EIP1559, TransactionType.AERE_PQ),
        Set.of(BlobType.KZG_CELL_PROOFS),
        Integer.MAX_VALUE);
  }

  @Test
  void validVectorsDecodeToTheReferenceSenderAndHashAndRoundTrip() throws IOException {
    for (final int alg : new int[] {1, 2, 3}) {
      final String v = vector("valid-ml-dsa-" + alg);
      final Transaction tx = decode(field(v, "raw"));
      assertThat(tx.getType()).isEqualTo(TransactionType.AERE_PQ);
      assertThat(tx.getPqAuthorization()).isPresent();
      assertThat(tx.getPqAuthorization().get().algorithm())
          .isEqualTo(AerePqAlgorithm.byId(alg).orElseThrow());
      assertThat(tx.getSignature()).as("no secp256k1 signature on a type 0x50 tx").isNull();
      assertThat(tx.getSender()).isEqualTo(Address.fromHexString(field(v, "sender")));
      assertThat(tx.getHash()).isEqualTo(Hash.fromHexString(field(v, "hash")));
      assertThat(tx.getPqSigningHash()).isEqualTo(Bytes.fromHexString(field(v, "signingHash")));
      assertThat(tx.getChainId()).contains(CHAIN_ID);
      assertThat(tx.getR()).isNull();
      assertThat(tx.getYParity()).isNull();
      final Bytes reEncoded = TransactionEncoder.encodeOpaqueBytes(tx, EncodingContext.BLOCK_BODY);
      assertThat(reEncoded).as("round trip, alg " + alg).isEqualTo(Bytes.fromHexString(field(v, "raw")));
      // a detached copy keeps everything that identifies the transaction
      final Transaction copy = tx.detachedCopy();
      assertThat(copy.getHash()).isEqualTo(tx.getHash());
      assertThat(copy.getSender()).isEqualTo(tx.getSender());
      assertThat(copy).isEqualTo(tx);
    }
  }

  @Test
  void validVectorsVerifyUnderBouncyCastleAndPassTheValidator() throws IOException {
    for (final int alg : new int[] {1, 2, 3}) {
      final Transaction tx = decode(field(vector("valid-ml-dsa-" + alg), "raw"));
      final ValidationResult<TransactionInvalidReason> auth =
          AerePqTransactionSupport.validateAuthorization(tx);
      assertThat(auth.isValid())
          .withFailMessage(() -> "ML-DSA verification, alg " + alg + ": " + auth.getErrorMessage())
          .isTrue();
      final ValidationResult<TransactionInvalidReason> full =
          validator()
              .validate(
                  tx, Optional.of(Wei.of(1_000_000_000L)), Optional.of(Wei.ZERO), TransactionValidationParams.processingBlock());
      assertThat(full.isValid())
          .withFailMessage(() -> "validator, alg " + alg + ": " + full.getErrorMessage())
          .isTrue();
    }
  }

  @Test
  void aip20GasIsChargedForTheAuthorization() throws IOException {
    final Transaction tx = decode(field(vector("valid-ml-dsa-2"), "raw"));
    final long intrinsic = new OsakaGasCalculator().transactionIntrinsicGasCost(tx, 0L);
    // 21,000 + 16 * (1,952 + 3,309) + 75,000 = 180,176 (AIP-20 worked example, empty calldata)
    assertThat(intrinsic).isEqualTo(180_176L);
    final Transaction tx87 = decode(field(vector("valid-ml-dsa-3"), "raw"));
    assertThat(new OsakaGasCalculator().transactionIntrinsicGasCost(tx87, 0L))
        .isEqualTo(21_000L + 16L * (2_592L + 4_627L) + 100_000L);
  }

  @Test
  void aCorruptedSignatureIsInvalidSignature() throws IOException {
    for (final int alg : new int[] {1, 2, 3}) {
      final Transaction tx = decode(field(vector("bad-signature-ml-dsa-" + alg), "raw"));
      final ValidationResult<TransactionInvalidReason> r =
          AerePqTransactionSupport.validateAuthorization(tx);
      assertThat(r.isValid()).isFalse();
      assertThat(r.getInvalidReason()).isEqualTo(TransactionInvalidReason.INVALID_SIGNATURE);
    }
  }

  @Test
  void theWrongChainIdIsRefusedByTheValidator() throws IOException {
    final Transaction tx = decode(field(vector("wrong-chain-ml-dsa-2"), "raw"));
    final ValidationResult<TransactionInvalidReason> r =
        validator()
            .validate(tx, Optional.of(Wei.of(1_000_000_000L)), Optional.of(Wei.ZERO), TransactionValidationParams.processingBlock());
    assertThat(r.isValid()).isFalse();
    assertThat(r.getInvalidReason()).isEqualTo(TransactionInvalidReason.WRONG_CHAIN_ID);
  }

  @Test
  void aShortSignatureAndAnUnknownAlgorithmAreRefusedBeforeAnyCryptography() throws IOException {
    for (final int alg : new int[] {1, 2, 3}) {
      final String raw = field(vector("short-signature-ml-dsa-" + alg), "raw");
      assertThatThrownBy(() -> decode(raw))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining("byte signature");
    }
    final String unknown = field(vector("unknown-alg-0x10"), "raw");
    assertThatThrownBy(() -> decode(unknown))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("unknown post-quantum algorithm identifier 16");
  }

  @Test
  void theTypeIsNeverActiveWithoutTheForkBlockProperty() {
    // the test JVM does not set aere.pqtx.forkBlock, so the rule is "never": the same as a binary without it
    assertThat(AerePqTransactionSupport.forkBlock()).isEqualTo(Long.MAX_VALUE);
    assertThat(AerePqTransactionSupport.isActiveAt(Long.MAX_VALUE - 1)).isFalse();
    assertThat(AerePqTransactionSupport.inactiveMessage(1)).contains("not enabled");
  }

  @Test
  void aClassicalTransactionCarriesNoAuthorizationAndStillWorks() {
    final Transaction tx =
        Transaction.builder()
            .type(TransactionType.EIP1559)
            .chainId(CHAIN_ID)
            .nonce(0)
            .maxPriorityFeePerGas(Wei.ONE)
            .maxFeePerGas(Wei.ONE)
            .gasLimit(21_000)
            .to(Address.ZERO)
            .value(Wei.ZERO)
            .payload(Bytes.EMPTY)
            .signAndBuild(
                org.hyperledger.besu.crypto.SignatureAlgorithmFactory.getInstance().generateKeyPair());
    assertThat(tx.getPqAuthorization()).isEmpty();
    assertThat(tx.getR()).isNotNull();
    assertThat(new OsakaGasCalculator().transactionIntrinsicGasCost(tx, 0L)).isEqualTo(21_000L);
  }
}
