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
 *
 * Aere Network notice (Apache-2.0 section 4(b)): this file was added by Aere Network, 2026-09-28 (D-432).
 */
package org.hyperledger.besu.ethereum.mainnet;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.BlobType;
import org.hyperledger.besu.datatypes.TransactionType;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.GasLimitCalculator;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.mainnet.feemarket.FeeMarket;
import org.hyperledger.besu.ethereum.transaction.TransactionInvalidReason;
import org.hyperledger.besu.evm.gascalculator.OsakaGasCalculator;

import java.math.BigInteger;
import java.util.Optional;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

/**
 * AERE D-432: the EIP-7825 transaction gas cap is compared UNSIGNED. The decoder reads gasLimit with readLongScalar, so a limit
 * of 2^63 or more is a negative long here; a signed compare let it through the cap, while the second client refuses it at
 * decoding. Found by the AIP-20 differential fuzzer (aips/aip20-conformitate/fuzz-pqtx).
 */
class AereD432GasCapUnsignedTest {

  private static final long CAP = 1L << 24;
  private static final BigInteger CHAIN = BigInteger.valueOf(28001);
  private static final KeyPair KEYS = SignatureAlgorithmFactory.getInstance().generateKeyPair();

  private static MainnetTransactionValidator validator() {
    final GasLimitCalculator glc =
        new GasLimitCalculator() {
          @Override
          public long nextGasLimit(final long currentGasLimit, final long targetGasLimit, final long newBlockNumber) {
            return currentGasLimit;
          }

          @Override
          public long transactionGasLimitCap() {
            return CAP;
          }
        };
    return new MainnetTransactionValidator(
        new OsakaGasCalculator(), glc, FeeMarket.london(0L), true, Optional.of(CHAIN), Set.of(TransactionType.EIP1559),
        Set.of(BlobType.KZG_CELL_PROOFS), 2 * 24576);
  }

  private static ValidationResult<TransactionInvalidReason> judge(final long gasLimit) {
    final Transaction tx =
        Transaction.builder()
            .type(TransactionType.EIP1559)
            .chainId(CHAIN)
            .nonce(0)
            .maxPriorityFeePerGas(Wei.ONE)
            .maxFeePerGas(Wei.of(2_000_000_000L))
            .gasLimit(gasLimit)
            .to(Address.ZERO)
            .value(Wei.ZERO)
            .payload(Bytes.EMPTY)
            .signAndBuild(KEYS);
    return validator().validate(tx, Optional.of(Wei.of(1_000_000_000L)), Optional.empty(), TransactionValidationParams.processingBlock());
  }

  @Test
  void aGasLimitOf2To63OrMoreIsRefusedByTheCapNotLetThroughAsANegativeLong() {
    // 2^63, 2^63 + 5 and 2^64 - 1, as readLongScalar hands them over
    for (final long g : new long[] {Long.MIN_VALUE, Long.MIN_VALUE + 5, -1L}) {
      final ValidationResult<TransactionInvalidReason> r = judge(g);
      assertThat(r.isValid()).withFailMessage("gasLimit %s admitted", Long.toUnsignedString(g)).isFalse();
      assertThat(r.getInvalidReason())
          .withFailMessage("gasLimit %s refused for %s, not the cap", Long.toUnsignedString(g), r.getInvalidReason())
          .isEqualTo(TransactionInvalidReason.EXCEEDS_TRANSACTION_GAS_LIMIT);
    }
  }

  @Test
  void theCapItselfIsAdmittedAndOneAboveIsRefused() {
    // positive control: the rule is armed at exactly 2^24 and the fixture is otherwise valid
    assertThat(judge(CAP).isValid()).withFailMessage(() -> "gasLimit = cap refused: " + judge(CAP).getErrorMessage()).isTrue();
    assertThat(judge(CAP + 1).getInvalidReason()).isEqualTo(TransactionInvalidReason.EXCEEDS_TRANSACTION_GAS_LIMIT);
  }
}
