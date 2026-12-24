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
package org.hyperledger.besu.ethereum.mainnet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.BlobType;
import org.hyperledger.besu.datatypes.TransactionType;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.GasLimitCalculator;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.core.TransactionTestFixture;
import org.hyperledger.besu.ethereum.mainnet.feemarket.FeeMarket;
import org.hyperledger.besu.ethereum.transaction.TransactionInvalidReason;
import org.hyperledger.besu.ethereum.transaction.exceptions.BlockStateCallError;
import org.hyperledger.besu.ethereum.transaction.exceptions.BlockStateCallException;
import org.hyperledger.besu.evm.account.Account;
import org.hyperledger.besu.evm.gascalculator.GasCalculator;

import java.math.BigInteger;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * AERE D-711 (2026-12-06), beside the port of upstream 24e41153c13f (#11272, "Fix eth_estimateGas
 * internal error related to value transfer tx"). Upstream covers the validator's new transfer check
 * only in its integration tests, which our lots do not run; these run with the unit tests, on the
 * real validator:
 *
 * <ul>
 *   <li>what eth_estimateGas asks by default (gas may be underpriced): a value above the balance is
 *       refused as INSUFFICIENT_FUNDS_FOR_TRANSFER instead of reaching the processor, where it
 *       ended as an internal error with a Java stack trace in the answer (D-711);
 *   <li>the pool, which takes underpriced gas too, refuses the same value at admission;
 *   <li>BLOCK validity is what it was before the port: valid exactly when gas cost + value fits
 *       the balance, over a grid around every boundary (the old rule written out, so a fleet with
 *       both forms judges every transaction of a block the same way);
 *   <li>eth_simulateV1 keeps its error (-38014) for such a transfer: the mapping of the new reason
 *       is upstream's later line (62cfa18ad3d6, #11394), without which #11272 alone answers
 *       UNKNOWN.
 * </ul>
 */
class AereD711TransferValueCheckTest {

  private static final KeyPair KEYS = SignatureAlgorithmFactory.getInstance().generateKeyPair();
  private static final long GAS_LIMIT = 21_000L;

  private final TransactionValidator validator =
      new MainnetTransactionValidator(
          mock(GasCalculator.class),
          GasLimitCalculator.constant(),
          FeeMarket.legacy(),
          false,
          Optional.of(BigInteger.ONE),
          Set.of(TransactionType.FRONTIER),
          Set.of(BlobType.KZG_PROOF),
          Integer.MAX_VALUE);

  private static Transaction transfer(final long gasPrice, final long value) {
    return new TransactionTestFixture()
        .nonce(0)
        .gasLimit(GAS_LIMIT)
        .gasPrice(Wei.of(gasPrice))
        .value(Wei.of(value))
        .chainId(Optional.of(BigInteger.ONE))
        .createTransaction(KEYS);
  }

  private static Account accountHolding(final long balance) {
    final Account account = mock(Account.class);
    when(account.getBalance()).thenReturn(Wei.of(balance));
    when(account.getNonce()).thenReturn(0L);
    return account;
  }

  @Test
  void estimateWithValueAboveBalanceIsRefusedForTheTransfer() {
    final ValidationResult<TransactionInvalidReason> result =
        validator.validateForSender(
            transfer(7, 90),
            accountHolding(80),
            TransactionValidationParams.transactionSimulatorAllowUnderpricedAndFutureNonce());

    assertThat(result.isValid())
        .as("a value above the whole balance is refused even when gas may be underpriced")
        .isFalse();
    assertThat(result.getInvalidReason())
        .isEqualTo(TransactionInvalidReason.INSUFFICIENT_FUNDS_FOR_TRANSFER);
    assertThat(result.getErrorMessage()).contains("transfer value 0x5a exceeds");
  }

  @Test
  void estimateWithGasAboveBalanceStillGoesThroughWhenTheValueIsCovered() {
    // gas cost 147000 against a balance of 100: allowed, that is what "underpriced gas" is for
    final ValidationResult<TransactionInvalidReason> result =
        validator.validateForSender(
            transfer(7, 90),
            accountHolding(100),
            TransactionValidationParams.transactionSimulatorAllowUnderpricedAndFutureNonce());

    assertThat(result.isValid())
        .as("with underpriced gas allowed only the transfer is compared with the balance")
        .isTrue();
  }

  @Test
  void poolRefusesAValueTheSenderCannotCoverAndStillTakesUnderpricedGas() {
    final ValidationResult<TransactionInvalidReason> refused =
        validator.validateForSender(
            transfer(7, 90), accountHolding(80), TransactionValidationParams.transactionPool());
    final ValidationResult<TransactionInvalidReason> taken =
        validator.validateForSender(
            transfer(7, 90), accountHolding(100), TransactionValidationParams.transactionPool());

    assertThat(refused.isValid())
        .as("the pool refuses at admission a value the sender does not hold")
        .isFalse();
    assertThat(refused.getInvalidReason())
        .isEqualTo(TransactionInvalidReason.INSUFFICIENT_FUNDS_FOR_TRANSFER);
    assertThat(taken.isValid())
        .as("the pool still takes a transaction whose gas the sender cannot pay yet")
        .isTrue();
  }

  @Test
  void blockValidityIsWhatItWasBeforeThePort() {
    final long[] gasPrices = {0L, 1L, 7L};
    final long[] values = {0L, 1L, 90L, 21_000L};
    final long[] balances = {
      0L, 1L, 89L, 90L, 91L, 20_999L, 21_000L, 21_001L, 21_090L, 21_091L, 147_000L, 147_089L,
      147_090L, 147_091L
    };
    int judged = 0;
    for (final long gasPrice : gasPrices) {
      for (final long value : values) {
        final Transaction transaction = transfer(gasPrice, value);
        final long gasCost = gasPrice * GAS_LIMIT;
        for (final long balance : balances) {
          final ValidationResult<TransactionInvalidReason> result =
              validator.validateForSender(
                  transaction,
                  accountHolding(balance),
                  TransactionValidationParams.processingBlock());
          // the rule of the base: one comparison of gas cost + value with the balance
          final boolean validBefore = gasCost + value <= balance;

          assertThat(result.isValid())
              .as(
                  "block validity must stay gas cost + value <= balance (gas cost %d, value %d,"
                      + " balance %d)",
                  gasCost, value, balance)
              .isEqualTo(validBefore);
          if (!validBefore) {
            assertThat(result.getInvalidReason())
                .as(
                    "the reason names what is short (gas cost %d, value %d, balance %d)",
                    gasCost, value, balance)
                .isEqualTo(
                    gasCost > balance
                        ? TransactionInvalidReason.UPFRONT_GAS_COST_EXCEEDS_BALANCE
                        : TransactionInvalidReason.INSUFFICIENT_FUNDS_FOR_TRANSFER);
          }
          judged++;
        }
      }
    }
    assertThat(judged).isEqualTo(gasPrices.length * values.length * balances.length);
  }

  @Test
  void simulateV1KeepsItsErrorForATransferTheSenderCannotCover() {
    assertThat(
            new BlockStateCallException(
                    "transfer", TransactionInvalidReason.INSUFFICIENT_FUNDS_FOR_TRANSFER)
                .getError())
        .as("eth_simulateV1 keeps its insufficient funds error for a value above the balance")
        .isEqualTo(BlockStateCallError.UPFRONT_COST_EXCEEDS_BALANCE);
    assertThat(
            new BlockStateCallException(
                    "gas", TransactionInvalidReason.UPFRONT_GAS_COST_EXCEEDS_BALANCE)
                .getError())
        .isEqualTo(BlockStateCallError.UPFRONT_COST_EXCEEDS_BALANCE);
  }
}
