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
package org.hyperledger.besu.ethereum.mainnet;

import org.hyperledger.besu.datatypes.AerePqAlgorithm;
import org.hyperledger.besu.datatypes.AerePqAuthorization;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.TransactionType;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.transaction.TransactionInvalidReason;
import org.hyperledger.besu.evm.Code;
import org.hyperledger.besu.evm.account.Account;
import org.hyperledger.besu.evm.worldstate.AereKeyRecord;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * AIP-27, "same address, new key": the verdict on a key replacement (a top-level transaction to
 * {@link AereKeyRecord#REKEY_ADDRESS}) and the sender rule of type-0x51 transactions.
 *
 * <p>The reasons are the same words as the reference tool (aips/aip27-conformitate/rekey.mjs), so
 * the conformance vectors can be compared reason by reason, not only verdict by verdict.
 */
public final class AereRekeySupport {

  /** The domain of the possession message. */
  public static final Bytes POSSESSION_DOMAIN =
      Bytes.wrap("AERE-REKEY-1".getBytes(StandardCharsets.US_ASCII));

  /** The transaction types that may carry a key replacement (AIP-27 section 2). */
  public static final Set<TransactionType> REKEY_TYPES =
      EnumSet.of(
          TransactionType.FRONTIER,
          TransactionType.ACCESS_LIST,
          TransactionType.EIP1559,
          TransactionType.AERE_PQ,
          TransactionType.AERE_PQ_REKEYED);

  /**
   * The code a refused key replacement runs: the INVALID opcode, so the transaction fails, its gas
   * is used up and nothing else changes (AIP-27 section 2).
   */
  public static final Code REFUSED_CODE = new Code(Bytes.of((byte) 0xfe));

  /**
   * The verification gas a key replacement pays as intrinsic gas: that of the algorithm its data
   * names (the AIP-20 table), or nothing when the first byte names no algorithm.
   *
   * @param transaction the transaction, sent to the rekey address
   * @return the gas
   */
  public static long intrinsicGas(final Transaction transaction) {
    final Bytes data = transaction.getPayload();
    if (data.isEmpty()) {
      return 0L;
    }
    return AerePqAlgorithm.byId(Byte.toUnsignedInt(data.get(0)))
        .map(AerePqAlgorithm::verifyGas)
        .orElse(0L);
  }

  /**
   * The verdict on a key replacement.
   *
   * @param ok whether the record is installed
   * @param reason the reason, in the words of the reference tool
   * @param record the record to install, when ok
   * @param gas the verification gas charged at execution, when ok
   */
  public record Verdict(boolean ok, String reason, Bytes record, long gas) {
    static Verdict refused(final String reason) {
      return new Verdict(false, reason, Bytes.EMPTY, 0L);
    }
  }

  private AereRekeySupport() {
    // static
  }

  /**
   * Whether a transaction in a block at this height is a key replacement attempt: active, and sent
   * to the rekey address. Only a top-level transaction can be one; a call from a contract to the
   * same address is a call to an empty account and changes nothing.
   *
   * @param transaction the transaction
   * @param blockNumber the block number
   * @return true for an attempt
   */
  public static boolean isRekeyAttempt(final Transaction transaction, final long blockNumber) {
    return AereKeyRecord.isActiveAt(blockNumber)
        && transaction.getTo().map(AereKeyRecord.REKEY_ADDRESS::equals).orElse(false);
  }

  /**
   * The message the new key signs to prove it is held (AIP-27 section 2).
   *
   * @param chainId the chain id
   * @param account the sender
   * @param nonce the transaction's nonce
   * @param algorithm the algorithm of the new key
   * @param publicKey the new key
   * @return keccak256 of the domain, the chain id (32 bytes), the account, the nonce (8 bytes), the
   *     algorithm byte and the key
   */
  public static Bytes32 possessionMessage(
      final BigInteger chainId,
      final Address account,
      final long nonce,
      final AerePqAlgorithm algorithm,
      final Bytes publicKey) {
    final Bytes chain = Bytes.wrap(chainId.toByteArray()).trimLeadingZeros();
    return Bytes32.wrap(
        Hash.hash(
                Bytes.concatenate(
                    POSSESSION_DOMAIN,
                    Bytes32.leftPad(chain),
                    account.getBytes(),
                    Bytes.ofUnsignedLong(nonce),
                    Bytes.of((byte) algorithm.id()),
                    publicKey))
            .getBytes());
  }

  /**
   * The verdict on a key replacement transaction, at execution.
   *
   * @param transaction the transaction, sent to the rekey address
   * @return the verdict
   */
  public static Verdict judge(final Transaction transaction) {
    return judge(
        transaction.getType(),
        transaction.getChainId(),
        transaction.getSender(),
        transaction.getNonce(),
        transaction.getValue(),
        transaction.getPayload());
  }

  /**
   * The same verdict from the fields alone (the reference vectors name a type, a chain id or its
   * absence, the sender, the nonce, the value and the data).
   *
   * @param type the transaction type
   * @param chainId the chain id, empty for a legacy transaction without one
   * @param sender the sender
   * @param nonce the nonce of the transaction
   * @param value the value
   * @param data the data
   * @return the verdict
   */
  public static Verdict judge(
      final TransactionType type,
      final Optional<BigInteger> chainId,
      final Address sender,
      final long nonce,
      final Wei value,
      final Bytes data) {
    if (!REKEY_TYPES.contains(type)) {
      return Verdict.refused("type-not-allowed");
    }
    if (chainId.isEmpty()) {
      return Verdict.refused("no-chain-id");
    }
    if (!value.isZero()) {
      return Verdict.refused("value-not-zero");
    }
    if (data.isEmpty()) {
      return Verdict.refused("unknown-algorithm");
    }
    final Optional<AerePqAlgorithm> maybeAlgorithm =
        AerePqAlgorithm.byId(Byte.toUnsignedInt(data.get(0)));
    if (maybeAlgorithm.isEmpty()) {
      return Verdict.refused("unknown-algorithm");
    }
    final AerePqAlgorithm algorithm = maybeAlgorithm.get();
    if (data.size() != 1 + algorithm.publicKeyLength() + algorithm.signatureLength()) {
      return Verdict.refused("data-length");
    }
    final Bytes publicKey = data.slice(1, algorithm.publicKeyLength());
    final Bytes signature = data.slice(1 + algorithm.publicKeyLength());
    final Bytes32 message =
        possessionMessage(
            chainId.get(), sender, nonce, algorithm, publicKey);
    boolean good;
    try {
      good =
          AerePqTransactionSupport.verify(
              algorithm,
              publicKey.toArrayUnsafe(),
              message.toArrayUnsafe(),
              signature.toArrayUnsafe());
    } catch (final RuntimeException e) {
      good = false;
    }
    if (!good) {
      return Verdict.refused("possession-invalid");
    }
    return new Verdict(
        true, "installed", AereKeyRecord.record(algorithm, publicKey), algorithm.verifyGas());
  }

  /**
   * The sender rule of a type-0x51 transaction: the named sender's code must be the key record of
   * exactly the key that signed (AIP-27 section 3).
   *
   * @param transaction the transaction, type 0x51
   * @param sender the sender's account, or null when it does not exist
   * @return valid, or TX_SENDER_NOT_AUTHORIZED with the reason
   */
  public static ValidationResult<TransactionInvalidReason> validateRekeyedSender(
      final Transaction transaction, final Account sender) {
    final Optional<AerePqAuthorization> auth = transaction.getPqAuthorization();
    if (auth.isEmpty() || !auth.get().isRekeyed()) {
      return ValidationResult.invalid(
          TransactionInvalidReason.INVALID_TRANSACTION_FORMAT,
          "type 0x51 transaction carries no named sender");
    }
    if (sender == null || !AereKeyRecord.isRecord(sender.getCode())) {
      return ValidationResult.invalid(
          TransactionInvalidReason.TX_SENDER_NOT_AUTHORIZED,
          "sender-not-rekeyed: the named sender holds no key record");
    }
    if (!AereKeyRecord.recordMatches(
        sender.getCode(), auth.get().algorithm(), auth.get().publicKey())) {
      return ValidationResult.invalid(
          TransactionInvalidReason.TX_SENDER_NOT_AUTHORIZED,
          "record-mismatch: the sender's key record names another key or algorithm");
    }
    return ValidationResult.valid();
  }
}
