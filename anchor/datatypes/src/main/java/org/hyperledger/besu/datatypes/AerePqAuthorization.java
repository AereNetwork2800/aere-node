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
package org.hyperledger.besu.datatypes;

import java.util.Objects;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * The post-quantum authorization of a type-0x50 transaction (AIP-20) or of a type-0x51 transaction
 * (AIP-27): the algorithm, the raw public key and the raw signature. No secp256k1 material exists
 * for such a transaction.
 *
 * <p>A type-0x50 sender is derived from its key. A type-0x51 sender is named by the transaction
 * ({@code rekeyedSender}), because an account whose key was replaced keeps its old address; the
 * transaction is valid only while that account's code is the key record of this key (AIP-27).
 *
 * @param algorithm the ML-DSA parameter set
 * @param publicKey the raw public key, exactly {@code algorithm.publicKeyLength()} bytes
 * @param signature the raw signature, exactly {@code algorithm.signatureLength()} bytes
 * @param rekeyedSender the named sender of a type-0x51 transaction, null for type 0x50
 */
public record AerePqAuthorization(
    AerePqAlgorithm algorithm, Bytes publicKey, Bytes signature, Address rekeyedSender) {

  /** The EIP-2718 type byte of an AIP-20 transaction. */
  public static final byte TYPE_BYTE = (byte) 0x50;

  /** The EIP-2718 type byte of an AIP-27 transaction sent by a rekeyed account. */
  public static final byte TYPE_BYTE_REKEYED = (byte) 0x51;

  /**
   * Validates the record's invariants at construction.
   *
   * @param algorithm the algorithm
   * @param publicKey the public key
   * @param signature the signature
   * @param rekeyedSender the named sender of a type-0x51 transaction, or null
   */
  public AerePqAuthorization(
      final AerePqAlgorithm algorithm,
      final Bytes publicKey,
      final Bytes signature,
      final Address rekeyedSender) {
    this.algorithm = Objects.requireNonNull(algorithm, "algorithm");
    this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
    this.signature = Objects.requireNonNull(signature, "signature");
    this.rekeyedSender = rekeyedSender;
  }

  /**
   * The authorization of a type-0x50 transaction.
   *
   * @param algorithm the algorithm
   * @param publicKey the public key
   * @param signature the signature
   */
  public AerePqAuthorization(
      final AerePqAlgorithm algorithm, final Bytes publicKey, final Bytes signature) {
    this(algorithm, publicKey, signature, null);
  }

  /**
   * Whether this authorizes a type-0x51 transaction (the sender is named, not derived).
   *
   * @return true for type 0x51
   */
  public boolean isRekeyed() {
    return rekeyedSender != null;
  }

  /**
   * The type byte of the transaction this authorization belongs to.
   *
   * @return 0x51 for a rekeyed sender, 0x50 otherwise
   */
  public byte typeByte() {
    return isRekeyed() ? TYPE_BYTE_REKEYED : TYPE_BYTE;
  }

  /**
   * Whether the key and signature have exactly the lengths of the algorithm's table. A wrong
   * length is an invalid transaction, never a truncated or padded verification.
   *
   * @return true when both lengths match
   */
  public boolean lengthsValid() {
    return publicKey.size() == algorithm.publicKeyLength()
        && signature.size() == algorithm.signatureLength();
  }

  /**
   * The bytes charged as authorization data (AIP-20 gas rule, kept unchanged by AIP-27).
   *
   * @return key length plus signature length
   */
  public int authorizationByteCount() {
    return publicKey.size() + signature.size();
  }

  /**
   * The sender: the named one for type 0x51, otherwise the AIP-20 address {@code
   * keccak256(0x50 || alg_id || public_key)[12:32]}.
   *
   * @return the sender
   */
  public Address senderAddress() {
    return isRekeyed() ? rekeyedSender : deriveSender(algorithm, publicKey);
  }

  /**
   * Derives the AIP-20 sender address for a public key under an algorithm.
   *
   * @param algorithm the algorithm
   * @param publicKey the raw public key
   * @return the address
   */
  public static Address deriveSender(final AerePqAlgorithm algorithm, final Bytes publicKey) {
    final Bytes preimage =
        Bytes.concatenate(Bytes.of(TYPE_BYTE), Bytes.of((byte) algorithm.id()), publicKey);
    return Address.extract(Bytes32.wrap(Hash.hash(preimage).getBytes()));
  }

  /**
   * A copy that shares no byte array with the original (for detached transaction copies).
   *
   * @return the copy
   */
  public AerePqAuthorization detachedCopy() {
    return new AerePqAuthorization(algorithm, publicKey.copy(), signature.copy(), rekeyedSender);
  }

  @Override
  public String toString() {
    return "AerePqAuthorization{"
        + algorithm
        + ", pk="
        + publicKey.size()
        + "B, sig="
        + signature.size()
        + "B"
        + (isRekeyed() ? ", rekeyed sender=" + rekeyedSender : "")
        + "}";
  }
}
