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
 * The post-quantum authorization of a type-0x50 transaction (AIP-20): the algorithm, the raw public
 * key and the raw signature. No secp256k1 material exists for such a transaction.
 *
 * @param algorithm the ML-DSA parameter set
 * @param publicKey the raw public key, exactly {@code algorithm.publicKeyLength()} bytes
 * @param signature the raw signature, exactly {@code algorithm.signatureLength()} bytes
 */
public record AerePqAuthorization(AerePqAlgorithm algorithm, Bytes publicKey, Bytes signature) {

  /** The EIP-2718 type byte of the transaction this authorization belongs to. */
  public static final byte TYPE_BYTE = (byte) 0x50;

  /**
   * Validates the record's invariants at construction.
   *
   * @param algorithm the algorithm
   * @param publicKey the public key
   * @param signature the signature
   */
  public AerePqAuthorization(
      final AerePqAlgorithm algorithm, final Bytes publicKey, final Bytes signature) {
    this.algorithm = Objects.requireNonNull(algorithm, "algorithm");
    this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
    this.signature = Objects.requireNonNull(signature, "signature");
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
   * The bytes charged as authorization data (AIP-20 gas rule).
   *
   * @return key length plus signature length
   */
  public int authorizationByteCount() {
    return publicKey.size() + signature.size();
  }

  /**
   * The sender address of AIP-20: {@code keccak256(0x50 || alg_id || public_key)[12:32]}.
   *
   * @return the derived sender
   */
  public Address senderAddress() {
    return deriveSender(algorithm, publicKey);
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
    return new AerePqAuthorization(algorithm, publicKey.copy(), signature.copy());
  }

  @Override
  public String toString() {
    return "AerePqAuthorization{"
        + algorithm
        + ", pk="
        + publicKey.size()
        + "B, sig="
        + signature.size()
        + "B}";
  }
}
