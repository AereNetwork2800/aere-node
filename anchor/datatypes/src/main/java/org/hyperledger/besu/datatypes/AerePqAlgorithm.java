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

import java.util.Optional;

/**
 * The post-quantum signature algorithms a type-0x50 transaction (AIP-20) may be authorized with.
 *
 * <p>The identifier, the exact key and signature lengths and the verification gas are the table of
 * AIP-20. Only the three FIPS 204 ML-DSA parameter sets are valid in v1; the reserved identifiers
 * (SLH-DSA 0x10, Falcon-512 0x20, hybrid flag 0x80) are deliberately absent so that a transaction
 * naming them is invalid, not silently accepted.
 */
public enum AerePqAlgorithm {
  /** ML-DSA-44, FIPS 204, NIST category 2. */
  ML_DSA_44(0x01, 1312, 2420, 55_000L),
  /** ML-DSA-65, FIPS 204, NIST category 3, the recommended default. */
  ML_DSA_65(0x02, 1952, 3309, 75_000L),
  /** ML-DSA-87, FIPS 204, NIST category 5. */
  ML_DSA_87(0x03, 2592, 4627, 100_000L);

  private final int id;
  private final int publicKeyLength;
  private final int signatureLength;
  private final long verifyGas;

  AerePqAlgorithm(
      final int id, final int publicKeyLength, final int signatureLength, final long verifyGas) {
    this.id = id;
    this.publicKeyLength = publicKeyLength;
    this.signatureLength = signatureLength;
    this.verifyGas = verifyGas;
  }

  /**
   * Looks an algorithm up by its AIP-20 identifier.
   *
   * @param id the identifier as carried in the transaction
   * @return the algorithm, or empty for any identifier this implementation does not accept
   */
  public static Optional<AerePqAlgorithm> byId(final int id) {
    for (final AerePqAlgorithm a : values()) {
      if (a.id == id) {
        return Optional.of(a);
      }
    }
    return Optional.empty();
  }

  /**
   * The AIP-20 identifier.
   *
   * @return the identifier byte value
   */
  public int id() {
    return id;
  }

  /**
   * The exact public key length in bytes.
   *
   * @return the length
   */
  public int publicKeyLength() {
    return publicKeyLength;
  }

  /**
   * The exact signature length in bytes.
   *
   * @return the length
   */
  public int signatureLength() {
    return signatureLength;
  }

  /**
   * The gas charged for one signature verification (AIP-20 table, Draft values).
   *
   * @return the gas
   */
  public long verifyGas() {
    return verifyGas;
  }
}
