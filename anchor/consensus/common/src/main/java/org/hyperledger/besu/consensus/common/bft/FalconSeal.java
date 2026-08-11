/*
 * Copyright contributors to Besu / Aere Network.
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
package org.hyperledger.besu.consensus.common.bft;

import java.util.Objects;

import org.apache.tuweni.bytes.Bytes;

/**
 * A parallel post-quantum (Falcon-512) seal attached to a BFT block header, ALONGSIDE (never
 * replacing) the decisive ECDSA committed seals.
 *
 * <p>Because Falcon signatures are not public-key-recoverable, each seal carries an explicit {@code
 * validatorIndex} so a verifier can look up the signer's Falcon public key in the validator to
 * Falcon-pubkey registry. This is an additive, log-only attestation for the hybrid PQC demo; ECDSA
 * committed seals remain the liveness-critical seal that decides block acceptance.
 */
public class FalconSeal {
  private final int validatorIndex;
  private final Bytes signature;

  /**
   * Instantiates a new Falcon seal.
   *
   * @param validatorIndex the index of the signing validator in the Falcon registry
   * @param signature the Falcon-512 signature over the block commit hash
   */
  public FalconSeal(final int validatorIndex, final Bytes signature) {
    this.validatorIndex = validatorIndex;
    this.signature = signature;
  }

  /**
   * Gets the validator index.
   *
   * @return the validator index used to look up the Falcon public key
   */
  public int getValidatorIndex() {
    return validatorIndex;
  }

  /**
   * Gets the Falcon signature bytes.
   *
   * @return the Falcon-512 signature
   */
  public Bytes getSignature() {
    return signature;
  }

  @Override
  public boolean equals(final Object o) {
    if (this == o) {
      return true;
    }
    if (o == null || getClass() != o.getClass()) {
      return false;
    }
    final FalconSeal that = (FalconSeal) o;
    return validatorIndex == that.validatorIndex && Objects.equals(signature, that.signature);
  }

  @Override
  public int hashCode() {
    return Objects.hash(validatorIndex, signature);
  }

  @Override
  public String toString() {
    return "FalconSeal{validatorIndex="
        + validatorIndex
        + ", sigLen="
        + (signature == null ? 0 : signature.size())
        + '}';
  }
}
