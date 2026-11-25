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
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0013-aere-pq-fleet-2m-upstream-fixes.patch.
 */
package org.hyperledger.besu.consensus.common.bft.payload;

import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.math.BigInteger;

import org.apache.tuweni.bytes.Bytes32;

/** Signatures a crafted BFT message can carry that decode but do not recover to an address. */
public final class NonRecoverableSignature {

  private NonRecoverableSignature() {}

  /**
   * A structurally valid signature (r and s in range, s in the lower half, so it decodes and passes
   * the high-S check) whose r is not the x-coordinate of a curve point, so public key recovery
   * fails whatever the signed hash. Found by probe so it holds for both the native and BouncyCastle
   * recovery backends.
   *
   * @return the signature
   */
  public static SECPSignature create() {
    final SignatureAlgorithm signatureAlgorithm = SignatureAlgorithmFactory.getInstance();
    final Bytes32 anyHash = Bytes32.repeat((byte) 0x11);
    for (long r = 1; r < 1000; r++) {
      final SECPSignature candidate =
          new SECPSignature(BigInteger.valueOf(r), BigInteger.ONE, (byte) 0);
      if (doesNotRecover(signatureAlgorithm, anyHash, candidate)) {
        return candidate;
      }
    }
    throw new IllegalStateException("expected a non-recoverable r within the probe range");
  }

  // AERE D-620 2vfg (2026-11-21, D-668): on our base (26.4.0) BOTH backends THROW for an r that is not on the curve (native "Could
  // not recover public key", BouncyCastle "Invalid point compression"), where upstream's return an empty Optional; a throw counts
  // as "does not recover" here.
  private static boolean doesNotRecover(
      final SignatureAlgorithm signatureAlgorithm, final Bytes32 hash, final SECPSignature candidate) {
    try {
      return signatureAlgorithm.recoverPublicKeyFromSignature(hash, candidate).isEmpty();
    } catch (final IllegalArgumentException e) {
      return true;
    }
  }

  /**
   * AERE (D-668): the signature that OUR BouncyCastle backend recovers to nothing (an empty Optional, hence the null author this
   * fix refuses): r = n - 1, s = 1, recovery id 2, so x = r + n >= p. On our native backend it throws instead.
   *
   * @return the signature
   */
  public static SECPSignature emptyOnBouncyCastle() {
    final BigInteger n =
        new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);
    return new SECPSignature(n.subtract(BigInteger.ONE), BigInteger.ONE, (byte) 2);
  }

  /**
   * Write a payload the way {@link SignedData#writeTo(RLPOutput)} does, but with a signature that
   * does not recover, as a peer would when swapping it into an otherwise genuine message.
   *
   * @param payload the payload
   * @param output the output
   */
  public static void writeSigned(final Payload payload, final RLPOutput output) {
    output.startList();
    payload.writeTo(output);
    output.writeBytes(create().encodedBytes());
    output.endList();
  }
}
