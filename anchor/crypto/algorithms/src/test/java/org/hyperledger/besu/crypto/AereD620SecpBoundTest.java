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
 */
package org.hyperledger.besu.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.math.BigInteger;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE D-620 (2026-11-11, GHSA-4h4f-925g-8h9p, upstream 009a9a4b6 / f768265d2): an EIP-7702 authorization signature with r or s in
 * [n, p) must recover NO key on either backend. Native libsecp256k1 rejects it in its compact parser; BouncyCastle bounded r only by the
 * field prime and recovered a usable key, so two nodes on different backends wrote different world state from the same transaction.
 * "None" here is an empty result OR an IllegalArgumentException: in this base the native path throws on an empty recovery and
 * CodeDelegation (ethereum/core, computeAuthority) catches it, so both mean "no authority" to the state transition.
 */
public class AereD620SecpBoundTest {

  private static final BigInteger N =
      new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);
  private static final BigInteger P =
      new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16);
  // the x coordinate of the generator: a valid curve point, so BouncyCastle would compute a key from it
  private static final BigInteger GX =
      new BigInteger("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16);
  private static final Bytes32 DATA_HASH =
      Bytes32.fromHexString("0x5cb4a1a2e0b9f7d3c8e6f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5");

  private SECP256K1 nativeImpl;
  private SECP256K1 bouncyCastleImpl;

  @BeforeEach
  void setUp() {
    nativeImpl = new SECP256K1();
    assumeTrue(nativeImpl.maybeEnableNative(), "native libsecp256k1 must load for the comparison");
    bouncyCastleImpl = new SECP256K1();
    bouncyCastleImpl.disableNative();
  }

  private static String outcome(final SECP256K1 impl, final BigInteger r, final BigInteger s) {
    final CodeDelegationSignature signature = CodeDelegationSignature.create(r, s, (byte) 0);
    try {
      final Optional<SECPPublicKey> key = impl.recoverPublicKeyFromSignature(DATA_HASH, signature);
      return key.map(k -> "key:" + k.getEncodedBytes()).orElse("none");
    } catch (final IllegalArgumentException e) {
      return "none";
    }
  }

  @Test
  void noBackendRecoversAKeyForRInTheBandAboveTheCurveOrder() {
    for (int i = 1; i <= 32; i++) {
      final BigInteger r = N.add(BigInteger.valueOf(i));
      assertThat(r).isLessThan(P);
      assertThat(outcome(nativeImpl, r, BigInteger.ONE)).as("native, r = n+%d", i).isEqualTo("none");
      assertThat(outcome(bouncyCastleImpl, r, BigInteger.ONE))
          .as("AERE-D620-4H4F: BouncyCastle recovered a key where native recovers none, r = n+%d", i)
          .isEqualTo("none");
    }
  }

  @Test
  void noBackendRecoversAKeyForSAtOrAboveTheCurveOrder() {
    for (int i = 0; i <= 32; i++) {
      final BigInteger s = N.add(BigInteger.valueOf(i));
      assertThat(outcome(nativeImpl, GX, s)).as("native, s = n+%d", i).isEqualTo("none");
      assertThat(outcome(bouncyCastleImpl, GX, s))
          .as("AERE-D620-4H4F: BouncyCastle recovered a key where native recovers none, s = n+%d", i)
          .isEqualTo("none");
    }
  }

  @Test
  void zeroComponentsRecoverNoKeyOnEitherBackend() {
    assertThat(outcome(bouncyCastleImpl, BigInteger.ZERO, BigInteger.ONE)).isEqualTo("none");
    assertThat(outcome(bouncyCastleImpl, GX, BigInteger.ZERO)).isEqualTo("none");
    assertThat(outcome(nativeImpl, BigInteger.ZERO, BigInteger.ONE)).isEqualTo("none");
    assertThat(outcome(nativeImpl, GX, BigInteger.ZERO)).isEqualTo("none");
  }

  @Test
  void aGenuineSignatureStillRecoversTheSameKeyOnBothBackends() {
    final KeyPair keyPair = bouncyCastleImpl.generateKeyPair();
    final SECPSignature signature = bouncyCastleImpl.sign(DATA_HASH, keyPair);
    final Optional<SECPPublicKey> fromNative = nativeImpl.recoverPublicKeyFromSignature(DATA_HASH, signature);
    final Optional<SECPPublicKey> fromBouncyCastle =
        bouncyCastleImpl.recoverPublicKeyFromSignature(DATA_HASH, signature);
    assertThat(fromNative).as("AERE-D620-4H4F: control, native recovers the signer").contains(keyPair.getPublicKey());
    assertThat(fromBouncyCastle).as("AERE-D620-4H4F: control, both backends agree").isEqualTo(fromNative);
  }
}
