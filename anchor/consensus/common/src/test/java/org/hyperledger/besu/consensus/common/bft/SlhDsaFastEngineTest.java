/*
 * Copyright contributors to Aere Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in
 * compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is
 * distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing permissions and limitations under the
 * License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSAKeyGenerationParameters;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSAKeyPairGenerator;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSAParameters;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSAPrivateKeyParameters;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSAPublicKeyParameters;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSASigner;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.junit.jupiter.api.Test;

/**
 * D-337 (2026-09-04): the in-tree SLH-DSA engine (Bouncy Castle's algorithm on the JDK's SHA-NI
 * digest) must be the SAME signature scheme as the Bouncy Castle original, bit for bit. Otherwise a
 * faster signer is a different certificate, and the second client and the public verifier would
 * reject every anchor. Each direction is pinned: fast-signed verifies under the original, original-
 * signed verifies under the fast engine, deterministic signing gives identical bytes, and the fast
 * engine still rejects a tampered signature (the negative control of the verifier).
 */
class SlhDsaFastEngineTest {

  private static final org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters ORIGINAL =
      org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters.sha2_128s;

  private static AsymmetricCipherKeyPair fastKeyPair() {
    final SLHDSAKeyPairGenerator gen = new SLHDSAKeyPairGenerator();
    gen.init(new SLHDSAKeyGenerationParameters(SecureRandomProvider.createSecureRandom(), SLHDSAParameters.sha2_128s));
    return gen.generateKeyPair();
  }

  private static org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters originalPub(
      final AsymmetricCipherKeyPair kp) {
    return new org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters(
        ORIGINAL, ((SLHDSAPublicKeyParameters) kp.getPublic()).getEncoded());
  }

  private static org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters originalPriv(
      final AsymmetricCipherKeyPair kp) {
    return new org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters(
        ORIGINAL, ((SLHDSAPrivateKeyParameters) kp.getPrivate()).getEncoded());
  }

  @Test
  void aFastSignatureVerifiesUnderTheOriginalBouncyCastleEngine() {
    final AsymmetricCipherKeyPair kp = fastKeyPair();
    final byte[] msg = "AERE-PQ-ANCHOR-2 commit seal message".getBytes(StandardCharsets.UTF_8);
    final SLHDSASigner signer = new SLHDSASigner();
    signer.init(true, kp.getPrivate());
    final byte[] sig = signer.generateSignature(msg);
    assertThat(sig).hasSize(7856);

    final org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner original =
        new org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner();
    original.init(false, originalPub(kp));
    assertThat(original.verifySignature(msg, sig)).isTrue();

    // negative control of the ORIGINAL verifier on the fast signature: one bit off, rejected
    final byte[] bad = sig.clone();
    bad[1234] ^= 0x01;
    original.init(false, originalPub(kp));
    assertThat(original.verifySignature(msg, bad)).isFalse();
  }

  @Test
  void anOriginalSignatureVerifiesUnderTheFastEngineAndATamperedOneDoesNot() {
    final AsymmetricCipherKeyPair kp = fastKeyPair();
    final byte[] msg = new byte[32];
    msg[31] = 7;
    final org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner original =
        new org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner();
    original.init(true, originalPriv(kp));
    final byte[] sig = original.generateSignature(msg);

    final SLHDSASigner fast = new SLHDSASigner();
    fast.init(false, kp.getPublic());
    assertThat(fast.verifySignature(msg, sig)).isTrue();

    final byte[] bad = sig.clone();
    bad[100] ^= 0x01;
    fast.init(false, kp.getPublic());
    assertThat(fast.verifySignature(msg, bad)).isFalse();

    final byte[] otherMsg = msg.clone();
    otherMsg[0] ^= 0x01;
    fast.init(false, kp.getPublic());
    assertThat(fast.verifySignature(otherMsg, sig)).isFalse();
  }

  @Test
  void deterministicSigningGivesTheSameBytesAsTheOriginal() {
    // Without a SecureRandom both engines use the pk seed as opt_rand (FIPS 205 deterministic
    // variant), so the SAME key and message must give the SAME 7856 bytes. This is the strongest
    // statement that the hash swap changed nothing but the clock.
    final AsymmetricCipherKeyPair kp = fastKeyPair();
    final byte[] msg = "deterministic".getBytes(StandardCharsets.UTF_8);
    final SLHDSASigner fast = new SLHDSASigner();
    fast.init(true, kp.getPrivate());
    final org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner original =
        new org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner();
    original.init(true, originalPriv(kp));
    assertThat(Arrays.equals(fast.generateSignature(msg), original.generateSignature(msg)))
        .isTrue();
  }

  @Test
  void theSealSchemeItselfSignsThroughTheFastEngineAndTheOriginalAccepts() {
    final SlhDsaSealScheme scheme = new SlhDsaSealScheme();
    final SealScheme.GeneratedPair pair = scheme.generate(SecureRandomProvider.createSecureRandom());
    final byte[] msg = new byte[32];
    final byte[] sig = scheme.sign(pair.privateKey(), msg).orElseThrow();
    final org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner original =
        new org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner();
    original.init(
        false,
        new org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters(
            ORIGINAL, pair.publicRegistryForm()));
    assertThat(original.verifySignature(msg, sig)).isTrue();
    assertThat(scheme.verifyRaw(pair.publicRegistryForm(), msg, sig)).isTrue();
  }
}
