/*
 * Copyright contributors to Besu / AERE Network.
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
package org.hyperledger.besu.consensus.common.bft.slhdsa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assumptions.assumeThat;

import java.nio.charset.StandardCharsets;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.junit.jupiter.api.Test;

/**
 * D-337 (2026-09-26): the parallel SLH-DSA signer must be the SAME signature as the Bouncy Castle
 * original, bit for bit, and must actually be the path taken. Otherwise the anchor certificate would
 * carry a different SLH-DSA seal than the second client and the public verifier expect, or the
 * speed-up would be claimed while the sequential code still ran. Pinned: deterministic signing over
 * several keys and message lengths equals the original; every signature ran exactly 1 + 2D tasks on
 * the pool; the kill switch falls back to the original code with the same bytes and no task; and a
 * randomised signature from the parallel path verifies under the original.
 */
class SlhDsaParallelSigningTest {

  private static final org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters ORIGINAL =
      org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters.sha2_128s;

  private static AsymmetricCipherKeyPair keyPair() {
    final SLHDSAKeyPairGenerator gen = new SLHDSAKeyPairGenerator();
    gen.init(
        new SLHDSAKeyGenerationParameters(
            SecureRandomProvider.createSecureRandom(), SLHDSAParameters.sha2_128s));
    return gen.generateKeyPair();
  }

  private static org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner original(
      final AsymmetricCipherKeyPair kp, final boolean forSigning) {
    final org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner s =
        new org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner();
    if (forSigning) {
      s.init(
          true,
          new org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters(
              ORIGINAL, ((SLHDSAPrivateKeyParameters) kp.getPrivate()).getEncoded()));
    } else {
      s.init(
          false,
          new org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters(
              ORIGINAL, ((SLHDSAPublicKeyParameters) kp.getPublic()).getEncoded()));
    }
    return s;
  }

  private static byte[] ours(final AsymmetricCipherKeyPair kp, final byte[] msg) {
    final SLHDSASigner s = new SLHDSASigner();
    s.init(true, kp.getPrivate());
    return s.generateSignature(msg);
  }

  @Test
  void parallelSignaturesAreBitIdenticalToTheOriginalAndTakeTheParallelPath() throws Exception {
    assumeThat(ParallelSigning.enabled()).as("needs more than one core").isTrue();
    final int perSignature = ParallelSigning.tasksPerSignature(SLHDSAParameters.sha2_128s);
    assertThat(perSignature).isEqualTo(15); // FORS + two halves of each of the 7 hypertree layers
    final byte[][] messages = {
      new byte[0],
      "a".getBytes(StandardCharsets.UTF_8),
      new byte[32],
      "anchor parent 20333167 on chain 2800, a longer message".getBytes(StandardCharsets.UTF_8)
    };
    int signatures = 0;
    for (int key = 0; key < 3; key++) {
      final AsymmetricCipherKeyPair kp = keyPair();
      for (final byte[] msg : messages) {
        final int before = ParallelSigning.tasksRun();
        final byte[] fast = ours(kp, msg);
        final int ran = ParallelSigning.tasksRun() - before;
        assertThat(ran).as("tasks run on the pool for one signature").isEqualTo(perSignature);
        assertThat(fast).hasSize(7856);
        assertThat(fast).isEqualTo(original(kp, true).generateSignature(msg));
        assertThat(original(kp, false).verifySignature(msg, fast)).isTrue();
        signatures++;
      }
    }
    assertThat(signatures).isEqualTo(12);
  }

  @Test
  void theKillSwitchRunsTheOriginalCodeWithTheSameBytes() throws Exception {
    final AsymmetricCipherKeyPair kp = keyPair();
    final byte[] msg = "kill switch".getBytes(StandardCharsets.UTF_8);
    final String before = System.getProperty(ParallelSigning.SWITCH_PROPERTY);
    System.setProperty(ParallelSigning.SWITCH_PROPERTY, "false");
    try {
      assertThat(ParallelSigning.enabled()).isFalse();
      final int tasksBefore = ParallelSigning.tasksRun();
      final byte[] sig = ours(kp, msg);
      assertThat(ParallelSigning.tasksRun()).as("no task on the pool").isEqualTo(tasksBefore);
      assertThat(sig).isEqualTo(original(kp, true).generateSignature(msg));
    } finally {
      if (before == null) {
        System.clearProperty(ParallelSigning.SWITCH_PROPERTY);
      } else {
        System.setProperty(ParallelSigning.SWITCH_PROPERTY, before);
      }
    }
  }

  @Test
  void aRandomisedParallelSignatureVerifiesUnderTheOriginalAndATamperedOneDoesNot()
      throws Exception {
    assumeThat(ParallelSigning.enabled()).as("needs more than one core").isTrue();
    final AsymmetricCipherKeyPair kp = keyPair();
    final byte[] msg = "randomised".getBytes(StandardCharsets.UTF_8);
    final SLHDSASigner s = new SLHDSASigner();
    s.init(true, new ParametersWithRandom(kp.getPrivate(), SecureRandomProvider.createSecureRandom()));
    final int before = ParallelSigning.tasksRun();
    final byte[] sig = s.generateSignature(msg);
    assertThat(ParallelSigning.tasksRun() - before).isEqualTo(15);
    assertThat(original(kp, false).verifySignature(msg, sig)).isTrue();
    final byte[] bad = sig.clone();
    bad[4000] ^= 0x01;
    assertThat(original(kp, false).verifySignature(msg, bad)).isFalse();
  }
}
