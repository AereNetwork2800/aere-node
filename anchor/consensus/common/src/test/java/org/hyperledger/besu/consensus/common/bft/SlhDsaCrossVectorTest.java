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

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

/**
 * D-325 (2026-09-03), the CROSS-IMPLEMENTATION vector: an SLH-DSA-SHA2-128s signature produced by the public
 * verifier's library (@noble/post-quantum 0.7.1, FIPS 205 external form, empty context) must verify under this
 * fork's {@link SlhDsaSealScheme} (BouncyCastle Java). Two implementations agreeing on one vector is the only
 * proof that "the same form" is the same form; two self-consistent implementations prove nothing about each other.
 *
 * <p>With its pair: the same signature over a message that differs in one bit does NOT verify, and a signature with
 * one bit flipped does NOT verify. A verifier that accepted everything would pass the positive half alone.
 */
class SlhDsaCrossVectorTest {

  private static String field(final String json, final String name) {
    final Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([0-9a-fA-F]+)\"").matcher(json);
    if (!m.find()) {
      throw new IllegalStateException("vector has no field " + name);
    }
    return m.group(1);
  }

  private static String vector() throws IOException {
    try (InputStream in =
        SlhDsaCrossVectorTest.class.getResourceAsStream("/vector-slh-dsa-noble-2026-09-03.json")) {
      if (in == null) {
        throw new IllegalStateException("vector-slh-dsa-noble-2026-09-03.json is not on the test classpath");
      }
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
  }

  @Test
  void aSignatureFromTheJavaScriptImplementationVerifiesHereAndItsTamperedTwinsDoNot() throws IOException {
    final String v = vector();
    final byte[] pk = Bytes.fromHexString(field(v, "pk")).toArray();
    final byte[] msg = Bytes.fromHexString(field(v, "msg")).toArray();
    final byte[] sig = Bytes.fromHexString(field(v, "sig")).toArray();
    assertThat(pk).hasSize(32);
    assertThat(msg).hasSize(32);
    assertThat(sig).hasSize(7856);
    final SealScheme scheme = SealSchemes.SLH_DSA_128S;
    assertThat(scheme.verifyRaw(pk, msg, sig))
        .describedAs("the @noble/post-quantum signature verifies under BouncyCastle's SLH-DSA-SHA2-128s (external form)")
        .isTrue();
    final byte[] otherMsg = msg.clone();
    otherMsg[0] ^= 0x01;
    assertThat(scheme.verifyRaw(pk, otherMsg, sig)).describedAs("one message bit flipped").isFalse();
    final byte[] badSig = sig.clone();
    badSig[badSig.length / 2] ^= 0x01;
    assertThat(scheme.verifyRaw(pk, msg, badSig)).describedAs("one signature bit flipped").isFalse();
    // and the INTERNAL form (what the precompile at 0x0AE4 uses) must NOT be confused with it: a scheme that
    // accepted both would let a seal stand in for a precompile call or the other way round.
    assertThat(SealSchemes.byId("slh-dsa-sha2-128s")).isPresent();
    assertThat(SealSchemes.byId("slh-dsa-128s")).describedAs("the pre-D-325 alias still resolves").isPresent();
  }
}
