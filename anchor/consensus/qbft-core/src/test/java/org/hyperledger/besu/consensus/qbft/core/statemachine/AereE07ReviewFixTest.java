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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;

import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), package E07, the fixes of its review (written 2026-11-08; AIP-22 draft 33, 10.2, 10.3 (2), 10.12 (5)).
 *
 * <ul>
 *   <li>finding MIC 2: {@link AerePqEcdsaFree#active} with H_e UNSET at height 2^63-1 (NEVER is {@code Long.MAX_VALUE}, and the
 *       old form {@code h >= ecdsaFreeBlock} was true there): a message of today's form at that height and at 2^63-2 decodes
 *       exactly as today (same author, same bytes); the positive control of the probe is the same message refused with H_e
 *       armed below it;
 *   <li>finding MIC 3 (10.3 (2), last point, and 10.12 (5)): the wire seal is the whole authorship of a commit from H_e, so the
 *       production Falcon-512 verifier ({@code SealSchemes.FALCON_512.verifyRaw}, the one FalconSealSupport.verifyWithKey and
 *       AerePqFinality call) is MEASURED on a valid wire seal plus one trailing byte, and on two non-canonical compressed forms
 *       that differ from the valid seal in ONE bit (a padding bit after the last coefficient set to 1; the sign bit of a zero
 *       coefficient set to 1, "minus zero"); each variant is asked of the verifier itself and through Commit.decode, and the
 *       unmodified seal is the positive control of both.
 * </ul>
 */
public class AereE07ReviewFixTest {

  private static final long H_E = 40L;
  private static final long H = 41L;
  private static final int COMMIT = 0x14;
  private static final int FALCON_HEADER = 41;
  private static final int FALCON_N = 512;

  private AereD412Fixture fx;

  @BeforeEach
  public void setUp() {
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    AerePqEcdsaFree.install(H_E);
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> false);
  }

  @AfterEach
  public void tearDown() {
    AerePqEcdsaFree.uninstall();
    PqCommitEnforcement.useGrammarExtrasForTesting(null);
    AereD412Fixture.uninstallAll();
  }

  // ------------------------------------------------------------------------------------------ MIC 2: active() at NEVER

  @Test
  public void withHeUnsetTheLastHeightsDecodeAsToday() {
    AereD412Fixture.uninstallAll();
    AerePqEcdsaFree.uninstall();
    assertThat(AerePqEcdsaFree.active(Long.MAX_VALUE)).as("H_e unset: never, at 2^63-1 too").isFalse();
    assertThat(AerePqEcdsaFree.active(Long.MAX_VALUE - 1)).isFalse();
    assertThat(AereEnvelopeClass.computedAt(Long.MAX_VALUE)).as("E04: the class is computed where stage E is not active").isTrue();
    final SignatureAlgorithm alg = SignatureAlgorithmFactory.getInstance();
    final KeyPair kp = alg.generateKeyPair();
    final Address me = Util.publicKeyToAddress(kp.getPublicKey());
    for (final long h : new long[] {Long.MAX_VALUE, Long.MAX_VALUE - 1}) {
      // the author TODAY (-2i, measured by the review with RevMax): the ECDSA signer, except at 2^63-1, where H_fin's own NEVER
      // sentinel (AerePqFinality.active, stage 4, the same family, not changed by E07 and named in its report) takes the
      // finality path and a message without a post-quantum seal has no author; the probe asks for exactly today's author
      final Address todays = AerePqFinality.active(h) ? AerePqFinality.NO_AUTHOR : me;
      final Bytes commit = todaysCommit(alg, kp, h);
      final Commit c = Commit.decode(commit);
      assertThat(c.getAuthor()).as("commit at %s", h).isEqualTo(todays);
      assertThat(c.getSignedPayload().aereStageE()).isFalse();
      assertThat(c.encode()).isEqualTo(commit);
      final Bytes prepare = todaysPrepare(alg, kp, h);
      final Prepare p = Prepare.decode(prepare);
      assertThat(p.getAuthor()).as("prepare at %s", h).isEqualTo(todays);
      assertThat(p.getSignedPayload().aereStageE()).isFalse();
      assertThat(p.encode()).isEqualTo(prepare);
    }
    assertThat(AerePqFinality.active(Long.MAX_VALUE - 1)).as("control: below 2^63-1 the ECDSA author is asked for").isFalse();
    // positive control of the probe: with H_e armed below it, the same message at 2^63-1 takes the stage-E decoding
    AerePqEcdsaFree.install(H_E);
    final Bytes atMax = todaysCommit(alg, kp, Long.MAX_VALUE);
    assertThatThrownBy(() -> Commit.decode(atMax))
        .isInstanceOf(AereWireSeal.Refused.class)
        .hasMessageContaining(AereWireSeal.CODE_GRAMMAR)
        .hasMessageContaining("is not 65 zero bytes");
  }

  // ------------------------------------------------------------------------------------------ MIC 3: the canonical wire seal

  @Test
  public void aValidWireSealWithOneTrailingByteDoesNotVerify() {
    final Signed s = signedCommit(0, w -> true);
    assertThat(verifies(s, s.seal())).as("control: the valid wire seal verifies").isTrue();
    assertThat(Commit.decode(s.wire(s.seal())).getAuthor()).isEqualTo(fx.address(0));
    for (final int b : new int[] {0x00, 0x01, 0xff}) {
      final Bytes tail = Bytes.concatenate(s.seal(), Bytes.of(b));
      assertThat(verifies(s, tail)).as("the verifier on the seal plus 0x%02x", b).isFalse();
      refusedNonCanonical(s.wire(tail));
    }
  }

  @Test
  public void aNonCanonicalCompressedWireSealDoesNotVerify() {
    // a padding bit after the last coefficient set to 1 (needs a seal whose last byte has padding)
    final Signed p = signedCommit(0, sig -> paddingBits(sig) > 0);
    assertThat(verifies(p, p.seal())).as("control: the valid wire seal verifies").isTrue();
    final Bytes padded = flipBit(p.seal(), (p.seal().size() - FALCON_HEADER) * 8 - 1);
    assertThat(padded.size()).isEqualTo(p.seal().size());
    assertThat(verifies(p, padded)).as("the verifier on a set padding bit").isFalse();
    refusedNonCanonical(p.wire(padded));
    // "minus zero": the sign bit of a zero coefficient set to 1 (needs a seal with a zero coefficient)
    final Signed z = signedCommit(1, sig -> zeroSignBit(sig) >= 0);
    assertThat(verifies(z, z.seal())).as("control: the valid wire seal verifies").isTrue();
    final Bytes minusZero = flipBit(z.seal(), zeroSignBit(z.seal()));
    assertThat(coefficients(minusZero)).as("control of the test's decoder: the flip is still a full encoding").isNotNull();
    assertThat(verifies(z, minusZero)).as("the verifier on a minus zero").isFalse();
    refusedNonCanonical(z.wire(minusZero));
  }

  // ------------------------------------------------------------------------------------------ the emitter of the proofs

  /** A commit at H with an empty slot, its WIRE-1, and the wire seal of {@code signer} chosen until it meets {@code want}. */
  private record Signed(int row, Bytes outer, Bytes32 w, Bytes seal) {
    Bytes wire(final Bytes slot) {
      return AereWireSeal.withSlot(COMMIT, outer, slot);
    }
  }

  private Signed signedCommit(final int signer, final Predicate<Bytes> want) {
    final Commit today = fx.honest(signer, new TBlock(H, Hash.ZERO, Bytes.of(1), 0), 1);
    final Bytes payload =
        new CommitPayload(today.getRoundIdentifier(), today.getDigest(), CommitPayload.ZERO_COMMIT_SEAL, today.getFalconSeal(), List.of())
            .encoded();
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(payload);
    o.writeBytes(Bytes.EMPTY);
    o.endList();
    final Bytes outer = o.encoded();
    final Bytes32 w = AereWireSeal.wire1(AereD412Fixture.CHAIN, COMMIT, AereWireSeal.e(COMMIT, outer));
    // Falcon-512 is randomized: a fresh seal each time, until one has the property the variant needs
    for (int i = 0; i < 200; i++) {
      final Bytes seal = fx.falconSeal(signer, signer, w).getSignature();
      assertThat(coefficients(seal)).as("control of the test's decoder on a valid seal").isNotNull();
      if (want.test(seal)) {
        return new Signed(signer, outer, w, seal);
      }
    }
    throw new AssertionError("no seal with the needed property in 200 signatures");
  }

  /** The production Falcon-512 verifier (the one FalconSealSupport.verifyWithKey calls), on the row's v3 key. */
  private static boolean verifies(final Signed s, final Bytes seal) {
    final Optional<byte[]> key = AerePqIdentity.v3KeyAt(H, s.row(), "falcon-512");
    assertThat(key).as("control: the row's key is in the v3 epoch").isPresent();
    return SealSchemes.FALCON_512.verifyRaw(key.get(), s.w().toArrayUnsafe(), seal.toArrayUnsafe());
  }

  private static void refusedNonCanonical(final Bytes wire) {
    assertThatThrownBy(() -> Commit.decode(wire))
        .isInstanceOf(AereWireSeal.Refused.class)
        .hasMessageContaining(AereWireSeal.CODE_WIRE)
        .hasMessageContaining("the wire seal of a commit at height " + H + " does not verify");
  }

  /** The 512 coefficients of a Falcon-512 compressed signature (header, 40-byte nonce, then the bits), or null if not one. */
  private static int[] coefficients(final Bytes sig) {
    final int bits = (sig.size() - FALCON_HEADER) * 8;
    if (sig.size() <= FALCON_HEADER || (sig.get(0) & 0xff) != 0x39) {
      return null;
    }
    final int[] x = new int[FALCON_N];
    int pos = 0;
    for (int u = 0; u < FALCON_N; u++) {
      if (pos + 8 > bits) {
        return null;
      }
      final int s = bit(sig, pos);
      int m = 0;
      for (int k = 1; k <= 7; k++) {
        m = (m << 1) | bit(sig, pos + k);
      }
      pos += 8;
      while (true) {
        if (pos >= bits) {
          return null;
        }
        final int b = bit(sig, pos);
        pos++;
        if (b == 1) {
          break;
        }
        m += 128;
      }
      x[u] = s == 1 ? -m : m;
    }
    return bits - pos < 8 ? x : null;
  }

  /** How many padding bits follow the last coefficient. */
  private static int paddingBits(final Bytes sig) {
    final int bits = (sig.size() - FALCON_HEADER) * 8;
    int pos = 0;
    for (int u = 0; u < FALCON_N; u++) {
      pos += 8;
      int high = 0;
      while (bit(sig, pos) == 0) {
        high++;
        pos++;
      }
      pos++;
      assertThat(high).as("control: a Falcon-512 coefficient is below 2048").isLessThan(16);
    }
    return bits - pos;
  }

  /** The absolute bit position (over the compressed part) of the sign bit of the first zero coefficient, or -1. */
  private static int zeroSignBit(final Bytes sig) {
    int pos = 0;
    for (int u = 0; u < FALCON_N; u++) {
      final int signPos = pos;
      int m = 0;
      for (int k = 1; k <= 7; k++) {
        m = (m << 1) | bit(sig, pos + k);
      }
      pos += 8;
      while (bit(sig, pos) == 0) {
        m += 128;
        pos++;
      }
      pos++;
      if (m == 0 && bit(sig, signPos) == 0) {
        return signPos;
      }
    }
    return -1;
  }

  private static int bit(final Bytes sig, final int pos) {
    return ((sig.get(FALCON_HEADER + (pos >> 3)) & 0xff) >> (7 - (pos & 7))) & 1;
  }

  private static Bytes flipBit(final Bytes sig, final int pos) {
    final byte[] b = sig.toArray();
    final int i = FALCON_HEADER + (pos >> 3);
    b[i] = (byte) (b[i] ^ (1 << (7 - (pos & 7))));
    return Bytes.wrap(b);
  }

  private static Bytes todaysCommit(final SignatureAlgorithm alg, final KeyPair kp, final long h) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, 0);
    final Hash digest = Hash.hash(Bytes.of(1, 2, 3));
    final SECPSignature seal = alg.sign(Bytes32.wrap(digest.getBytes().toArrayUnsafe()), kp);
    final CommitPayload p = new CommitPayload(r, digest, seal);
    return new Commit(SignedData.create(p, alg.sign(Bytes32.wrap(p.hashForSignature().getBytes().toArrayUnsafe()), kp))).encode();
  }

  private static Bytes todaysPrepare(final SignatureAlgorithm alg, final KeyPair kp, final long h) {
    final PreparePayload p = new PreparePayload(new ConsensusRoundIdentifier(h, 0), Hash.hash(Bytes.of(1, 2, 3)));
    return new Prepare(SignedData.create(p, alg.sign(Bytes32.wrap(p.hashForSignature().getBytes().toArrayUnsafe()), kp))).encode();
  }
}
