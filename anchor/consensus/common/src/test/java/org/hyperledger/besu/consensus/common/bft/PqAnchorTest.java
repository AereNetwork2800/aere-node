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
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

/** Vectors and invariants for the V2 certificate anchor pre-images. */
public class PqAnchorTest {

  private static final long CHAIN_ID = 2800L;
  private static final Bytes32 PARENT_HASH =
      Bytes32.fromHexString("0x1111111111111111111111111111111111111111111111111111111111111111");
  private static final Bytes32 OTHER_HASH =
      Bytes32.fromHexString("0x2222222222222222222222222222222222222222222222222222222222222222");

  /**
   * A deterministic stand-in for a Falcon-512 signature. Real ones measure 648 to 660 bytes; the
   * anchor pre-image treats them as opaque length-prefixed byte strings, so the exact length only
   * has to be representative.
   */
  static Bytes signatureFor(final int index, final int variant) {
    final byte[] bytes = new byte[655];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) ((i * 31 + index * 7 + variant * 101) & 0xFF);
    }
    return Bytes.wrap(bytes);
  }

  static FalconSeal seal(final int index) {
    return new FalconSeal(index, signatureFor(index, 0));
  }

  @Test
  public void domainLabelsAreExactlySixteenAsciiBytes() {
    assertThat(PqAnchor.ANCHOR_DOMAIN.getBytes(StandardCharsets.US_ASCII)).hasSize(16);
    assertThat(PqAnchor.COMMIT_DOMAIN.getBytes(StandardCharsets.US_ASCII)).hasSize(16);
    assertThat(PqAnchor.ANCHOR_DOMAIN_BYTES.size()).isEqualTo(16);
    assertThat(PqAnchor.COMMIT_DOMAIN_BYTES.size()).isEqualTo(16);
    assertThat(PqAnchor.ANCHOR_DOMAIN).isNotEqualTo(PqAnchor.COMMIT_DOMAIN);
  }

  @Test
  public void anchorDigestIsThirtyTwoBytesAndDeterministic() {
    final List<FalconSeal> certificate = Arrays.asList(seal(0), seal(1), seal(2));
    final Bytes32 first = PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, certificate);
    final Bytes32 second = PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, certificate);
    assertThat(first.size()).isEqualTo(32);
    assertThat(first).isEqualTo(second);
  }

  @Test
  public void anchorDigestChangesWithEveryFieldOfItsPreImage() {
    final List<FalconSeal> certificate = Arrays.asList(seal(0), seal(1), seal(2));
    final Bytes32 base = PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, certificate);

    // chainId: this is what stops a certificate produced on the 442807 proving chain, which runs the
    // same binaries and may run the same Falcon keys, from being material here.
    assertThat(PqAnchor.anchorDigest(442807L, 10L, PARENT_HASH, certificate)).isNotEqualTo(base);
    // parent height and parent hash: replay at another height or on another branch.
    assertThat(PqAnchor.anchorDigest(CHAIN_ID, 11L, PARENT_HASH, certificate)).isNotEqualTo(base);
    assertThat(PqAnchor.anchorDigest(CHAIN_ID, 10L, OTHER_HASH, certificate)).isNotEqualTo(base);
  }

  @Test
  public void anchorDigestDetectsAStrippedCertificate() {
    // Attack A1: remove element 6 entirely. The canonical round-trip gate cannot see this, because
    // truncated bytes re-encode to themselves. The digest can.
    final List<FalconSeal> certificate = Arrays.asList(seal(0), seal(1), seal(2));
    assertThat(PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, Collections.emptyList()))
        .isNotEqualTo(PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, certificate));
  }

  @Test
  public void anchorDigestDetectsAnEquallyValidDifferentSubset() {
    // Attack A2: swap quorum subset {0,1,2,3} for {0,1,2,4}, both authentic over the same parent.
    // The block hash does not change, because the certificate is outside its pre-image. D does.
    final List<FalconSeal> subsetA = Arrays.asList(seal(0), seal(1), seal(2), seal(3));
    final List<FalconSeal> subsetB = Arrays.asList(seal(0), seal(1), seal(2), seal(4));
    assertThat(PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, subsetA))
        .isNotEqualTo(PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, subsetB));
  }

  @Test
  public void anchorDigestDetectsAReorderedCertificate() {
    // Attack A3, first of the two independent refusals. The second is the strictly increasing index
    // requirement, which both rules apply.
    final List<FalconSeal> ordered = Arrays.asList(seal(0), seal(1));
    final List<FalconSeal> reordered = Arrays.asList(seal(1), seal(0));
    assertThat(PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, ordered))
        .isNotEqualTo(PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, reordered));
  }

  @Test
  public void anchorDigestDetectsAChangedSignatureUnderTheSameIndex() {
    final List<FalconSeal> original = List.of(new FalconSeal(3, signatureFor(3, 0)));
    final List<FalconSeal> substituted = List.of(new FalconSeal(3, signatureFor(3, 1)));
    assertThat(PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, original))
        .isNotEqualTo(PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, substituted));
  }

  @Test
  public void emptyCertificateHasAWellDefinedDigest() {
    // This is the block-H case: the parent predates the scheme, K(H) is 0, so C is legitimately
    // empty and D is the digest over the empty list. "Explicitly empty" and "absent" are the same
    // object because of the codec's canonical round-trip gate.
    final Bytes32 digest = PqAnchor.anchorDigest(CHAIN_ID, 0L, PARENT_HASH, Collections.emptyList());
    assertThat(digest.size()).isEqualTo(32);
    assertThat(digest)
        .isEqualTo(PqAnchor.anchorDigest(CHAIN_ID, 0L, PARENT_HASH, Collections.emptyList()));
    assertThat(PqAnchor.encodeCertificate(Collections.emptyList()))
        .isEqualTo(Bytes.fromHexString("0xc0"));
  }

  @Test
  public void commitMessageIsThirtyTwoBytesAndBoundToItsFields() {
    final Bytes32 base = PqAnchor.commitMessage(CHAIN_ID, 10L, PARENT_HASH);
    assertThat(base.size()).isEqualTo(32);
    assertThat(PqAnchor.commitMessage(CHAIN_ID, 10L, PARENT_HASH)).isEqualTo(base);
    assertThat(PqAnchor.commitMessage(442807L, 10L, PARENT_HASH)).isNotEqualTo(base);
    assertThat(PqAnchor.commitMessage(CHAIN_ID, 11L, PARENT_HASH)).isNotEqualTo(base);
    assertThat(PqAnchor.commitMessage(CHAIN_ID, 10L, OTHER_HASH)).isNotEqualTo(base);
  }

  @Test
  public void anchorAndCommitPreImagesAreDomainSeparated() {
    // Attack A7: a Falcon signature made for another subsystem must not be reinterpretable as a
    // consensus seal, and an anchor pre-image must not collide with a commit pre-image.
    assertThat(PqAnchor.commitMessage(CHAIN_ID, 10L, PARENT_HASH))
        .isNotEqualTo(PqAnchor.anchorDigest(CHAIN_ID, 10L, PARENT_HASH, Collections.emptyList()));
  }

  @Test
  public void strictlyIncreasingIndicesAreRequired() {
    assertThat(PqAnchor.hasStrictlyIncreasingIndices(Collections.emptyList())).isTrue();
    assertThat(PqAnchor.hasStrictlyIncreasingIndices(List.of(seal(0)))).isTrue();
    assertThat(PqAnchor.hasStrictlyIncreasingIndices(Arrays.asList(seal(0), seal(1), seal(4))))
        .isTrue();
    // Attack A3: reordering.
    assertThat(PqAnchor.hasStrictlyIncreasingIndices(Arrays.asList(seal(1), seal(0)))).isFalse();
    // Attack A4: the same index twice to inflate k. Unrepresentable, not filtered afterwards.
    assertThat(PqAnchor.hasStrictlyIncreasingIndices(Arrays.asList(seal(2), seal(2)))).isFalse();
    assertThat(
            PqAnchor.hasStrictlyIncreasingIndices(
                Arrays.asList(new FalconSeal(2, signatureFor(2, 0)), new FalconSeal(2, signatureFor(2, 1)))))
        .isFalse();
    assertThat(PqAnchor.hasStrictlyIncreasingIndices(List.of(new FalconSeal(-1, Bytes.of(1)))))
        .isFalse();
    assertThat(PqAnchor.hasStrictlyIncreasingIndices(List.of(new FalconSeal(1, null)))).isFalse();
  }

  @Test
  public void historicalUnorderedWindowIsAcceptedAndOnlyThere() {
    // The 36 canonical headers written unsorted during the 2026-08-10 interruption. Two real index
    // sequences, decoded off the public endpoint on 2026-08-11: block 13,267,824 lists 2, 6, 1 and
    // block 13,268,944 lists 5, 6, 1, 0.
    final List<FalconSeal> real1 = Arrays.asList(seal(2), seal(6), seal(1));
    final List<FalconSeal> real2 = Arrays.asList(seal(5), seal(6), seal(1), seal(0));

    // Inside the window: accepted, at both edges and in the middle.
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, real1, PqAnchor.UNORDERED_WINDOW_FIRST)).isTrue();
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, real2, PqAnchor.UNORDERED_WINDOW_LAST)).isTrue();
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, real1, PqAnchor.UNORDERED_WINDOW_FIRST + 32L)).isTrue();

    // NEGATIVE CONTROL, and it is the whole point: one block on either side of the window and the
    // very same certificate is rejected. If these two ever pass, the exception has stopped being an
    // exception and has become the rule.
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, real1, PqAnchor.UNORDERED_WINDOW_FIRST - 1L)).isFalse();
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, real1, PqAnchor.UNORDERED_WINDOW_LAST + 1L)).isFalse();
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, real2, 1L)).isFalse();
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, real2, Long.MAX_VALUE)).isFalse();
  }

  @Test
  public void historicalWindowDoesNotRelaxDistinctness() {
    // Attack A4 inside the window: repeating one seal to inflate k. Sortedness is relaxed there,
    // distinctness is NOT, at any height. A certificate that repeats an index is still
    // unrepresentable, which is the only part of the ordering rule that an attacker cares about.
    final List<FalconSeal> repetat =
        Arrays.asList(new FalconSeal(2, signatureFor(2, 0)), new FalconSeal(2, signatureFor(2, 1)));
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, repetat, PqAnchor.UNORDERED_WINDOW_FIRST)).isFalse();
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, repetat, PqAnchor.UNORDERED_WINDOW_LAST)).isFalse();

    // Negative indices and null signatures stay rejected inside the window too.
    assertThat(
            PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, 
                List.of(new FalconSeal(-1, Bytes.of(1))), PqAnchor.UNORDERED_WINDOW_FIRST))
        .isFalse();
    assertThat(
            PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, 
                List.of(new FalconSeal(1, null)), PqAnchor.UNORDERED_WINDOW_FIRST))
        .isFalse();

    // And a sorted certificate is accepted everywhere, window or not: the exception only ever adds.
    final List<FalconSeal> sortat = Arrays.asList(seal(0), seal(3), seal(6));
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, sortat, 1L)).isTrue();
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, sortat, PqAnchor.UNORDERED_WINDOW_FIRST)).isTrue();
    assertThat(PqAnchor.hasAcceptableIndices(PqAnchorLapse.CHAIN_ID, sortat, Long.MAX_VALUE)).isTrue();
  }

  @Test
  public void historicalWindowIsClosedAndAnchorAligned() {
    // The window cannot grow: it is bounded above by a measured constant. And both bounds must sit on
    // the 32-block anchor spacing, because only anchor heights carry certificates. A window whose
    // bounds are off the spacing would be evidence that the measurement, not the chain, was wrong.
    assertThat(PqAnchor.UNORDERED_WINDOW_LAST).isGreaterThan(PqAnchor.UNORDERED_WINDOW_FIRST);
    assertThat((PqAnchor.UNORDERED_WINDOW_LAST - PqAnchor.UNORDERED_WINDOW_FIRST) % 32L).isZero();
    // 36 anchor headers, measured contiguous on 2026-08-11.
    assertThat((PqAnchor.UNORDERED_WINDOW_LAST - PqAnchor.UNORDERED_WINDOW_FIRST) / 32L + 1L)
        .isEqualTo(36L);
  }

  @Test
  public void sortedByIndexOrdersAscending() {
    final List<FalconSeal> sorted = PqAnchor.sortedByIndex(Arrays.asList(seal(5), seal(1), seal(3)));
    assertThat(sorted.stream().map(FalconSeal::getValidatorIndex)).containsExactly(1, 3, 5);
    assertThat(PqAnchor.hasStrictlyIncreasingIndices(sorted)).isTrue();
  }

  @Test
  public void malformedPreImageInputsAreRefusedRatherThanHashed() {
    assertThatThrownBy(
            () -> PqAnchor.anchorDigest(CHAIN_ID, -1L, PARENT_HASH, Collections.emptyList()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () -> PqAnchor.anchorDigest(CHAIN_ID, 1L, Bytes.of(1, 2, 3), Collections.emptyList()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqAnchor.commitMessage(CHAIN_ID, 1L, Bytes.of(1, 2, 3)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  // -----------------------------------------------------------------------------------------
  // GOLDEN VECTORS. Added 2026-08-02 after a planted defect proved they were missing.
  //
  // Every other assertion in this class is RELATIONAL: it says D(x) differs from D(y). A planted
  // one-byte corruption applied uniformly to the output of anchorDigest ("plantedD[0] ^= 1")
  // therefore left all 378 tests of consensus:common and consensus:qbft GREEN, because every
  // relation it was asked about survived the shift. That is precisely the defect class the whole
  // scheme exists to remove: two builds that disagree on D do not disagree on any relation, they
  // disagree on the VALUE, and until this file pinned the value nothing could see it. It also gives
  // the second client a vector to implement against instead of prose.
  //
  // If one of these three fails, the wire format of the anchor pre-image has changed and that is a
  // consensus fork. It is never correct to update the constant to match the code; the code has to
  // be brought back to the constant, or a new activation height has to be agreed.
  // -----------------------------------------------------------------------------------------

  private static final Bytes32 GOLDEN_D_EMPTY =
      Bytes32.fromHexString("0xbe4e758707704f9a64b2bfd9d67c3072dc5a94ce586006c98301a017cb874935");
  private static final Bytes32 GOLDEN_D_CERT =
      Bytes32.fromHexString("0x3d1599ba09480b2938b5d3488f943c04db4ad5a74e3ccdc588aa9ee182205f63");
  private static final Bytes32 GOLDEN_M =
      Bytes32.fromHexString("0x1255862357253d98bff5c483601c8cd4a5145027a383b8944be086aa0619a746");

  private static List<FalconSeal> goldenCertificate() {
    // Three seals, non-contiguous indices, and three DIFFERENT signature lengths inside the
    // measured Falcon-512 range 648..660, so the vector also pins the length prefixes.
    return List.of(
        new FalconSeal(0, Bytes.repeat((byte) 0xa0, 655)),
        new FalconSeal(2, Bytes.repeat((byte) 0xa2, 648)),
        new FalconSeal(5, Bytes.repeat((byte) 0xa5, 660)));
  }

  @Test
  public void anchorDigestMatchesItsGoldenVectorOverAnEmptyCertificate() {
    assertThat(PqAnchor.anchorDigest(CHAIN_ID, 11801562L, PARENT_HASH, Collections.emptyList()))
        .isEqualTo(GOLDEN_D_EMPTY);
  }

  @Test
  public void anchorDigestMatchesItsGoldenVectorOverACarriedCertificate() {
    assertThat(PqAnchor.anchorDigest(CHAIN_ID, 11801562L, PARENT_HASH, goldenCertificate()))
        .isEqualTo(GOLDEN_D_CERT);
  }

  @Test
  public void commitMessageMatchesItsGoldenVector() {
    assertThat(PqAnchor.commitMessage(CHAIN_ID, 11801562L, PARENT_HASH)).isEqualTo(GOLDEN_M);
  }
}
