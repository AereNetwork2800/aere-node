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
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.CHAIN_ID;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.H;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.extraData;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.header;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.honestHeader;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.parentHeader;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.seal;

import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.BlockHeaderValidator;
import org.hyperledger.besu.ethereum.mainnet.HeaderValidationMode;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

/**
 * R1, the anchor digest rule.
 *
 * <p>Two of these tests are the reason the whole V2 scheme exists, and both are asserted twice: once
 * through the rule directly, and once through a real {@link BlockHeaderValidator} running in a LIGHT
 * validation mode, because "caught in full validation" would not be good enough.
 *
 * <p>READ THE SCOPE OF THAT SECOND ASSERTION EXACTLY, because an earlier version of this comment did
 * not, and said instead that a node which fast-syncs headers must catch these too. What the assertion
 * says is narrower: when a {@link BlockHeaderValidator} is asked to validate this header in mode
 * LIGHT, this rule runs and refuses. It does NOT say that any Besu sync path asks in that mode, and a
 * green suite here is not evidence that a syncing node is protected. What protects a syncing node is
 * measured elsewhere and lives in other files: the open-ended-range fix in {@code
 * DownloadHeadersStep}, {@code PqAnchorDigestAttachedRule} on the attached side, and {@code
 * PqAnchorSyncModeGuard} refusing to start outside FULL sync.
 */
public class PqAnchorDigestRuleTest {

  private final PqAnchorConfig armed =
      new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0, H + 100L, 3), OptionalInt.empty(), false);
  private final PqAnchorDigestRule rule = new PqAnchorDigestRule(armed);
  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();

  private static final List<FalconSeal> QUORUM = List.of(seal(0), seal(1), seal(2), seal(3), seal(4));

  // ---------------------------------------------------------------------------------------------
  // The property that makes this binary safe to warm on a live node.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void belowHTheRuleIsInertEvenOnHeadersItWouldOtherwiseReject() {
    final BlockHeader parent = parentHeader(H - 2L);
    // Vanity is the client version string this chain actually writes today, and there is no
    // certificate at all: precisely the shape of all 11.8 million existing blocks.
    final Bytes legacyVanity =
        Bytes.fromHexString(
            "0x000000000000626573752030302e302d646576656c6f702d7878787878787878");
    final BlockHeader legacyShaped =
        header(H - 1L, parent.getHash(), extraData(legacyVanity, Collections.emptyList()));
    assertThat(rule.validate(legacyShaped, parent)).isTrue();

    // And a header just below H whose vanity is pure garbage relative to its certificate is still
    // accepted, because below H the rule does not even decode.
    final BlockHeader garbage =
        header(H - 1L, parent.getHash(), extraData(Bytes32.random(), QUORUM));
    assertThat(rule.validate(garbage, parent)).isTrue();
  }

  @Test
  public void anUnconfiguredAnchorIsInertAtEveryHeight() {
    final PqAnchorDigestRule inert = new PqAnchorDigestRule(PqAnchorConfig.never(CHAIN_ID));
    final BlockHeader parent = parentHeader(H + 4L);
    final BlockHeader tampered =
        header(H + 5L, parent.getHash(), extraData(Bytes32.random(), QUORUM));
    assertThat(inert.validate(tampered, parent)).isTrue();
  }

  // ---------------------------------------------------------------------------------------------
  // Honest headers.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void acceptsAnHonestHeaderAtAndAboveH() {
    final BlockHeader parent = parentHeader(H - 1L);
    assertThat(rule.validate(honestHeader(H, parent.getHash(), QUORUM), parent)).isTrue();

    final BlockHeader laterParent = parentHeader(H + 500L);
    assertThat(rule.validate(honestHeader(H + 501L, laterParent.getHash(), QUORUM), laterParent))
        .isTrue();
  }

  @Test
  public void acceptsAnEmptyCertificateAtTheActivationHeightItself() {
    // Block H's parent predates the scheme, so C is legitimately empty and D is the digest of the
    // empty list. "Explicitly empty" and "absent" are one object because of the codec's canonical
    // round-trip gate, so there is no second acceptable byte string here.
    final BlockHeader parent = parentHeader(H - 1L);
    final BlockHeader block = honestHeader(H, parent.getHash(), Collections.emptyList());
    assertThat(rule.validate(block, parent)).isTrue();
    assertThat(codec.decodeRaw(block.getExtraData()).getFalconSeals()).isEmpty();
  }

  // ---------------------------------------------------------------------------------------------
  // A1: the certificate is STRIPPED. Required by the mission to be caught in LIGHT validation.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void aStrippedCertificateIsRejected() {
    final BlockHeader parent = parentHeader(H + 9L);
    final BlockHeader honest = honestHeader(H + 10L, parent.getHash(), QUORUM);
    final BlockHeader stripped = stripCertificate(honest);

    // The tamper is real: the certificate is gone, and vanityData is untouched.
    assertThat(codec.decodeRaw(honest.getExtraData()).getFalconSeals()).hasSize(5);
    assertThat(codec.decodeRaw(stripped.getExtraData()).getFalconSeals()).isEmpty();
    assertThat(codec.decodeRaw(stripped.getExtraData()).getVanityData())
        .isEqualTo(codec.decodeRaw(honest.getExtraData()).getVanityData());

    assertThat(rule.validate(honest, parent)).isTrue();
    assertThat(rule.validate(stripped, parent)).isFalse();
  }

  @Test
  public void aStrippedCertificateIsCaughtInLightValidation() {
    final BlockHeader parent = parentHeader(H + 9L);
    final BlockHeader stripped = stripCertificate(honestHeader(H + 10L, parent.getHash(), QUORUM));
    assertRejectedInEveryLightMode(stripped, parent);
  }

  // ---------------------------------------------------------------------------------------------
  // A2: the certificate is REPLACED by an equally valid one over a different subset.
  // Required by the mission to be caught in LIGHT validation.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void anEquallyValidDifferentSubsetIsRejected() {
    final BlockHeader parent = parentHeader(H + 9L);
    final List<FalconSeal> subsetA = List.of(seal(0), seal(1), seal(2), seal(3), seal(4));
    final List<FalconSeal> subsetB = List.of(seal(0), seal(1), seal(2), seal(3), seal(5));
    final BlockHeader honest = honestHeader(H + 10L, parent.getHash(), subsetA);
    final BlockHeader swapped = replaceCertificate(honest, subsetB);

    // Both certificates are well formed, both are the same size, both have strictly increasing
    // indices, and the block hash pre-image does not contain either of them. Only D separates them.
    assertThat(codec.decodeRaw(swapped.getExtraData()).getFalconSeals()).hasSize(5);
    assertThat(PqAnchor.hasStrictlyIncreasingIndices(subsetB)).isTrue();

    assertThat(rule.validate(honest, parent)).isTrue();
    assertThat(rule.validate(swapped, parent)).isFalse();
  }

  @Test
  public void anEquallyValidDifferentSubsetIsCaughtInLightValidation() {
    final BlockHeader parent = parentHeader(H + 9L);
    final BlockHeader swapped =
        replaceCertificate(
            honestHeader(H + 10L, parent.getHash(), List.of(seal(0), seal(1), seal(2), seal(3), seal(4))),
            List.of(seal(0), seal(1), seal(2), seal(3), seal(5)));
    assertRejectedInEveryLightMode(swapped, parent);
  }

  @Test
  public void aSubstitutedSignatureUnderTheSameIndexIsRejected() {
    // The subset is identical; only one signature's bytes differ. A verifier that only counted valid
    // signatures would accept this; the digest does not.
    final BlockHeader parent = parentHeader(H + 9L);
    final List<FalconSeal> original = List.of(seal(0), seal(1), seal(2));
    final List<FalconSeal> substituted =
        List.of(seal(0), seal(1), new FalconSeal(2, PqAnchorTestSupport.signature(2, 7)));
    final BlockHeader swapped =
        replaceCertificate(honestHeader(H + 10L, parent.getHash(), original), substituted);
    assertThat(rule.validate(swapped, parent)).isFalse();
  }

  // ---------------------------------------------------------------------------------------------
  // A3 / A4: order and duplication.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void aReorderedCertificateIsRejected() {
    final BlockHeader parent = parentHeader(H + 9L);
    final BlockHeader honest = honestHeader(H + 10L, parent.getHash(), QUORUM);
    final BlockHeader reordered =
        replaceCertificate(honest, List.of(seal(4), seal(3), seal(2), seal(1), seal(0)));
    assertThat(rule.validate(reordered, parent)).isFalse();
    assertRejectedInEveryLightMode(reordered, parent);
  }

  @Test
  public void aRepeatedIndexIsRejectedEvenWhenTheDigestIsRecomputedOverIt() {
    // An attacker who controls the proposer could try to inflate k by repeating a seal AND writing
    // the matching digest. The strictly increasing requirement refuses it before the digest is even
    // compared, so inflation is unrepresentable rather than filtered.
    final BlockHeader parent = parentHeader(H + 9L);
    final List<FalconSeal> doubled =
        List.of(seal(0), seal(1), new FalconSeal(1, PqAnchorTestSupport.signature(1, 3)));
    final Bytes32 digest = PqAnchor.anchorDigest(CHAIN_ID, H + 9L, parent.getHash().getBytes(), doubled);
    final BlockHeader forged = header(H + 10L, parent.getHash(), extraData(digest, doubled));
    assertThat(rule.validate(forged, parent)).isFalse();
  }

  // ---------------------------------------------------------------------------------------------
  // Binding, and fail-closed behaviour.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void theDigestIsBoundToTheParentThisHeaderNames() {
    final BlockHeader parent = parentHeader(H + 9L);
    final BlockHeader other = parentHeader(H + 9L + 1L);
    final BlockHeader honest = honestHeader(H + 10L, parent.getHash(), QUORUM);
    // Same certificate, same height, different parent hash: the digest no longer matches.
    final BlockHeader rehomed =
        header(H + 10L, other.getHash(), honest.getExtraData());
    assertThat(rule.validate(rehomed, other)).isFalse();
  }

  @Test
  public void theDigestIsBoundToTheChainId() {
    // A6: the 442807 proving chain runs the same binaries and can run the same Falcon keys.
    final BlockHeader parent = parentHeader(H + 9L);
    final List<FalconSeal> certificate = PqAnchor.sortedByIndex(QUORUM);
    final Bytes32 foreignDigest =
        PqAnchor.anchorDigest(442807L, H + 9L, parent.getHash().getBytes(), certificate);
    final BlockHeader foreign =
        header(H + 10L, parent.getHash(), extraData(foreignDigest, certificate));
    assertThat(rule.validate(foreign, parent)).isFalse();
  }

  @Test
  public void aVanityFieldThatIsNotThirtyTwoBytesIsRejected() {
    final BlockHeader parent = parentHeader(H + 9L);
    final BlockHeader shortVanity =
        header(H + 10L, parent.getHash(), extraData(Bytes.repeat((byte) 0x11, 31), QUORUM));
    assertThat(rule.validate(shortVanity, parent)).isFalse();
  }

  @Test
  public void undecodableExtraDataIsRejectedRatherThanAccepted() {
    // BELOW its fork height, and only there, the legacy Falcon rule returned true on every path
    // including the exception path, so in the only regime this chain has ever run it never caught
    // anything. At and after the fork block WITH an active registry it is instead BLOCKING and does
    // return false, on four paths including the exception path (measured by reading
    // FalconSealValidationRule: blocking = forkReached && registryActive, then four `return false`
    // sites inside validate). That mode has never been armed on this chain and must not be armed at
    // the same time as the V2 anchor. A rule that cannot compute its verdict has not proved the
    // header good.
    final BlockHeader parent = parentHeader(H + 9L);
    final BlockHeader broken =
        header(H + 10L, parent.getHash(), Bytes.fromHexString("0xdeadbeef"));
    assertThat(rule.validate(broken, parent)).isFalse();

    final BlockHeader empty = header(H + 10L, parent.getHash(), Bytes.EMPTY);
    assertThat(rule.validate(empty, parent)).isFalse();
  }

  // ---------------------------------------------------------------------------------------------
  // The light-validation property itself.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void includeInLightValidationIsTrue() {
    assertThat(rule.includeInLightValidation()).isTrue();
  }

  @Test
  public void anHonestHeaderStillPassesEveryLightMode() {
    // The negative control for assertRejectedInEveryLightMode: if the modes below rejected
    // everything, the rejection tests would prove nothing.
    final BlockHeader parent = parentHeader(H + 9L);
    final BlockHeader honest = honestHeader(H + 10L, parent.getHash(), QUORUM);
    final BlockHeaderValidator validator =
        new BlockHeaderValidator.Builder().addRule(rule).build();
    for (final HeaderValidationMode mode :
        List.of(
            HeaderValidationMode.LIGHT_DETACHED_ONLY,
            HeaderValidationMode.LIGHT,
            HeaderValidationMode.DETACHED_ONLY,
            HeaderValidationMode.FULL)) {
      assertThat(validator.validateHeader(honest, parent, null, mode))
          .withFailMessage("honest header should pass in mode %s", mode)
          .isTrue();
    }
  }

  @Test
  public void theRuleIsSkippedByTheModesThatSkipDetachedRules() {
    // Stating the shape honestly: LIGHT_SKIP_DETACHED and SKIP_DETACHED exclude every detached rule,
    // so R1 does not run there. Those modes are the "attached half" of a split validation whose
    // other half already ran R1, which is why this is not a hole.
    final BlockHeader parent = parentHeader(H + 9L);
    final BlockHeader stripped = stripCertificate(honestHeader(H + 10L, parent.getHash(), QUORUM));
    final BlockHeaderValidator validator =
        new BlockHeaderValidator.Builder().addRule(rule).build();
    assertThat(
            validator.validateHeader(
                stripped, parent, null, HeaderValidationMode.LIGHT_SKIP_DETACHED))
        .isTrue();
    assertThat(validator.validateHeader(stripped, parent, null, HeaderValidationMode.SKIP_DETACHED))
        .isTrue();
  }

  private void assertRejectedInEveryLightMode(final BlockHeader header, final BlockHeader parent) {
    final BlockHeaderValidator validator =
        new BlockHeaderValidator.Builder().addRule(rule).build();
    for (final HeaderValidationMode mode :
        List.of(
            HeaderValidationMode.LIGHT_DETACHED_ONLY,
            HeaderValidationMode.LIGHT,
            HeaderValidationMode.DETACHED_ONLY,
            HeaderValidationMode.FULL)) {
      assertThat(validator.validateHeader(header, parent, null, mode))
          .withFailMessage("tampered header should be rejected in mode %s", mode)
          .isFalse();
    }
  }

  private BlockHeader stripCertificate(final BlockHeader honest) {
    return replaceCertificate(honest, Collections.emptyList());
  }

  private BlockHeader replaceCertificate(
      final BlockHeader honest, final List<FalconSeal> certificate) {
    final BftExtraData original = codec.decodeRaw(honest.getExtraData());
    final Bytes tampered =
        codec.encode(
            new BftExtraData(
                original.getVanityData(),
                original.getSeals(),
                Optional.empty(),
                original.getRound(),
                original.getValidators(),
                certificate, java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND));
    return header(honest.getNumber(), honest.getParentHash(), tampered);
  }
}
