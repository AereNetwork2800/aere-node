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

import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BftExtraDataCodec;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorLapse;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV2;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.DetachedBlockHeaderValidationRule;

import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * R1: the anchor DIGEST rule. DETACHED, and deliberately part of LIGHT validation.
 *
 * <p>This rule is the whole point of the V2 scheme. It is what makes the sentence "the post-quantum
 * signature protects the block" true rather than decorative: the block's own vanityData, which IS in
 * the block-hash pre-image, carries the digest of the certificate the block carries for its parent.
 * Strip the certificate, swap it for a different but equally valid one, or reorder it, and the digest
 * no longer matches and the header is refused.
 *
 * <p><b>Pure function of the header.</b> It reads {@code header.getParentHash()}, {@code
 * header.getNumber() - 1}, the configured chain id, and element 6 of the header's OWN extraData. No
 * state, no registry, no loaded parent, no Falcon. One keccak. That is why it is cheap enough to be
 * declared part of light validation, and it is so declared.
 *
 * <p><b>WHERE IT ACTUALLY RUNS. MEASURED 2026-08-02, and this paragraph CORRECTS an earlier claim in
 * this same file.</b> The earlier text read "a node that fast-syncs headers still catches a stripped
 * or swapped certificate". That sentence is false in every configuration this binary can reach, and
 * it was re-measured against the compiled jars of this tree:
 *
 * <ul>
 *   <li>{@code SyncMode} in this Besu has exactly TWO values, {@code FULL} and {@code SNAP}. There is
 *       no fast sync here to speak of. [MEASURED: enumerated from the compiled {@code SyncMode}.]
 *   <li>With the anchor armed, {@code PqAnchorSyncModeGuard} REFUSES TO START any node whose mode is
 *       not {@code FULL}. {@code SNAP}, null, blank and unrecognised all abort. Refusing to start is
 *       not catching anything. [MEASURED: 7 of 7 assertions against the compiled guard, and on a
 *       real node in {@code dovezi-sincronizare-2026-08-02/evidence/SNAP-AFTER-armed.txt}.]
 *   <li>With the anchor NOT armed, or disarmed by the emergency option, every mode starts again and
 *       this rule is inert by its own height gate. [MEASURED: both negative controls of the same
 *       probe, which is what shows the probe is measuring the anchor and not the mode string.]
 * </ul>
 *
 * <p>So do not read the light-validation flag on this rule as a statement about a syncing node. What
 * makes this rule reach the history a node ACCEPTS is two other things, in two other files: {@code
 * DownloadHeadersStep} now applying the same validation policy to OPEN-ENDED ranges that it already
 * applied to closed ones, and {@link PqAnchorDigestAttachedRule}, which carries the identical verdict
 * on the ATTACHED side so that it survives {@code SKIP_DETACHED} at import. Before those two existed
 * an honest node with its data directory deleted imported stripped-certificate headers in silence and
 * reached head 350 with ZERO occurrences of this rule. [MEASURED:
 * {@code dovezi-sincronizare-2026-08-02/evidence/OBS-BEFORE.txt}; and the negative control
 * {@code OBS-CONTROL-STUBBED.txt} reproduces exactly that silence once the two guards are stubbed.]
 *
 * <p><b>includeInLightValidation, measured.</b> Both {@code DetachedBlockHeaderValidationRule} and
 * {@code AttachedBlockHeaderValidationRule} declare {@code includeInLightValidation()} with a DEFAULT
 * of {@code true}. {@code BlockHeaderValidator.Builder.addRule(DetachedBlockHeaderValidationRule)}
 * snapshots that value at build time into the wrapping {@code Rule}, and the modes {@code
 * LIGHT_DETACHED_ONLY}, {@code LIGHT} and {@code DETACHED_ONLY} all admit a detached rule whose flag
 * is true. This rule overrides the method anyway, explicitly returning true, so the property is
 * asserted by this file rather than inherited silently from an upstream default that a Besu rebase
 * could change under us.
 *
 * <p><b>Inactive below H.</b> The height gate is the FIRST statement, before any decode. Below H this
 * rule does not even parse the header, so a binary carrying it behaves exactly as today on the whole
 * existing chain. That is the condition under which such a binary can be warmed on a live node.
 *
 * <p><b>Fail-closed above H.</b> At or above H, anything that prevents the digest from being computed
 * and matched is a REJECT: a non-canonical or undecodable extraData, a vanity field that is not 32
 * bytes, a certificate whose indices are not strictly increasing, or a mismatching digest. Never an
 * implicit accept, and specifically never "true on exception", which is the defect that made the
 * legacy {@code FalconSealValidationRule} unable to catch anything.
 *
 * <p>The residual exposure this does NOT close, stated plainly: the certificate is outside the
 * block-hash pre-image, so a hostile peer can serve a header with the certificate mangled and that
 * header becomes unimportable although its block hash is unchanged. That is denial of service at
 * header service, not forgery, and it is the same exposure the ECDSA committed seals already carry
 * today.
 */
public class PqAnchorDigestRule implements DetachedBlockHeaderValidationRule {

  private static final Logger LOG = LoggerFactory.getLogger(PqAnchorDigestRule.class);

  private final PqAnchorConfig config;
  private final QbftExtraDataCodec extraDataCodec = new QbftExtraDataCodec();

  /**
   * Instantiates the anchor digest rule.
   *
   * @param config the height-indexed activation configuration
   */
  public PqAnchorDigestRule(final PqAnchorConfig config) {
    this.config = config;
  }

  @Override
  public boolean validate(final BlockHeader header, final BlockHeader parent) {
    final long number = header.getNumber();

    // HEIGHT GATE FIRST. Below H nothing at all happens: no decode, no allocation, no log. This is
    // the property that lets a binary built from this code run on a live node before activation and
    // behave bit-for-bit as today. From 2026-08-07 the gate also covers the interval: at a height
    // that carries no certificate there is nothing to bind, so there is nothing to judge.
    //
    // THE SAME METHOD AS R2, and not two questions that merely resemble each other. See the note in
    // PqAnchorSealsRule.
    if (!config.anchorAppliesAt(number)) {
      return true;
    }

    // SECOND GATE: the named historical windows in which these rules were not in force. Inside one
    // of them vanityData carries the client's version string rather than a digest, so there is no
    // digest to match and no recomputation can produce one; refusing would stop this node forever
    // at a height the whole network holds. See PqAnchorLapse for what happened, how the bounds were
    // measured, and why an exception written anywhere other than validation moves the error instead
    // of ending it.
    if (PqAnchorLapse.isDisarmed(config.chainId(), number)) {
      return acceptAsWrittenInsideLapse(header, number);
    }

    try {
      final BftExtraData extraData = extraDataCodec.decodeRaw(header.getExtraData());

      final Bytes vanity = extraData.getVanityData();
      if (vanity.size() != BftExtraDataCodec.EXTRA_VANITY_LENGTH) {
        LOG.warn(
            "AERE PQ ANCHOR (R1): block {} REJECTED - vanityData is {} bytes, expected {}. From H "
                + "the whole vanity field is the anchor digest D.",
            number,
            vanity.size(),
            BftExtraDataCodec.EXTRA_VANITY_LENGTH);
        return false;
      }

      // AERE ANCHOR V2 (2026-09-03): from the v2 height the ONLY accepted form is the scheme-tagged
      // certificate under the v2 digest; below it a v2 certificate is refused. Both directions
      // are checked so the switch is a clean fork and never a header two nodes read differently.
      if (config.anchorV2AppliesAt(number)) {
        return judgeV2(number, header, extraData, vanity);
      }
      if (!extraData.getHybridSeals().isEmpty()) {
        LOG.warn(
            "AERE PQ ANCHOR (R1): block {} REJECTED - carries a v2 (scheme-tagged) certificate below"
                + " the v2 activation height {}.",
            number,
            config.anchorV2Block());
        return false;
      }
      final List<FalconSeal> certificate = List.copyOf(extraData.getFalconSeals());
      // Height aware since 2026-08-11. Inside the one measured historical window the ordering
      // requirement relaxes from SORTED to DISTINCT, because 36 canonical headers were written
      // unsorted during a production interruption and a node syncing from genesis would otherwise
      // stop at the first of them and never pass it. Distinctness is not relaxed at any height, so a
      // repeated index stays unrepresentable everywhere. See PqAnchor.hasAcceptableIndices.
      if (!PqAnchor.hasAcceptableIndices(config.chainId(), certificate, number)) {
        // Checked HERE, not only in the seals rule, so reordering and duplicate indices are caught
        // in LIGHT validation too, and so that "the order given" and "sorted" are the same list for
        // every header this rule accepts.
        LOG.warn(
            "AERE PQ ANCHOR (R1): block {} REJECTED - the carried certificate's validator indices "
                + "are not strictly increasing ({} seal(s)). Exactly one order is accepted for a "
                + "given set, which is also what makes a repeated index unrepresentable.",
            number,
            certificate.size());
        return false;
      }

      final Bytes32 expected =
          PqAnchor.anchorDigest(
              config.chainId(), number - 1L, header.getParentHash().getBytes(), certificate);

      if (!expected.equals(Bytes32.wrap(vanity))) {
        LOG.warn(
            "AERE PQ ANCHOR (R1): block {} REJECTED - anchor digest mismatch. vanityData carries "
                + "{} but the certificate actually carried in this header ({} seal(s), over parent "
                + "{} at height {}) digests to {}. The certificate was stripped, replaced or "
                + "reordered after the proposer wrote it.",
            number,
            vanity,
            certificate.size(),
            header.getParentHash(),
            number - 1L,
            expected);
        return false;
      }

      return true;
    } catch (final Exception e) {
      // FAIL CLOSED. The legacy Falcon rule returned true on every path including this one, which is
      // why it could never catch anything. A rule that cannot compute its verdict has not proved the
      // header good.
      LOG.warn(
          "AERE PQ ANCHOR (R1): block {} REJECTED - the anchor digest could not be computed: {}",
          number,
          e.toString());
      return false;
    }
  }

  /** AERE ANCHOR V2: vanityData must be the v2 digest over the carried scheme-tagged certificate. */
  private boolean judgeV2(
      final long number, final BlockHeader header, final BftExtraData extraData, final Bytes vanity) {
    final List<SchemeSeal> seals = extraData.getHybridSeals();
    if (seals.isEmpty()) {
      LOG.warn(
          "AERE PQ ANCHOR (R1): block {} REJECTED - at or above the v2 activation height {} the header"
              + " carries no scheme-tagged certificate ({} v1 Falcon seal(s) instead).",
          number,
          config.anchorV2Block(),
          extraData.getFalconSeals().size());
      return false;
    }
    final Bytes32 expected =
        PqAnchorV2.anchorDigestV2(
            config.chainId(), number - 1L, header.getParentHash().getBytes(), seals);
    if (!expected.equals(Bytes32.wrap(vanity))) {
      LOG.warn(
          "AERE PQ ANCHOR (R1): block {} REJECTED - v2 anchor digest mismatch. vanityData carries {}"
              + " but the {}-seal scheme-tagged certificate actually carried digests to {}. The"
              + " certificate was stripped, replaced or reordered after the proposer wrote it.",
          number,
          vanity,
          seals.size(),
          expected);
      return false;
    }
    return true;
  }

  /**
   * Accept a header from a named unenforced window as it was written, after the one check that is
   * not relaxed at any height.
   *
   * <p>Distinctness is kept and the difference is the whole reason this is not a bare {@code return
   * true}: sortedness fixes ONE accepted order for a given set, while distinctness is what makes
   * "repeat one seal to inflate the count" unrepresentable in the grammar of the format. Every
   * header of the measured window has distinct, non-negative indices, so this admits exactly the
   * history that exists and nothing weaker.
   *
   * <p>Decoding must still succeed. A header this rule cannot parse has not been shown to be one of
   * the headers the window is about, so it is refused here as everywhere else in this file.
   *
   * @param header the header being judged
   * @param number its height
   * @return true iff the carried certificate decodes and its indices are distinct and non-negative
   */
  private boolean acceptAsWrittenInsideLapse(final BlockHeader header, final long number) {
    try {
      final BftExtraData extraData = extraDataCodec.decodeRaw(header.getExtraData());
      final List<FalconSeal> certificate = List.copyOf(extraData.getFalconSeals());
      if (!PqAnchor.hasDistinctNonNegativeIndices(certificate)) {
        LOG.warn(
            "AERE PQ ANCHOR (R1): block {} REJECTED - it falls inside the historical range {} in "
                + "which the anchor rules were not in force, but its certificate repeats a "
                + "validator index or carries a negative one. That is not a shape any header of "
                + "that range has, and it is the one property the exception does not relax.",
            number,
            PqAnchorLapse.windowCovering(config.chainId(), number).orElse(null));
        return false;
      }
      LOG.debug(
          "AERE PQ ANCHOR (R1): block {} accepted as written; it falls inside the historical range "
              + "{} in which the anchor rules were not in force, so it carries no digest to bind.",
          number,
          PqAnchorLapse.windowCovering(config.chainId(), number).orElse(null));
      return true;
    } catch (final Exception e) {
      LOG.warn(
          "AERE PQ ANCHOR (R1): block {} REJECTED - it falls inside a historical unenforced range "
              + "but its extraData could not be decoded: {}",
          number,
          e.toString());
      return false;
    }
  }

  @Override
  public boolean includeInLightValidation() {
    return true;
  }

  @Override
  public String toString() {
    return "PqAnchorDigest(detached, light, "
        + (config.everActive() ? "H=" + config.anchorBlock() : "INACTIVE")
        + ")";
  }
}
