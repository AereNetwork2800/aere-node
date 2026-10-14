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

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.HybridSealSupport;
import org.hyperledger.besu.consensus.common.bft.HybridSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorLapse;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV2;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV3;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.AttachedBlockHeaderValidationRule;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.List;
import java.util.OptionalInt;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * R2: the anchor SEALS rule. ATTACHED, full validation only.
 *
 * <p>Where R1 proves that the header commits to the certificate it carries, R2 proves the
 * certificate is worth something. It checks exactly four things, and every one of them is a function
 * of the header, the parent header, and configuration. NONE of them is a comparison against what
 * this node happened to hear.
 *
 * <ol>
 *   <li>k = |C| is at least K(height), the staged threshold;
 *   <li>the validator indices are STRICTLY increasing, so there is one accepted order and a repeated
 *       index is unrepresentable;
 *   <li>every index maps, through the registry, to an address in the PARENT's validator set;
 *   <li>every signature verifies as Falcon-512 over M(parent).
 * </ol>
 *
 * <p><b>Why the "what I heard" comparison is absent, and why that is the entire point.</b> Measured
 * on 200 consecutive live headers read simultaneously from two of our own nodes, with the block hash
 * identical 200/200: the seal ORDER differed on 68 and the seal SET differed on 11. Any rule that
 * required the carried certificate to match the local view would therefore reject roughly one header
 * in eighteen with no attacker present, and at quorum 5 of 7 that is repeated stalling. Here a node
 * that heard 7 accepts the proposer's certificate of 5, because Falcon verification is public: the
 * validator does not need to have heard those commit messages to check them. The same construction
 * also removes the third divergence axis for free, the one where a node signs the same block twice
 * (once in {@code updateStateWithProposedBlock}, once in {@code peerIsPrepared}): both signatures are
 * valid, the proposer writes one, everyone verifies it, and whether Falcon signing is deterministic
 * stops mattering. That question remains NOT MEASURED and, under this scheme, no longer needs to be.
 *
 * <p><b>Not in light validation.</b> This rule needs the consensus context and the registry, so
 * {@code includeInLightValidation()} returns false. The split is deliberate: the part that binds the
 * certificate to the block hash is one keccak and runs everywhere, the part that costs k Falcon
 * verifications runs only where state exists. Measured Falcon verification is 0.068 ms median and
 * 0.249 ms p95, so five verifications are under 1.3 ms against a measured 517 ms block interval.
 *
 * <p><b>Inactive below H</b>, checked as the first statement, before any decode.
 *
 * <p><b>Fail-closed above H</b>, on every path including exceptions and including a missing or
 * mismatched parent.
 *
 * <p>LIVENESS COST, stated because it is real: the threshold makes the certificate a liveness
 * condition. A proposer that cannot gather K seals for the parent cannot propose at all. At N=7 the
 * quorum is 5 and N-f is 5, i.e. ZERO margin, which is why the validator set must reach N&gt;=9
 * before this is armed with a quorum threshold. How often that stalls in practice is NOT MEASURED,
 * because nothing has been run.
 */
public class PqAnchorSealsRule implements AttachedBlockHeaderValidationRule {

  private static final Logger LOG = LoggerFactory.getLogger(PqAnchorSealsRule.class);

  private final PqAnchorConfig config;
  private final PqSignerRegistry registry;
  private final QbftExtraDataCodec extraDataCodec = new QbftExtraDataCodec();

  /**
   * Instantiates the anchor seals rule against the production Falcon registry.
   *
   * @param config the height-indexed activation configuration
   */
  public PqAnchorSealsRule(final PqAnchorConfig config) {
    this(config, PqSignerRegistry.falconSealSupport());
  }

  /**
   * Instantiates the anchor seals rule against an explicit registry.
   *
   * @param config the height-indexed activation configuration
   * @param registry the index-to-signer view used for eligibility and verification
   */
  public PqAnchorSealsRule(final PqAnchorConfig config, final PqSignerRegistry registry) {
    this.config = config;
    this.registry = registry;
  }

  @Override
  public boolean validate(
      final BlockHeader header, final BlockHeader parent, final ProtocolContext protocolContext) {
    final long number = header.getNumber();

    // HEIGHT GATE FIRST, same contract as R1: below H this rule does nothing at all, and from
    // 2026-08-07 it also does nothing at a height that carries no certificate.
    //
    // BOTH RULES ASK THE SAME QUESTION, THROUGH THE SAME METHOD, and that is deliberate.
    // anchorAppliesAt() = activeAt() AND isAnchorHeight(). If R1 and R2 each asked it their own
    // way, a header accepted by one and refused by the other would be a chain break, appearing at
    // exactly the first height that is not an anchor height, i.e. the day after activation.
    if (!config.anchorAppliesAt(number)) {
      return true;
    }

    // SECOND GATE, and the SAME method R1 asks, for the same reason both rules share
    // anchorAppliesAt: if the two rules each decided this boundary their own way, a header accepted
    // by one and refused by the other would be a chain break. Inside a named window the threshold
    // was not in force when the header was written and the indices were written in arrival order,
    // so neither can be required of it now.
    // AERE 1(b): the lapse windows are all historical, below any H_r; they never apply to a v3 height
    final PqAnchorConfig.CertificateForm form = config.certificateFormAt(number);
    if (form != PqAnchorConfig.CertificateForm.V3
        && PqAnchorLapse.isDisarmed(config.chainId(), number)) {
      return acceptAsWrittenInsideLapse(header, number);
    }

    try {
      if (parent == null) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - no parent header available, so the "
                + "certificate cannot be checked against the parent it claims to attest to.",
            number);
        return false;
      }
      // The certificate attests to the parent by NUMBER and HASH, and R1 has already bound the
      // digest to header.getParentHash(). If the parent handed to this rule were a different header,
      // R1 and R2 would be talking about two different objects. Cheap, and it removes any dependence
      // on rule ordering with AncestryValidationRule.
      if (!parent.getHash().equals(header.getParentHash())
          || parent.getNumber() != number - 1L) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - the supplied parent (number {}, hash {}) is "
                + "not the parent this header names (number {}, hash {}).",
            number,
            parent.getNumber(),
            parent.getHash(),
            number - 1L,
            header.getParentHash());
        return false;
      }

      // AERE D-078 (2026-08-02). DIAGNOSTIC ONLY, and deliberately before every early return below
      // so it runs at every height from H, including the warm-up where K is 0 and the certificate is
      // empty. It feeds FalconSealSupport's registry-coverage report, whose only previous source was
      // FalconSealValidationRule - a rule that stands down at exactly the height THIS rule takes
      // over. Above H nothing updated it, so the coverage report was either frozen at a set from
      // below H or, on a node whose process started above H, never set at all. Nothing here can
      // change this rule's verdict: the call cannot throw and its result is not read.
      observeValidatorsForDiagnostics(parent, protocolContext);

      final BftExtraData extraData = extraDataCodec.decodeRaw(header.getExtraData());
      // AERE 1(b) (2026-10-01): the v3 form. A v3 below H_r is refused here too (R1 refuses it first,
      // with the same code), so the two rules never read one header two ways.
      if (form == PqAnchorConfig.CertificateForm.V3) {
        return judgeV3(number, parent, extraData, protocolContext);
      }
      if (extraData.getCertificateRound().isPresent()) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - {}: carries a v3 certificate below H_r ({}).",
            number,
            PqAnchorV3.V3_01,
            config.commitRoundBlock() == PqAnchorConfig.NEVER ? "unset" : config.commitRoundBlock());
        return false;
      }
      // AERE ANCHOR V2 (2026-09-03): one form per height, both directions refused (see R1).
      if (form == PqAnchorConfig.CertificateForm.V2) {
        return judgeV2(number, parent, extraData, protocolContext);
      }
      if (!extraData.getHybridSeals().isEmpty()) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - carries a v2 (scheme-tagged) certificate below"
                + " the v2 activation height {}.",
            number,
            config.anchorV2Block());
        return false;
      }
      final List<FalconSeal> certificate = List.copyOf(extraData.getFalconSeals());
      final int k = certificate.size();

      // THE THRESHOLD THIS HEIGHT WAS ACTUALLY JUDGED BY. Normally the configured schedule. Inside
      // a named historical range it is the LOWER of the schedule and the emergency ceiling that was
      // in force when these headers were written, which is the same lever the fleet itself used at
      // the time, replayed from a fixed range instead of from a runtime option. Asking a header for
      // more than was asked of the proposer that wrote it refuses history that no node can
      // reproduce; asking for the ceiling rather than for nothing keeps the strongest claim the
      // range supports, and the ceiling is a measured floor, never zero. See PqAnchorLapse.
      int required = config.minSealsAt(number);
      final OptionalInt inForce = PqAnchorLapse.historicMinSeals(config.chainId(), number);
      if (inForce.isPresent() && inForce.getAsInt() < required) {
        LOG.debug(
            "AERE PQ ANCHOR (R2): block {} sits in the historical range {}, so the threshold "
                + "applied is the {} that was in force then, not the {} the schedule asks for.",
            number,
            PqAnchorLapse.windowCovering(config.chainId(), number).orElse(null),
            inForce.getAsInt(),
            required);
        required = inForce.getAsInt();
      }

      if (k < required) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - the carried certificate has {} seal(s), "
                + "below the threshold K={} in force at this height.",
            number,
            k,
            required);
        return false;
      }

      // Height aware since 2026-08-11, same measured historical window as rule R1. See
      // PqAnchor.hasAcceptableIndices for why the exception sits at VALIDATION and nowhere else, and
      // for what it deliberately does NOT relax.
      if (!PqAnchor.hasAcceptableIndices(config.chainId(), certificate, number)) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - the certificate's validator indices are not "
                + "strictly increasing.",
            number);
        return false;
      }

      if (k == 0) {
        // Legitimate only while K is 0, which is the warm-up stage that starts at H itself, where
        // the parent predates the scheme and no certificate can exist. R1 has already checked that
        // the vanity digest is the digest OF THE EMPTY certificate, so an empty certificate is not
        // an unchecked one.
        LOG.debug(
            "AERE PQ ANCHOR (R2): block {} carries an empty certificate and K={} at this height.",
            number,
            required);
        return true;
      }

      final BftContext bftContext = protocolContext.getConsensusContext(BftContext.class);
      final Collection<Address> parentValidators =
          bftContext.getValidatorProvider().getValidatorsForBlock(parent);
      if (parentValidators == null || parentValidators.isEmpty()) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - the validator set of the parent block {} "
                + "could not be resolved, so seal eligibility cannot be decided.",
            number,
            parent.getNumber());
        return false;
      }
      final Set<Address> eligible = new HashSet<>(parentValidators);

      // 1(b): through the one place; below H_r this is COMMIT-1, byte for byte
      final Bytes32 message = roundFreeMessage(parent);

      if (!falconSealsVerify(number, parent, eligible, message, certificate)) {
        return false;
      }
      LOG.debug(
          "AERE PQ ANCHOR (R2): block {} accepted with {} verified Falcon seal(s) over parent {} "
              + "(threshold K={}, |parent validators|={}).",
          number,
          k,
          parent.getNumber(),
          required,
          eligible.size());
      return true;
    } catch (final Exception e) {
      LOG.warn(
          "AERE PQ ANCHOR (R2): block {} REJECTED - the certificate could not be checked: {}",
          number,
          e.toString());
      return false;
    }
  }

  /**
   * Accept a header from a named unenforced window as it was written, after the one check that is
   * not relaxed at any height.
   *
   * <p>The threshold is not applied here and neither is sortedness, because neither was applied
   * when these headers were written; applying them now would refuse history the whole network
   * holds. Distinctness IS applied, for the reason set out in {@link PqAnchor#hasAcceptableIndices}
   * and in {@link PqAnchorLapse}: it is the part that is load bearing against an attacker rather
   * than against ambiguity, and it is measured true on every header of the window.
   *
   * @param header the header being judged
   * @param number its height
   * @return true iff the carried certificate decodes and its indices are distinct and non-negative
   */
  /**
   * The Falcon half, shared by the v1 and the v2 form: every seal from an index the registry binds
   * to a validator of the parent, no two indices on one address, each verifying over M(parent).
   */
  private boolean falconSealsVerify(
      final long number,
      final BlockHeader parent,
      final Set<Address> eligible,
      final Bytes32 message,
      final List<FalconSeal> certificate) {
    final Set<Address> counted = new HashSet<>();
    for (final FalconSeal seal : certificate) {
      final int index = seal.getValidatorIndex();
      // D-081: the key set is resolved AT THE PARENT'S HEIGHT, because that is the block these
      // seals commit to. Resolving at this block's height would be wrong by one block, and at a
      // rotation height "wrong by one block" is a different key set and a permanent chain stop.
      // D2 (b-v2): the HISTORY door. This rule judges a header this node received, at the
      // PARENT's height, which is the height the certificate commits to. It must refuse a
      // height it has no registry binding for rather than answer from its own head.
      final Address signer =
          registry.addressForIndexAtHistoric(parent.getNumber(), index);
      if (signer == null) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - certificate carries index {}, which the "
                + "registry does not bind to any validator address. An unbound index cannot be "
                + "shown to be eligible, so it is refused rather than skipped.",
            number,
            index);
        return false;
      }
      if (!eligible.contains(signer)) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - certificate carries index {} (address {}), "
                + "which was NOT a validator of the parent block {}.",
            number,
            index,
            signer,
            parent.getNumber());
        return false;
      }
      if (!counted.add(signer)) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - two distinct registry indices, including "
                + "{}, resolve to the same validator address {}. That would let one validator be "
                + "counted twice despite strictly increasing indices.",
            number,
            index,
            signer);
        return false;
      }
      if (!registry.verifyAtHistoric(
          parent.getNumber(), index, message, seal.getSignature())) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - the Falcon signature from index {} "
                + "(address {}) does not verify over M(parent {}).",
            number,
            index,
            signer,
            parent.getNumber());
        return false;
      }
    }
    return true;
  }

  /**
   * AERE ANCHOR V2: the scheme-tagged certificate. K Falcon seals verified exactly as in v1, and for
   * EVERY extra scheme the scheme schedule names at the parent height, K seals that (a) come from an
   * index also carrying a Falcon seal in this certificate and (b) verify under the hybrid registry's
   * key for that index and scheme over the same M(parent). A scheme the schedule does not name is
   * refused, a missing registry is refused: a node that cannot verify has not proved the header good.
   */
  private boolean judgeV2(
      final long number,
      final BlockHeader parent,
      final BftExtraData extraData,
      final ProtocolContext protocolContext) {
    final List<SchemeSeal> seals = extraData.getHybridSeals();
    if (seals.isEmpty()) {
      LOG.warn(
          "AERE PQ ANCHOR (R2): block {} REJECTED - at or above the v2 activation height {} the header"
              + " carries no scheme-tagged certificate.",
          number,
          config.anchorV2Block());
      return false;
    }
    final int required = config.minSealsAt(number);
    final List<FalconSeal> falcon = new ArrayList<>();
    final Set<Integer> falconIndices = new HashSet<>();
    for (final SchemeSeal s : seals) {
      if (s.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
        falcon.add(new FalconSeal(s.getValidatorIndex(), s.getSignature()));
        falconIndices.add(s.getValidatorIndex());
      }
    }
    if (falcon.size() < required) {
      LOG.warn(
          "AERE PQ ANCHOR (R2): block {} REJECTED - the v2 certificate has {} Falcon seal(s), below"
              + " the threshold K={} in force at this height.",
          number,
          falcon.size(),
          required);
      return false;
    }
    final BftContext bftContext = protocolContext.getConsensusContext(BftContext.class);
    final Collection<Address> parentValidators =
        bftContext.getValidatorProvider().getValidatorsForBlock(parent);
    if (parentValidators == null || parentValidators.isEmpty()) {
      LOG.warn(
          "AERE PQ ANCHOR (R2): block {} REJECTED - the validator set of the parent block {} could"
              + " not be resolved, so seal eligibility cannot be decided.",
          number,
          parent.getNumber());
      return false;
    }
    final Set<Address> eligible = new HashSet<>(parentValidators);
    // 1(b): through the one place; below H_r this is COMMIT-1, byte for byte
    final Bytes32 message = roundFreeMessage(parent);
    if (!falcon.isEmpty() && !falconSealsVerify(number, parent, eligible, message, falcon)) {
      return false;
    }
    final HybridSealSupport hybrid = HybridSealSupport.instance();
    // Two sets, and they differ only with per-scheme intervals (AIP-22 stage 2). NAMED: every scheme
    // the step at the parent height names; a seal of any other scheme is refused as today. REQUIRED:
    // the named schemes whose grid THIS anchor height sits on, counted from the chain's anchor
    // activation height; each must reach K. A seal of a named-but-not-required scheme is a surplus:
    // verified and counted like any surplus seal, never ignored, never a reason to refuse.
    final Set<String> namedSchemes = new HashSet<>();
    final Set<String> requiredSchemes = new HashSet<>();
    hybrid
        .schedule()
        .ifPresent(
            sch -> {
              namedSchemes.addAll(sch.schemesAt(parent.getNumber()));
              requiredSchemes.addAll(sch.schemesRequiredForAnchor(number, config.anchorBlock()));
            });
    namedSchemes.remove(SealSchemes.FALCON_512.id());
    requiredSchemes.remove(SealSchemes.FALCON_512.id());
    final Map<String, Integer> counted = new HashMap<>();
    for (final SchemeSeal s : seals) {
      if (s.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
        continue;
      }
      final Optional<SealScheme> scheme = SealSchemes.byWireId(s.getSchemeWireId());
      if (scheme.isEmpty() || !namedSchemes.contains(scheme.get().id())) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - the v2 certificate carries a seal of scheme 0x{},"
                + " which the scheme schedule does not name at the parent height {} (named: {}).",
            number,
            Integer.toHexString(s.getSchemeWireId() & 0xff),
            parent.getNumber(),
            namedSchemes);
        return false;
      }
      if (!falconIndices.contains(s.getValidatorIndex())) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - a {} seal from index {} is not bound to a Falcon"
                + " seal of the same index in this certificate.",
            number,
            scheme.get().id(),
            s.getValidatorIndex());
        return false;
      }
      final Optional<HybridSignerRegistry> registry = hybrid.registry();
      // AERE AIP-22 stage 3b: from H_k the key comes from the v3 epoch in force at the PARENT (the height the
      // Falcon key of the same certificate is taken at); the hybrid registry is then not the key set any more
      final boolean v3Keys = AerePqIdentity.keysFromV3(parent.getNumber());
      if (registry.isEmpty() && !v3Keys) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - the certificate carries {} seals and this node"
                + " has NO hybrid registry loaded, so it cannot verify them. A node that cannot"
                + " verify has not proved the header good.",
            number,
            scheme.get().id());
        return false;
      }
      final Optional<byte[]> pk =
          v3Keys
              ? AerePqIdentity.v3KeyAt(parent.getNumber(), s.getValidatorIndex(), scheme.get().id())
              : registry.get().publicKey(s.getValidatorIndex(), scheme.get().id());
      if (pk.isEmpty()) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - the hybrid registry holds no {} key for index {}.",
            number,
            scheme.get().id(),
            s.getValidatorIndex());
        return false;
      }
      if (!scheme.get().verifyRaw(pk.get(), message.toArray(), s.getSignature().toArray())) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - the {} signature from index {} does not verify"
                + " over M(parent {}).",
            number,
            scheme.get().id(),
            s.getValidatorIndex(),
            parent.getNumber());
        return false;
      }
      counted.merge(scheme.get().id(), 1, Integer::sum);
    }
    for (final String schemeId : requiredSchemes) {
      final int have = counted.getOrDefault(schemeId, 0);
      if (have < required) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - the v2 certificate has {} valid {} seal(s), below"
                + " the threshold K={} the schedule demands of every named scheme.",
            number,
            have,
            schemeId,
            required);
        return false;
      }
    }
    LOG.debug(
        "AERE PQ ANCHOR (R2): block {} accepted with a {}-seal scheme-tagged certificate over parent"
            + " {} (K={} per scheme, schemes={}).",
        number,
        seals.size(),
        parent.getNumber(),
        required,
        requiredSchemes);
    return true;
  }

  /**
   * The message a v1 or v2 certificate's seals sign (COMMIT-1 over the parent), from the one place.
   * Only reached at v1/v2 anchors, whose parent is in the round-free anchor form; an empty answer
   * there would be a configuration this rule cannot judge, and it refuses (fail closed) by throwing
   * into the rule's own catch.
   */
  private Bytes32 roundFreeMessage(final BlockHeader parent) {
    return PqAnchorProducer.anchorSealMessage(
            config, parent.getNumber(), parent.getHash().getBytes(), 0)
        .orElseThrow(
            () ->
                new IllegalStateException(
                    "no anchor-form commit message for parent " + parent.getNumber()));
  }

  /**
   * AERE 1(b) (2026-10-01): R2 for the v3 (one-round) certificate, through {@link
   * PqAnchorV3#judgeSeals}, the same pure function the producer's self-check and decidedBy call. R2
   * demands K_eff from the schedule (decision H6: not Q; Q is asked by the consumers that claim
   * "decided"). The empty v3 is valid only where K_eff = 0 (H5). The round is not compared with
   * element 3 of the parent or of this header: it is bound by the message (M_r).
   */
  private boolean judgeV3(
      final long number,
      final BlockHeader parent,
      final BftExtraData extraData,
      final ProtocolContext protocolContext) {
    if (extraData.getCertificateRound().isEmpty()) {
      LOG.warn(
          "AERE PQ ANCHOR (R2): block {} REJECTED - {}: at or above H_r={} the header carries no v3"
              + " certificate.",
          number,
          PqAnchorV3.V3_02,
          config.commitRoundBlock());
      return false;
    }
    final PqAnchorV3.Certificate certificate =
        new PqAnchorV3.Certificate(
            extraData.getCertificateRound().getAsInt(), extraData.getHybridSeals());
    final HybridSealSupport hybrid = HybridSealSupport.instance();
    final Set<String> namedSchemes = new HashSet<>();
    final Set<String> requiredSchemes = new HashSet<>();
    hybrid
        .schedule()
        .ifPresent(
            sch -> {
              namedSchemes.addAll(sch.schemesAt(parent.getNumber()));
              requiredSchemes.addAll(sch.schemesRequiredForAnchor(number, config.anchorBlock()));
            });
    namedSchemes.remove(SealSchemes.FALCON_512.id());
    requiredSchemes.remove(SealSchemes.FALCON_512.id());
    final long p = parent.getNumber();
    // D2: the HISTORY doors at the parent's height, as in v1 and v2; one factory shared with the producer's
    // self-check and with decidedBy (1(b), review of step 4)
    final PqAnchorV3.Signers signers =
        PqAnchorV3.historicSigners(
            registry,
            p,
            () ->
                protocolContext
                    .getConsensusContext(BftContext.class)
                    .getValidatorProvider()
                    .getValidatorsForBlock(parent));
    final PqAnchorV3.Verdict verdict =
        PqAnchorV3.judgeSeals(
            config,
            number,
            parent.getHash().getBytes(),
            certificate,
            config.minSealsAt(number),
            namedSchemes,
            requiredSchemes,
            signers);
    if (!verdict.accepted()) {
      LOG.warn("AERE PQ ANCHOR (R2): block {} REJECTED - {}", number, verdict.describe());
      return false;
    }
    LOG.debug(
        "AERE PQ ANCHOR (R2): block {} accepted with a v3 certificate of round {} over parent {}"
            + " ({} verified Falcon member(s), K={}, schemes={}).",
        number,
        certificate.round(),
        p,
        verdict.falconMembers(),
        config.minSealsAt(number),
        requiredSchemes);
    return true;
  }

  private boolean acceptAsWrittenInsideLapse(final BlockHeader header, final long number) {
    try {
      final BftExtraData extraData = extraDataCodec.decodeRaw(header.getExtraData());
      final List<FalconSeal> certificate = List.copyOf(extraData.getFalconSeals());
      if (!PqAnchor.hasDistinctNonNegativeIndices(certificate)) {
        LOG.warn(
            "AERE PQ ANCHOR (R2): block {} REJECTED - it falls inside the historical range {} in "
                + "which the anchor rules were not in force, but its certificate repeats a "
                + "validator index or carries a negative one, which no header of that range does.",
            number,
            PqAnchorLapse.windowCovering(config.chainId(), number).orElse(null));
        return false;
      }
      LOG.debug(
          "AERE PQ ANCHOR (R2): block {} accepted as written with {} seal(s); it falls inside the "
              + "historical range {} in which neither the threshold nor the ordering was in force.",
          number,
          certificate.size(),
          PqAnchorLapse.windowCovering(config.chainId(), number).orElse(null));
      return true;
    } catch (final Exception e) {
      LOG.warn(
          "AERE PQ ANCHOR (R2): block {} REJECTED - it falls inside a historical unenforced range "
              + "but its extraData could not be decoded: {}",
          number,
          e.toString());
      return false;
    }
  }

  /**
   * AERE D-078: hand the parent's validator set to {@link FalconSealSupport} so its registry-
   * coverage report is about the height the chain is actually at. Swallows everything: a rule that
   * rejected a header because a diagnostic threw would be a worse defect than the one this repairs.
   *
   * @param parent the parent header
   * @param protocolContext the protocol context
   */
  private void observeValidatorsForDiagnostics(
      final BlockHeader parent, final ProtocolContext protocolContext) {
    try {
      final Collection<Address> validators =
          protocolContext
              .getConsensusContext(BftContext.class)
              .getValidatorProvider()
              .getValidatorsForBlock(parent);
      if (validators != null && !validators.isEmpty()) {
        FalconSealSupport.instance().observeValidators(parent.getNumber(), validators);
      }
    } catch (final Exception e) {
      LOG.debug(
          "AERE PQ ANCHOR (R2): validator-set observation skipped at parent {}: {}",
          parent.getNumber(),
          e.toString());
    }
  }

  @Override
  public boolean includeInLightValidation() {
    return false;
  }

  @Override
  public String toString() {
    return "PqAnchorSeals(attached, full, "
        + (config.everActive() ? "H=" + config.anchorBlock() : "INACTIVE")
        + ", registry="
        + registry
        + ")";
  }
}
