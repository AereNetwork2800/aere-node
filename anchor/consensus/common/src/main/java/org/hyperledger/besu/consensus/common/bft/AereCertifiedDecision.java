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

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.function.Function;
import java.util.function.LongPredicate;

import org.apache.tuweni.bytes.Bytes32;

/**
 * AERE teza Q3 / D-470 (2026-10-01, proiectul 1(a) din PROIECT-PASUL3-BLOCANTE-2026-10-01.md): the ONE
 * answer to "which block does this anchor's certificate prove decided?", read by the decided head's
 * wiring (Q3), by the finalized tags (B1) and by the restart (the finalized tag is taken only when it is
 * this answer). Marker: AERE-Q3-BUNIC.
 *
 * <p><b>Why not the parent.</b> The post-quantum commit seal signs M(b) =
 * keccak(RLP["AERE-PQ-COMMIT-1", chainId, n, hash(b)]), which carries NO round, and an honest QBFT
 * validator may commit the same block in two rounds and then another block. So K seals over the parent
 * p do not show that p was decided, for ANY K (Teorema 1; measured on today's code by
 * AereRoundFreeCertificateTest, RAPORT-RF1.md). What f + 1 seals of distinct members of the set that
 * decides p DO show, when every honest validator runs rule D from H_ev (it commits a block only over its
 * decided head): at least one honest member committed p, so p's parent was its decided head, so p's
 * parent is decided (Teorema 3). Hence:
 *
 * <ul>
 *   <li><b>below H_hdr</b>: the anchor's own header carries the ECDSA committed seals of ONE round (the
 *       upstream rule, checked at import), so the anchor was decided and so was its PARENT. This is the
 *       finalized tag of today, unchanged below H_hdr;
 *   <li><b>from H_hdr</b>: the GRANDPARENT, and only when the parent p is at or above H_ev (rule D governs
 *       the commits on p), the anchor is outside every named lapse window ({@link PqAnchorLapse}: rules
 *       off, or the threshold lowered; all of them on 2800 and far below any H_hdr, so the check costs
 *       nothing and keeps a future window out by construction), and at least f + 1 DISTINCT members of the set that decides p carry a
 *       Falcon-512 seal over M(p) that verifies NOW against the registry at p's height (the seals are
 *       re-verified here, never trusted from the import: a block stored by another route, or a lapse,
 *       must not count); f from the size of that set. Keff (the configured threshold) plays no part: what
 *       proves is the number of verified members, not the number asked for;
 *   <li>otherwise nothing.
 * </ul>
 *
 * <p><b>From H_r (1(b), 2026-10-01, marker AERE-R1B-PARINTE-Q).</b> The anchor's certificate is v3:
 * every seal signs M_r(p), with the round r inside the message, so Q verified distinct members of the
 * set that decides p show that p was decided in round r: the PARENT, with no H_ev and no rule D; with
 * fewer than Q but at least f + 1 (from H_hdr, p >= H_ev) the grandparent as above; and no ECDSA branch
 * at all at a >= H_r. See {@link #decidedByV3}.
 *
 * <p>What this does NOT give below H_r: the adversary of AIP-22 (every classical key) is not covered,
 * since the argument rests on the decided heads of honest validators, and those rest on Q1, whose round
 * is bound by the ECDSA commit seal only (RF2, D-470); 1(b) puts the round inside the post-quantum seal
 * (the founder said "da" on 2026-10-01), and the parent rule above is that answer from H_r.
 */
public final class AereCertifiedDecision {

  private final PqAnchorConfig config;
  private final BftExtraDataCodec codec;
  private final PqSignerRegistry registry;
  private final Function<BlockHeader, Collection<Address>> setDeciding;
  private final LongPredicate headerSealActive;
  private final long activationHeight;

  /**
   * The decision of one node.
   *
   * @param config the anchor configuration (anchor heights, chain id)
   * @param codec decodes a header's extra data (the certificate)
   * @param registry the Falcon registry the seals are verified against, at the parent's height
   * @param setDeciding the validators that decide a block (production: getValidatorsForBlock)
   * @param headerSealActive whether a height is at or above H_hdr (production: AerePqHeaderSeal::active)
   * @param activationHeight H_ev of rule D, or {@link AerePqIdentity#NEVER}
   */
  public AereCertifiedDecision(
      final PqAnchorConfig config,
      final BftExtraDataCodec codec,
      final PqSignerRegistry registry,
      final Function<BlockHeader, Collection<Address>> setDeciding,
      final LongPredicate headerSealActive,
      final long activationHeight) {
    this.config = Objects.requireNonNull(config, "config");
    this.codec = Objects.requireNonNull(codec, "codec");
    this.registry = Objects.requireNonNull(registry, "registry");
    this.setDeciding = Objects.requireNonNull(setDeciding, "setDeciding");
    this.headerSealActive = Objects.requireNonNull(headerSealActive, "headerSealActive");
    this.activationHeight = activationHeight;
  }

  /**
   * f + 1 of a set of this size: the number of distinct members whose seals show that at least one
   * honest member committed the block.
   *
   * @param setSize the size of the set that decides the block
   * @return f + 1
   */
  public static int threshold(final int setSize) {
    return (setSize - 1) / 3 + 1;
  }

  /**
   * The block this anchor's certificate proves decided, or empty.
   *
   * @param chain where the anchor's parent is looked up (canonical or fork)
   * @param anchor the header of a stored block
   * @return below H_hdr the parent, from H_hdr the grandparent (see the class), or empty
   */
  public Optional<AereDecidedHead.Decided> decidedBy(
      final Blockchain chain, final BlockHeader anchor) {
    try {
      final long a = anchor.getNumber();
      if (!config.anchorAppliesAt(a)) {
        return Optional.empty();
      }
      final BftExtraData extra = codec.decodeRaw(anchor.getExtraData());
      if (!AerePqFinalityTags.carriesCertificate(extra)) {
        return Optional.empty();
      }
      if (config.certificateFormAt(a) == PqAnchorConfig.CertificateForm.V3) {
        return decidedByV3(chain, anchor, extra);
      }
      if (!headerSealActive.test(a)) {
        return Optional.of(new AereDecidedHead.Decided(a - 1L, anchor.getParentHash()));
      }
      if (PqAnchorLapse.windowCovering(config.chainId(), a).isPresent()) {
        return Optional.empty();
      }
      final Optional<BlockHeader> parent = chain.getBlockHeader(anchor.getParentHash());
      if (parent.isEmpty() || parent.get().getNumber() != a - 1L) {
        return Optional.empty();
      }
      final BlockHeader p = parent.get();
      if (p.getNumber() < activationHeight || p.getNumber() < 1L) {
        return Optional.empty();
      }
      final Collection<Address> set = setDeciding.apply(p);
      if (set == null || set.isEmpty()) {
        return Optional.empty();
      }
      if (verifiedMembers(p, extra, set) < threshold(set.size())) {
        return Optional.empty();
      }
      return Optional.of(new AereDecidedHead.Decided(p.getNumber() - 1L, p.getParentHash()));
    } catch (final RuntimeException e) {
      return Optional.empty();
    }
  }

  /**
   * AERE-R1B-PARINTE-Q (1(b), section 3.1 B, 2026-10-01): the answer at an anchor a >= H_r, whose
   * certificate is v3 (every seal over M_r(p) of ONE round r, the round inside the signed message).
   *
   * <ul>
   *   <li>m >= Q(|set(p)|) verified distinct members of the set that decides p: the PARENT (Teorema 2: a
   *       quorum of one round committed p in that round, so p was decided; neither H_ev nor rule D is
   *       needed);
   *   <li>otherwise, from H_hdr, with p >= H_ev and m >= f + 1: the GRANDPARENT (Teorema 3 holds with M_r
   *       too: an honest member committed p, so p's parent was its decided head);
   *   <li>otherwise nothing. There is NO ECDSA branch at a >= H_r: a v3 anchor below H_hdr whose seals
   *       do not reach Q proves nothing, even though its header carries the ECDSA committed seals.
   * </ul>
   *
   * <p>The seals are counted by {@link PqAnchorV3#verifiedFalconMembers}, through the same message and
   * the same historic registry doors as R2, and re-verified here: never trusted from the import. The
   * empty v3 certificate (K_eff = 0, decision H5) counts 0 and proves nothing.
   */
  private Optional<AereDecidedHead.Decided> decidedByV3(
      final Blockchain chain, final BlockHeader anchor, final BftExtraData extra) {
    final long a = anchor.getNumber();
    final OptionalInt round = extra.getCertificateRound();
    if (round.isEmpty()) {
      return Optional.empty();
    }
    if (PqAnchorLapse.windowCovering(config.chainId(), a).isPresent()) {
      return Optional.empty();
    }
    final Optional<BlockHeader> parent = chain.getBlockHeader(anchor.getParentHash());
    if (parent.isEmpty() || parent.get().getNumber() != a - 1L) {
      return Optional.empty();
    }
    final BlockHeader p = parent.get();
    if (p.getNumber() < 1L) {
      return Optional.empty();
    }
    final Collection<Address> set = setDeciding.apply(p);
    if (set == null || set.isEmpty()) {
      return Optional.empty();
    }
    final int m = verifiedMembersOfRound(p, extra, set, round.getAsInt());
    if (m >= BftHelpers.calculateRequiredValidatorQuorum(set.size())) {
      return Optional.of(new AereDecidedHead.Decided(p.getNumber(), p.getHash()));
    }
    if (headerSealActive.test(a)
        && p.getNumber() >= activationHeight
        && m >= threshold(set.size())) {
      return Optional.of(new AereDecidedHead.Decided(p.getNumber() - 1L, p.getParentHash()));
    }
    return Optional.empty();
  }

  /**
   * How many DISTINCT members of {@code set} carry, in a v3 certificate of round r, a Falcon-512 seal
   * over M_r(p) that verifies against the registry at p's height. Through {@link
   * PqAnchorV3#verifiedFalconMembers}, the function R2's doors share (1(b), section 3.1 B).
   *
   * @param p the anchor's parent
   * @param extra the anchor's decoded extra data (v3: the rows are the hybrid list)
   * @param set the set that decides p
   * @param round the certificate's round
   * @return the number of verified distinct members of that round
   */
  public int verifiedMembersOfRound(
      final BlockHeader p, final BftExtraData extra, final Collection<Address> set, final int round) {
    final long pn = p.getNumber();
    return PqAnchorV3.verifiedFalconMembers(
        config,
        pn,
        p.getHash().getBytes(),
        new PqAnchorV3.Certificate(round, extra.getHybridSeals()),
        PqAnchorV3.historicSigners(registry, pn, () -> set));
  }

  /**
   * How many DISTINCT members of {@code set} carry, in the certificate, a Falcon-512 seal over M(p) that
   * verifies against the registry at p's height (v1: the Falcon list; v2: the Falcon rows of the
   * scheme-tagged list). A seal of an index bound to no one, to a non-member, to a member already
   * counted, or that does not verify, counts for nothing. Below H_r only (the v3 anchors go through
   * {@link #verifiedMembersOfRound}); the message is COMMIT-1, taken since 2026-10-01 from the one place.
   *
   * @param p the anchor's parent
   * @param extra the anchor's decoded extra data
   * @param set the set that decides p
   * @return the number of verified distinct members
   */
  public int verifiedMembers(
      final BlockHeader p, final BftExtraData extra, final Collection<Address> set) {
    final List<FalconSeal> falcon = new ArrayList<>(extra.getFalconSeals());
    for (final SchemeSeal s : extra.getHybridSeals()) {
      if (s.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
        falcon.add(new FalconSeal(s.getValidatorIndex(), s.getSignature()));
      }
    }
    final Bytes32 message =
        PqAnchorProducer.roundFreeMessage(config.chainId(), p.getNumber(), p.getHash().getBytes());
    final Set<Address> members = new HashSet<>();
    for (final FalconSeal seal : falcon) {
      final Address who = registry.addressForIndexAtHistoric(p.getNumber(), seal.getValidatorIndex());
      if (who == null || !set.contains(who) || members.contains(who)) {
        continue;
      }
      if (registry.verifyAtHistoric(
          p.getNumber(), seal.getValidatorIndex(), message, seal.getSignature())) {
        members.add(who);
      }
    }
    return members.size();
  }

  /**
   * The answer as a function over one chain (what the wiring and the tags are handed).
   *
   * @param chain the chain
   * @return anchor header -> the block it proves decided
   */
  public Function<BlockHeader, Optional<AereDecidedHead.Decided>> over(final Blockchain chain) {
    return h -> decidedBy(chain, h);
  }
}
