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

import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqHeaderSeal;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftBlockHashing;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BftExtraDataCodec;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.blockcreation.BftProposerSelector;
import org.hyperledger.besu.consensus.common.bft.headervalidationrules.BftCommitSealsValidationRule;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.AttachedBlockHeaderValidationRule;

import java.util.Collection;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AIP-22 stage 5: the seal rule of a header. Below H_hdr it IS the upstream rule (a quorum of ECDSA
 * committed seals of the parent's validators), unchanged. From H_hdr a header is admitted iff its ECDSA
 * committed-seal element is EMPTY, its seventh element carries the proposer's Falcon-512 seal, the seal's
 * index names the header's {@code coinbase} (an id) in the v3 epoch in force at its height, and the seal
 * verifies over the PROPOSAL message recomputed from the stored header (chain id, height, the round in
 * element 3, the proposal digest, i.e. the committed-seal hash of the header). Finality stays with the
 * anchors (AIP-22 section 4); this rule is what admits a header between them.
 *
 * <p>AERE D-406 (2026-09-25, measured on testnet 28001): a block PREPARED in one round and not
 * committed before its timer is RE-PROPOSED unchanged in a later round r by the proposer of round r
 * (QBFT's locked value; only element 3 changes, the coinbase stays the builder's), and every node seals
 * the header with the accepted proposal's seal, which is the round-r proposer's. Requiring the coinbase
 * refused every such header on every node: block 3,314,873 stood 128 s (rounds 1 to 4 refused with
 * "a seal cannot vouch for another proposer", round 5 was the builder's own turn again, N = 5); at
 * N = 10 the same wait is ten rounds, and with the builder down after the prepare it does not end. So
 * the seal's id must be the coinbase OR, at a round above zero, the proposer of the round in element 3
 * as upstream's proposer selection computes it from the parent's proposer (its coinbase) and the
 * header's own validator list (the set after the parent, which BftValidatorsValidationRule enforces).
 * Every header the old rule admitted is admitted unchanged; the new branch only runs where it refused.
 */
public class PqHeaderSealRule implements AttachedBlockHeaderValidationRule {

  private static final Logger LOG = LoggerFactory.getLogger(PqHeaderSealRule.class);

  private final AttachedBlockHeaderValidationRule belowHdr;
  private final BftExtraDataCodec codec;
  private final long chainId;
  private final AerePqFinality.SealVerifier verifier;

  /**
   * The rule.
   *
   * @param belowHdr the rule below H_hdr (upstream's committed seals rule in production)
   * @param codec the extraData codec
   * @param chainId the chain id every seal message carries
   * @param verifier the seal verifier (the anchor rules' historic door in production)
   */
  public PqHeaderSealRule(
      final AttachedBlockHeaderValidationRule belowHdr,
      final BftExtraDataCodec codec,
      final long chainId,
      final AerePqFinality.SealVerifier verifier) {
    this.belowHdr = belowHdr;
    this.codec = codec;
    this.chainId = chainId;
    this.verifier = verifier;
  }

  /**
   * The fleet's rule: upstream's committed seals rule below H_hdr, the verifier of the header rules above.
   *
   * @param chainId the chain id
   * @return the rule
   */
  public static PqHeaderSealRule forFleet(final long chainId) {
    final PqSignerRegistry registry = PqSignerRegistry.falconSealSupport();
    return new PqHeaderSealRule(
        new BftCommitSealsValidationRule(), new QbftExtraDataCodec(), chainId, registry::verifyAtHistoric);
  }

  @Override
  public boolean validate(
      final BlockHeader header, final BlockHeader parent, final ProtocolContext protocolContext) {
    if (!AerePqHeaderSeal.active(header.getNumber())) {
      return belowHdr.validate(header, parent, protocolContext);
    }
    final Optional<String> r = refusal(header, parent);
    r.ifPresent(LOG::info);
    return r.isEmpty();
  }

  /**
   * Why a header at or above H_hdr is refused, if it is, judged WITHOUT its parent: only a seal of the
   * coinbase's index can be admitted (a re-proposed header needs the parent, {@link #refusal(BlockHeader,
   * BlockHeader)}).
   *
   * @param header the header
   * @return the refusal, or empty
   */
  public Optional<String> refusal(final BlockHeader header) {
    return refusal(header, null);
  }

  /**
   * AERE D-406: the proposer of the round in element 3, as upstream's selection computes it (changeEachBlock,
   * as QBFT), from the parent's proposer and the header's validator list. Empty at round 0, without the
   * parent, or when the list cannot seed a selection.
   *
   * @param h the height
   * @param round the round in element 3
   * @param parent the parent header, or null
   * @param validators the header's validator list
   * @return the proposer of that round, or empty
   */
  static Optional<Address> proposerOfRound(
      final long h, final int round, final BlockHeader parent, final Collection<Address> validators) {
    if (round <= 0 || round > MAX_ROUND || parent == null || validators == null || validators.isEmpty()) {
      return Optional.empty();
    }
    try {
      return Optional.of(
          BftProposerSelector.selectProposerForRound(
              new ConsensusRoundIdentifier(h, round),
              parent.getCoinbase(),
              validators,
              true));
    } catch (final RuntimeException e) {
      return Optional.empty();
    }
  }

  /**
   * AERE D-406: the highest round element 3 may carry from H_hdr. No honest round gets near it (the QBFT round timer doubles each
   * round), and it keeps the rotation arithmetic, which upstream does in int, in range. The second client applies the same bound.
   */
  static final int MAX_ROUND = 1024;

  /**
   * AERE D-406: whether {@code coinbase} is the proposer of some round 0..round at this height, i.e. could have BUILT the block
   * (a block is built by the proposer of the round it is first proposed in, and a re-proposal keeps its coinbase). The rotation is
   * periodic in n, so rounds 0..min(round, n - 1) cover the set. The second client has required exactly this since D-331.
   */
  static boolean builtByAProposerUpTo(
      final long h, final int round, final BlockHeader parent, final Collection<Address> validators, final Address coinbase) {
    final int last = Math.min(round, validators.size() - 1);
    for (int r = 0; r <= last; r++) {
      try {
        if (BftProposerSelector.selectProposerForRound(new ConsensusRoundIdentifier(h, r), parent.getCoinbase(), validators, true)
            .equals(coinbase)) {
          return true;
        }
      } catch (final RuntimeException e) {
        return false;
      }
    }
    return false;
  }

  /**
   * Why a header at or above H_hdr is refused, if it is.
   *
   * @param header the header
   * @param parent its parent, or null (then only the coinbase's seal can be admitted)
   * @return the refusal, or empty
   */
  public Optional<String> refusal(final BlockHeader header, final BlockHeader parent) {
    final long h = header.getNumber();
    final BftExtraData ed;
    try {
      ed = codec.decode(header);
    } catch (final RuntimeException e) {
      return Optional.of("AERE PQ HEADER: block " + h + " extraData does not decode: " + e.getMessage());
    }
    if (!ed.getSeals().isEmpty()) {
      return Optional.of(
          "AERE PQ HEADER: block " + h + " carries " + ed.getSeals().size()
              + " ECDSA committed seal(s); from H_hdr " + AerePqHeaderSeal.headerBlock() + " the element MUST be empty");
    }
    if (ed.getPqProposerSeal().isEmpty()) {
      return Optional.of("AERE PQ HEADER: block " + h + " carries no proposer seal (element 6) from H_hdr");
    }
    // AERE D-406: the round bound, and with the parent, the builder: the coinbase is the proposer of some round up to element 3
    if (ed.getRound() < 0 || ed.getRound() > MAX_ROUND) {
      return Optional.of("AERE PQ HEADER: block " + h + " round " + ed.getRound() + " in element 3 is outside 0.." + MAX_ROUND);
    }
    if (parent != null
        && !ed.getValidators().isEmpty()
        && !builtByAProposerUpTo(h, ed.getRound(), parent, ed.getValidators(), header.getCoinbase())) {
      return Optional.of(
          "AERE PQ HEADER: block " + h + " coinbase " + header.getCoinbase() + " is not the proposer of any round 0.."
              + ed.getRound() + " at this height, so it did not build the block");
    }
    final FalconSeal ps = ed.getPqProposerSeal().get();
    final Optional<Address> id = AerePqIdentity.v3IdAt(h, ps.getValidatorIndex());
    if (id.isEmpty()) {
      return Optional.of(
          "AERE PQ HEADER: block " + h + " proposer seal index " + ps.getValidatorIndex() + " names no row of the v3 epoch in force");
    }
    if (!id.get().equals(header.getCoinbase())) {
      // AERE D-406: a re-proposed block carries the seal of the proposer of the round it was committed in
      final Optional<Address> roundProposer = proposerOfRound(h, ed.getRound(), parent, ed.getValidators());
      if (roundProposer.isEmpty() || !roundProposer.get().equals(id.get())) {
        return Optional.of(
            "AERE PQ HEADER: block " + h + " proposer seal of index " + ps.getValidatorIndex() + " (id " + id.get()
                + ") but coinbase " + header.getCoinbase()
                + (ed.getRound() > 0
                    ? roundProposer
                        .map(p -> " and the proposer of round " + ed.getRound() + " is " + p)
                        .orElse(" and the proposer of round " + ed.getRound() + " is not known without the parent")
                    : "")
                + " - a seal cannot vouch for another proposer");
      }
    }
    final Bytes32 message;
    try {
      message =
          PqAnchor.proposalMessage(
              chainId, h, ed.getRound(), new BftBlockHashing(codec).calculateDataHashForCommittedSeal(header).getBytes());
    } catch (final RuntimeException e) {
      return Optional.of("AERE PQ HEADER: block " + h + " proposal message cannot be built: " + e.getMessage());
    }
    final boolean ok;
    try {
      ok = verifier.verify(h, ps.getValidatorIndex(), message, ps.getSignature());
    } catch (final RuntimeException e) {
      return Optional.of("AERE PQ HEADER: block " + h + " proposer seal verification threw: " + e.getMessage());
    }
    return ok
        ? Optional.empty()
        : Optional.of("AERE PQ HEADER: block " + h + " proposer seal of index " + ps.getValidatorIndex() + " does not verify");
  }

  @Override
  public boolean includeInLightValidation() {
    return belowHdr.includeInLightValidation();
  }
}
