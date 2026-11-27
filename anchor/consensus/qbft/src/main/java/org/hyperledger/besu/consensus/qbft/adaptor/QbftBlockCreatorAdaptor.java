/*
 * Copyright contributors to Besu.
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
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0003-aere-pq-anchor.patch.
 */
package org.hyperledger.besu.consensus.qbft.adaptor;

import org.hyperledger.besu.consensus.common.bft.BftBlockHashing;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BftExtraDataCodec;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCreator;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.blockcreation.BlockCreator;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderBuilder;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Adaptor class to allow a {@link BlockCreator} to be used as a {@link QbftBlockCreator}. */
public class QbftBlockCreatorAdaptor implements QbftBlockCreator {

  private static final Logger LOG = LoggerFactory.getLogger(QbftBlockCreatorAdaptor.class);

  private final BlockCreator besuBlockCreator;
  private final BftExtraDataCodec bftExtraDataCodec;

  /**
   * Constructs a new QbftBlockCreator
   *
   * @param besuBftBlockCreator the Besu BFT block creator
   * @param bftExtraDataCodec the bftExtraDataCodec used to encode extra data for the new header
   */
  public QbftBlockCreatorAdaptor(
      final BlockCreator besuBftBlockCreator, final BftExtraDataCodec bftExtraDataCodec) {
    this.besuBlockCreator = besuBftBlockCreator;
    this.bftExtraDataCodec = bftExtraDataCodec;
  }

  @Override
  public BlockCreationResult createBlock(
      final long headerTimeStampSeconds, final QbftBlockHeader parentHeader) {
    var blockResult =
        besuBlockCreator.createBlock(
            headerTimeStampSeconds, AdaptorUtil.toBesuBlockHeader(parentHeader));
    return new BlockCreationResult(
        new QbftBlockAdaptor(blockResult.getBlock()), blockResult.getBlockAccessList());
  }

  @Override
  public QbftBlock createSealedBlock(
      final QbftBlock block, final int roundNumber, final Collection<SECPSignature> commitSeals) {
    return createSealedBlock(block, roundNumber, commitSeals, Collections.emptyList());
  }

  /**
   * AIP-22 stage 5: the stage-5 header, from H_hdr. The proposed header's extraData is carried over
   * whole (vanity with the anchor digest, validators, vote, the anchor certificate verbatim) through
   * {@link BftExtraData#withSeals}, so nothing the proposer chose can be dropped here; only the round
   * is set to the commit round, the ECDSA committed seals are EMPTY and element 6 is the proposal's
   * post-quantum seal. Every node seals the same bytes: the header is no longer assembled from what
   * each node heard.
   */
  @Override
  public QbftBlock createSealedBlockWithProposerSeal(
      final QbftBlock block, final int roundNumber, final FalconSeal proposerSeal) {
    final Block besuBlock = AdaptorUtil.toBesuBlock(block);
    final BftExtraData initial = bftExtraDataCodec.decode(AdaptorUtil.toBesuBlockHeader(block.getHeader()));
    final BftExtraData withRound =
        new BftExtraData(
            initial.getVanityData(),
            Collections.emptyList(),
            initial.getVote(),
            roundNumber,
            initial.getValidators(),
            initial.getFalconSeals(),
            initial.getHybridSeals(),
            // AERE 1(b): the v3 round rides along (D-328 discipline: every rebuild carries every field)
            initial.getCertificateRound().orElse(BftExtraData.NO_CERTIFICATE_ROUND),
            initial.getPqProposerSeal());
    final BftExtraData sealed = withRound.withSeals(Collections.emptyList(), Optional.of(proposerSeal));
    final BlockHeader header =
        BlockHeaderBuilder.fromHeader(AdaptorUtil.toBesuBlockHeader(block.getHeader()))
            .extraData(bftExtraDataCodec.encode(sealed))
            .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(bftExtraDataCodec))
            .buildBlockHeader();
    return new QbftBlockAdaptor(new Block(header, besuBlock.getBody()));
  }

  @Override
  public QbftBlock createSealedBlock(
      final QbftBlock block,
      final int roundNumber,
      final Collection<SECPSignature> commitSeals,
      final Collection<FalconSeal> collectedFalconSeals) {
    final Block besuBlock = AdaptorUtil.toBesuBlock(block);
    final QbftBlockHeader initialHeader = block.getHeader();
    final BftExtraData initialExtraData =
        bftExtraDataCodec.decode(AdaptorUtil.toBesuBlockHeader(initialHeader));

    // AERE ANCHOR V2, THE MEASURED TRAP, CLOSED HERE. Above the activation height element 6 is no
    // longer "the seals I heard for THIS block": it is the quorum certificate over the PARENT,
    // CHOSEN BY THE PROPOSER, and vanityData carries its digest D. Every node that seals this block
    // must therefore carry the proposer's bytes across UNCHANGED. The legacy assembly below would
    // overwrite them with what this node heard for the current block, which would leave a header
    // whose vanity D no longer matches its own element 6, i.e. a header this node's own digest rule
    // rejects. So above the activation height the assembler is skipped outright.
    //
    // Note what is NOT done here: no re-verification, no re-selection, no comparison against what
    // this node heard. That is the whole point of V2. The proposer's certificate has already been
    // checked by the header rules on the proposal, and re-deriving it locally is exactly the
    // dependency on "what I heard" that killed the earlier design.
    if (PqAnchorProducer.config().activeAt(initialHeader.getNumber())) {
      final BftExtraData anchoredExtraData =
          new BftExtraData(
              initialExtraData.getVanityData(),
              commitSeals,
              initialExtraData.getVote(),
              roundNumber,
              initialExtraData.getValidators(),
              initialExtraData.getFalconSeals(),
              // AERE ANCHOR V2 (2026-09-03, D-328): the sealed block keeps the proposer's v2 certificate
              // verbatim, exactly as it keeps the v1 one; dropping it here is what stalled the testnet.
              initialExtraData.getHybridSeals(),
              // AERE 1(b): and the round of a v3 certificate, which D3 binds
              initialExtraData.getCertificateRound().orElse(BftExtraData.NO_CERTIFICATE_ROUND));
      final BlockHeader anchoredHeader =
          BlockHeaderBuilder.fromHeader(AdaptorUtil.toBesuBlockHeader(initialHeader))
              .extraData(bftExtraDataCodec.encode(anchoredExtraData))
              .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(bftExtraDataCodec))
              .buildBlockHeader();
      LOG.debug(
          "AERE PQ-ANCHOR: sealed block {} keeping the proposer's {}-seal parent certificate "
              + "verbatim ({} seal(s) heard locally for this block were deliberately ignored)",
          anchoredHeader.getNumber(),
          initialExtraData.getFalconSeals().size(),
          collectedFalconSeals == null ? 0 : collectedFalconSeals.size());
      return new QbftBlockAdaptor(new Block(anchoredHeader, besuBlock.getBody()));
    }

    // Step 1: build the sealed header exactly as upstream, with the decisive ECDSA committed seals
    // and (for now) no Falcon seals. The ECDSA path is byte-for-byte unchanged.
    final BftExtraData sealedExtraData =
        new BftExtraData(
            initialExtraData.getVanityData(),
            commitSeals,
            initialExtraData.getVote(),
            roundNumber,
            initialExtraData.getValidators());

    BlockHeader sealedHeader =
        BlockHeaderBuilder.fromHeader(AdaptorUtil.toBesuBlockHeader(initialHeader))
            .extraData(bftExtraDataCodec.encode(sealedExtraData))
            .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(bftExtraDataCodec))
            .buildBlockHeader();

    // Step 2 (AERE hybrid PQC): assemble a parallel Falcon-512 QUORUM CERTIFICATE from the seals
    // gossiped on the commit messages. Each seal is re-verified against the registry over the SAME
    // commit hash the ECDSA committed seal signs, and de-duplicated by validator index, so the
    // embedded certificate is exactly the set of distinct, valid post-quantum seals. Falcon seals
    // are excluded from every signed pre-image (committed-seal hash and on-chain block hash), so the
    // block hash is identical whether or not the certificate is present. Any failure here leaves the
    // ECDSA-sealed header untouched and valid.
    try {
      final FalconSealSupport pqc = FalconSealSupport.instance();
      final Hash commitHash =
          new BftBlockHashing(bftExtraDataCodec).calculateDataHashForCommittedSeal(sealedHeader);

      // AERE audit fix (AUD-CONSENSUS-1 / -2): restrict the embedded certificate to ELIGIBLE
      // signers (current validators carried in extraData INTERSECT the address-bound registry), so
      // the assembler never embeds a seal the header rule would later reject as ineligible.
      final Set<Address> registered = pqc.registeredValidatorAddresses();
      final Set<Address> eligible = new LinkedHashSet<>();
      for (final Address v : initialExtraData.getValidators()) {
        if (registered.contains(v)) {
          eligible.add(v);
        }
      }

      // AERE DISC 2026-08-08: the interval gate. Measured on chain 2800 the same day: with all
      // seven validators attaching, this assembler wrote FIVE seals into EVERY header, 525 -> 3844
      // bytes, about 200 GB per node per year: weeks of disk on the validators of the time.
      //
      // The anchor producer has had an interval and a cap since 7 August. This assembler, the one
      // that runs BEFORE the activation height, had neither, so the controls were unreachable
      // exactly during the window they were needed. Skipping the whole attach block, rather than
      // assembling and then discarding, also saves the Falcon verification of every heard seal.
      if (!pqc.attachesCertificateAt(sealedHeader.getNumber())) {
        LOG.debug(
            "AERE PQC: block {} is not an attachment height (interval {}), leaving the header "
                + "ECDSA-only at {} bytes",
            sealedHeader.getNumber(),
            pqc.attachInterval().isPresent() ? pqc.attachInterval().getAsInt() : 1,
            sealedHeader.getExtraData().size());
        return new QbftBlockAdaptor(new Block(sealedHeader, besuBlock.getBody()));
      }

      final List<FalconSeal> quorumCert =
          verifiedDistinctSeals(
              pqc,
              sealedHeader.getNumber(),
              commitHash,
              collectedFalconSeals,
              eligible,
              pqc.attachMaxSeals());

      // Fallback self-seal: if nothing was gossiped (e.g. the pre-gossip 3-arg path) but this node
      // can sign AND is itself an eligible signer, attach its own seal so a single-signer
      // certificate is still produced.
      if (quorumCert.isEmpty() && pqc.signingEnabled()) {
        // D2 (2026-08-06): this is the ONE registry question in the stack with no honest height -
        // "am I, right now, an eligible signer", asked before signing with the single private key
        // this process holds. It gets its own name rather than a fabricated height, so that no
        // future reader mistakes it for a verification path. See FalconSealSupport#localSigningAddress.
        final Address self = pqc.localSigningAddress();
        if (self != null && eligible.contains(self)) {
          // AERE FIX-OPRIRE-CONSENS (b): height-gated like every other attachment point.
          final Optional<FalconSeal> selfSeal =
              pqc.sign(sealedHeader.getNumber(), Bytes32.wrap(commitHash.getBytes()));
          selfSeal.ifPresent(quorumCert::add);
        }
      }

      if (!quorumCert.isEmpty()) {
        final BftExtraData hybridExtraData =
            new BftExtraData(
                initialExtraData.getVanityData(),
                commitSeals,
                initialExtraData.getVote(),
                roundNumber,
                initialExtraData.getValidators(),
                quorumCert,
                // the legacy v1 per-block path (history): no scheme-tagged rows, no v3 round
                Collections.emptyList(),
                BftExtraData.NO_CERTIFICATE_ROUND);
        sealedHeader =
            BlockHeaderBuilder.fromHeader(AdaptorUtil.toBesuBlockHeader(initialHeader))
                .extraData(bftExtraDataCodec.encode(hybridExtraData))
                .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(bftExtraDataCodec))
                .buildBlockHeader();
        LOG.debug(
            "AERE PQC: attached Falcon-512 quorum certificate ({} distinct valid seal(s)) to block {}",
            quorumCert.size(),
            sealedHeader.getNumber());
      }
    } catch (final RuntimeException e) {
      LOG.warn(
          "AERE PQC: failed to attach Falcon quorum certificate; keeping ECDSA-only sealed block "
              + "(block still valid and final): {}",
          e.toString());
    }

    final Block sealedBesuBlock = new Block(sealedHeader, besuBlock.getBody());
    return new QbftBlockAdaptor(sealedBesuBlock);
  }

  // D2 (2026-08-06): takes the height of the block being sealed. The seals gathered here are over
  // THIS block's committed-seal hash, so the height is this block's own and is known at the call
  // site. It matters at exactly one moment - a rotation height - where assembling a certificate
  // under the head key set while every validator checks it under the scheduled one produces a block
  // the fleet rejects, with nothing in any log naming the reason.
  private static List<FalconSeal> verifiedDistinctSeals(
      final FalconSealSupport pqc,
      final long blockNumber,
      final Hash commitHash,
      final Collection<FalconSeal> seals,
      final Set<Address> eligible,
      final OptionalInt cap) {
    final List<FalconSeal> out = new ArrayList<>();
    final Set<Address> seen = new LinkedHashSet<>();
    final int limit = cap.orElse(Integer.MAX_VALUE);
    for (final FalconSeal seal : seals) {
      // The cap is read HERE, at the top of each turn, so it counts only seals that have already
      // survived eligibility and Falcon verification below. Placed before verification it would
      // stop at the cap while holding seals that turn out to be bad, and a short certificate made
      // of unchecked seals is worse than a long one. Same ordering, and same reason, as the anchor
      // producer's own cap.
      if (out.size() >= limit) {
        break;
      }
      if (seal == null) {
        continue;
      }
      // Bind each seal to its registered validator address and keep it only if that address is an
      // eligible signer (a current validator with a registered key), de-duplicated by address.
      // D2 (b-v2): the OWN-HEAD door. This is the block this node is sealing right now.
      final Address signer = pqc.addressForIndexAtOwnHead(blockNumber, seal.getValidatorIndex());
      if (signer == null || !eligible.contains(signer) || seen.contains(signer)) {
        continue;
      }
      if (pqc.verifyAtOwnHead(
          blockNumber, seal.getValidatorIndex(), commitHash.getBytes(), seal.getSignature())) {
        seen.add(signer);
        out.add(seal);
      }
    }
    return out;
  }
}
