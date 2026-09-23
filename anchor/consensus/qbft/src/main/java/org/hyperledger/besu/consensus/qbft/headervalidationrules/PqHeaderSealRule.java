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
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.headervalidationrules.BftCommitSealsValidationRule;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.AttachedBlockHeaderValidationRule;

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
    final Optional<String> r = refusal(header);
    r.ifPresent(LOG::info);
    return r.isEmpty();
  }

  /**
   * Why a header at or above H_hdr is refused, if it is.
   *
   * @param header the header
   * @return the refusal, or empty
   */
  public Optional<String> refusal(final BlockHeader header) {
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
    final FalconSeal ps = ed.getPqProposerSeal().get();
    final Optional<Address> id = AerePqIdentity.v3IdAt(h, ps.getValidatorIndex());
    if (id.isEmpty()) {
      return Optional.of(
          "AERE PQ HEADER: block " + h + " proposer seal index " + ps.getValidatorIndex() + " names no row of the v3 epoch in force");
    }
    if (!id.get().equals(header.getCoinbase())) {
      return Optional.of(
          "AERE PQ HEADER: block " + h + " proposer seal of index " + ps.getValidatorIndex() + " (id " + id.get()
              + ") but coinbase " + header.getCoinbase() + " - a seal cannot vouch for another proposer");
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
