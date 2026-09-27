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
package org.hyperledger.besu.controller;

import org.hyperledger.besu.consensus.common.bft.AerePqHeaderSeal;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.eth.sync.PropagatedBlockAdoptionGate;

import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-412 (2026-09-26), Rule C, the consensus-aware implementation of {@link
 * PropagatedBlockAdoptionGate.Gate}.
 *
 * <p>A validator does not ADOPT, as the new canonical head, a block that arrived by propagation at the
 * tip of its own consensus height unless it holds a post-quantum COMMIT quorum for that exact block
 * hash - the Falcon-512 commit seals it heard on AIP-21 Commit messages, re-verified now against the
 * anchored registry. From H_hdr the header carries only the proposer's single seal, so a valid header no
 * longer proves quorum agreement; that agreement lives in the seal cache, and a single-key forgery has
 * none. The block stays VALID (this is fork choice, not validation), so:
 *
 * <ul>
 *   <li>Below H_hdr the gate is inert (the header's ECDSA committed-seals rule already proves a quorum).
 *   <li>A reader (not in the validator set) is not gated: it hears no commit seals, so it could never
 *       clear the gate and would stall; its canonicity is Rule B, out of this milestone's scope.
 *   <li>The sync downloader is a different code path and does not consult this gate, so a validator that
 *       fell behind catches up freely and only rejoins the gated tip once it hears commits again.
 * </ul>
 *
 * <p>The quorum proof is cryptographic: each cached seal is re-verified with Falcon over {@link
 * PqAnchor#commitMessage} (the exact message a commit seal signs from the anchor form, which holds at
 * every height at or above H_hdr), and only distinct verified signer indexes are counted, so junk in the
 * cache cannot forge the proof. To clear the gate an adversary would need the commit quorum's distinct
 * Falcon signatures over the block's commit message - which is exactly the agreement D-412 shows a single
 * key cannot produce.
 */
public class PqTipAdoptionGate implements PropagatedBlockAdoptionGate.Gate {

  private static final Logger LOG = LoggerFactory.getLogger(PqTipAdoptionGate.class);

  /** Verifies one Falcon seal over the commit message of a block; injectable for tests. */
  @FunctionalInterface
  public interface SealVerifier {
    /**
     * Verify.
     *
     * @param blockNumber the height
     * @param validatorIndex the signer index in the anchored registry
     * @param message the commit message that was signed
     * @param signature the Falcon signature
     * @return true iff it verifies against the key bound at that height
     */
    boolean verify(long blockNumber, int validatorIndex, Bytes message, Bytes signature);
  }

  private final ValidatorProvider validatorProvider;
  private final Address localEcdsaAddress;
  private final long chainId;
  private final PqSealCache cache;
  private final SealVerifier verifier;

  /**
   * Production wiring.
   *
   * @param validatorProvider the validator provider (the set at a height; ids from H_id, addresses below)
   * @param localEcdsaAddress this node's ECDSA address (from its node key)
   * @param chainId the chain id every commit message carries
   */
  public PqTipAdoptionGate(
      final ValidatorProvider validatorProvider, final Address localEcdsaAddress, final long chainId) {
    this(
        validatorProvider,
        localEcdsaAddress,
        chainId,
        PqSealCache.instance(),
        (n, i, m, s) -> PqSignerRegistry.falconSealSupport().verifyAtHistoric(n, i, m, s));
  }

  /**
   * Full wiring, for tests.
   *
   * @param validatorProvider the validator provider
   * @param localEcdsaAddress this node's ECDSA address
   * @param chainId the chain id
   * @param cache the seal cache to read
   * @param verifier the seal verifier
   */
  PqTipAdoptionGate(
      final ValidatorProvider validatorProvider,
      final Address localEcdsaAddress,
      final long chainId,
      final PqSealCache cache,
      final SealVerifier verifier) {
    this.validatorProvider = validatorProvider;
    this.localEcdsaAddress = localEcdsaAddress;
    this.chainId = chainId;
    this.cache = cache;
    this.verifier = verifier;
  }

  @Override
  public boolean mayAdopt(final BlockHeader header, final BlockHeader parent) {
    final long h = header.getNumber();
    // Below H_hdr the header still carries a quorum of ECDSA committed seals, whose upstream rule
    // already refuses a single-key block; nothing to add here.
    if (!AerePqHeaderSeal.active(h)) {
      return true;
    }
    final Collection<Address> validators = validatorProvider.getValidatorsForBlock(parent);
    if (validators == null || validators.isEmpty()) {
      return true;
    }
    // Only a validator hears commit seals; a reader would never clear the gate, so it is not gated
    // (its canonicity is Rule B). isLocal matches this node as an ECDSA address OR its v3 id, so it is
    // correct below H_id (addresses) and from stage 5 (ids), where the set carries ids.
    boolean localIsValidator = false;
    for (final Address v : validators) {
      if (AerePqIdentity.isLocal(v, localEcdsaAddress)) {
        localIsValidator = true;
        break;
      }
    }
    if (!localIsValidator) {
      return true;
    }
    final int quorum = BftHelpers.calculateRequiredValidatorQuorum(validators.size());
    if (quorum <= 0) {
      return true;
    }
    final Bytes32 message = PqAnchor.commitMessage(chainId, h, header.getHash().getBytes());
    final List<FalconSeal> heard = cache.sealsFor(h, header.getHash());
    final Set<Integer> verified = new HashSet<>();
    for (final FalconSeal seal : heard) {
      if (seal == null || seal.getValidatorIndex() < 0 || seal.getSignature() == null) {
        continue;
      }
      try {
        if (verifier.verify(h, seal.getValidatorIndex(), message, seal.getSignature())) {
          verified.add(seal.getValidatorIndex());
        }
      } catch (final RuntimeException e) {
        // a seal this node cannot judge is not counted; never a pass
        LOG.debug("AERE D-412: seal of index {} for block {} could not be verified ({})", seal.getValidatorIndex(), h, e.toString());
      }
    }
    final boolean ok = verified.size() >= quorum;
    if (!ok) {
      LOG.info(
          "AERE D-412: propagated block {} at tip height {} holds {} verified post-quantum commit "
              + "seal(s), quorum is {}; NOT adopting it via propagation - this node's own consensus "
              + "decides this height.",
          header.getHash(),
          h,
          verified.size(),
          quorum);
    }
    return ok;
  }
}
