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
 * <p>The set is the one that decides the block being adopted, set(h), from its own header; the quorum and the
 * question whether this node is a validator at all are asked of that set (corrected 2026-10-09: the set of the
 * parent's height was read until then, one block off after every vote).
 *
 * <p>The quorum proof is cryptographic: each cached seal is re-verified with Falcon over {@link
 * PqAnchor#commitMessage} (the exact message a commit seal signs from the anchor form, which holds at
 * every height at or above H_hdr), and only distinct verified signer indexes are counted, so junk in the
 * cache cannot forge the proof. To clear the gate an adversary would need the commit quorum's distinct
 * Falcon signatures over the block's commit message - which is exactly the agreement D-412 shows a single
 * key cannot produce.
 *
 * <p><b>OBSERVE by default, since D-419 (2026-09-27).</b> Measured on testnet 28001: validator
 * aere-testnet@1 spent five seconds importing its own 3,366-transaction block, missed the commit messages of
 * the next height, and this gate then refused the block the other four had decided - 226 times over 1 h 45
 * min - while its own consensus climbed to round 10 and could never decide that height again, and the sync
 * downloader never engaged ({@code eth_syncing=false} 4,000 blocks behind). The third bullet above was the
 * premise, and it did not hold. Meanwhile the one scenario the gate was written for had been measured on
 * 2026-09-26 WITHOUT the gate: honest validators holding the honest block at the tip did not adopt the forged
 * one (0 of 3), because the honest block wins the race; the real D-412 exposure is readers and catch-up,
 * which Rule B1 (finality tags) and the anchor bound (PqAnchorSealsRule) cover. So the gate now defaults to
 * OBSERVE: it computes exactly the same verdict and logs every block it WOULD refuse ({@value
 * #OBSERVE_MARKER}), and adopts it. ENFORCE ({@value #PROPERTY_MODE}=enforce or {@value #ENV_MODE}=enforce)
 * keeps the old behaviour and must be asked for; it has no release condition yet, so it can wedge a validator
 * that missed a height. A safe release needs evidence one key cannot forge (a certified anchor above the
 * refused block), not a timeout: a proposer that stays silent and waits for the timeout is the D-412 attack.
 */
public class PqTipAdoptionGate implements PropagatedBlockAdoptionGate.Gate {

  private static final Logger LOG = LoggerFactory.getLogger(PqTipAdoptionGate.class);

  /** System property selecting the gate mode: {@code enforce} or {@code observe} (the default). */
  public static final String PROPERTY_MODE = "aere.d412.adoptionGate";

  /** Environment twin of {@link #PROPERTY_MODE}. */
  public static final String ENV_MODE = "AERE_D412_ADOPTION_GATE";

  /** Logged, in observe mode, for every propagated block the enforce mode would have refused. */
  public static final String OBSERVE_MARKER = "AERE D-412 OBSERVE: would NOT adopt";

  /**
   * Whether the configuration asks for ENFORCE. Anything other than {@code enforce} (after trimming, any
   * case), including nothing at all, is OBSERVE: enforcing must be an explicit request.
   *
   * @param property the system property value, possibly null
   * @param env the environment value, possibly null
   * @return true only for an explicit enforce
   */
  static boolean enforceRequested(final String property, final String env) {
    final String v = property != null && !property.isBlank() ? property : env;
    if (v == null || v.isBlank()) {
      return false;
    }
    final String m = v.trim().toLowerCase(java.util.Locale.ROOT);
    if (!m.equals("enforce") && !m.equals("observe")) {
      LOG.warn(
          "AERE D-412: unknown adoption gate mode '{}' ({} / {}); using OBSERVE", m, PROPERTY_MODE, ENV_MODE);
    }
    return m.equals("enforce");
  }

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
  private final boolean enforce;
  private final java.util.function.LongPredicate stage5Active;
  private final java.util.function.BiFunction<Long, Integer, Address> memberAt;
  private final java.util.concurrent.atomic.AtomicLong wouldRefuse =
      new java.util.concurrent.atomic.AtomicLong();

  /**
   * Production wiring; the mode comes from {@link #PROPERTY_MODE} / {@link #ENV_MODE} (OBSERVE unless
   * enforce is asked for).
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
        (n, i, m, s) -> PqSignerRegistry.falconSealSupport().verifyAtHistoric(n, i, m, s),
        enforceRequested(System.getProperty(PROPERTY_MODE), System.getenv(ENV_MODE)),
        AerePqHeaderSeal::active);
  }

  /**
   * Full wiring, for tests.
   *
   * @param validatorProvider the validator provider
   * @param localEcdsaAddress this node's ECDSA address
   * @param chainId the chain id
   * @param cache the seal cache to read
   * @param verifier the seal verifier
   * @param enforce true to refuse (ENFORCE), false to log and adopt (OBSERVE)
   * @param stage5Active whether a height is at or above H_hdr (production: {@link AerePqHeaderSeal#active})
   */
  PqTipAdoptionGate(
      final ValidatorProvider validatorProvider,
      final Address localEcdsaAddress,
      final long chainId,
      final PqSealCache cache,
      final SealVerifier verifier,
      final boolean enforce,
      final java.util.function.LongPredicate stage5Active) {
    this(
        validatorProvider,
        localEcdsaAddress,
        chainId,
        cache,
        verifier,
        enforce,
        stage5Active,
        (n, i) -> PqSignerRegistry.falconSealSupport().addressForIndexAtHistoric(n, i));
  }

  /**
   * Full wiring with the member door (1(b), review of step 4), for tests.
   *
   * @param validatorProvider the validator provider
   * @param localEcdsaAddress this node's ECDSA address
   * @param chainId the chain id
   * @param cache the seal cache to read
   * @param verifier the seal verifier
   * @param enforce true to refuse (ENFORCE), false to log and adopt (OBSERVE)
   * @param stage5Active whether a height is at or above H_hdr
   * @param memberAt the member a registry index is bound to at a height (from H_r - 1 a round counts members)
   */
  PqTipAdoptionGate(
      final ValidatorProvider validatorProvider,
      final Address localEcdsaAddress,
      final long chainId,
      final PqSealCache cache,
      final SealVerifier verifier,
      final boolean enforce,
      final java.util.function.LongPredicate stage5Active,
      final java.util.function.BiFunction<Long, Integer, Address> memberAt) {
    this.validatorProvider = validatorProvider;
    this.localEcdsaAddress = localEcdsaAddress;
    this.chainId = chainId;
    this.cache = cache;
    this.verifier = verifier;
    this.enforce = enforce;
    this.stage5Active = stage5Active;
    this.memberAt = memberAt;
  }

  /**
   * Whether this gate refuses (ENFORCE) or only logs (OBSERVE).
   *
   * @return true in ENFORCE mode
   */
  public boolean isEnforcing() {
    return enforce;
  }

  /**
   * How many propagated blocks this gate judged without a post-quantum commit quorum (refused in ENFORCE,
   * logged and adopted in OBSERVE).
   *
   * @return the count since start
   */
  public long wouldRefuseCount() {
    return wouldRefuse.get();
  }

  @Override
  public boolean mayAdopt(final BlockHeader header, final BlockHeader parent) {
    final long h = header.getNumber();
    // Below H_hdr the header still carries a quorum of ECDSA committed seals, whose upstream rule
    // already refuses a single-key block; nothing to add here.
    if (!stage5Active.test(h)) {
      return true;
    }
    // 1(b) step 11 (2026-10-09, besu-consens/R1): the set, the quorum and "is this node a validator" are those of the
    // block BEING ADOPTED, set(h), read from its own header (the block reaches the gate already validated, and the QBFT
    // validators rule binds that list to getValidatorsAfterBlock(parent)); AereGetPqFinality reads the block it
    // describes the same way. getValidatorsForBlock(parent) is set(p), the set of the height BELOW: until this date the
    // gate read it, so after a decisive vote in p (on 2800: 18,083,403 voted 0xd38cb62a in, 9 -> 10) it judged h with
    // the old Q (6 instead of 7, or 7 instead of 6 after a removal) and gated the node that left instead of the one
    // that joined. Measured by PqTipAdoptionGateSetTest with a provider that answers by the header's number; the
    // mocks with any() could not tell the two sets apart.
    final Collection<Address> validators = validatorProvider.getValidatorsForBlock(header);
    if (validators == null || validators.isEmpty()) {
      return true;
    }
    // Only a validator hears commit seals; a reader would never clear the gate, so it is not gated
    // (its canonicity is Rule B). isLocal matches this node as local() names it AT THE HEIGHT of the block
    // judged (D-571): its address below H_id, its v3 id from it, by the link in force at that height.
    boolean localIsValidator = false;
    for (final Address v : validators) {
      if (AerePqIdentity.isLocal(v, localEcdsaAddress, header.getNumber())) {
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
    // AERE 1(b) (2026-10-01, section 3.1 I): each round on its own, over the message of that round, and the
    // MAXIMUM over rounds is compared with the quorum; seals of different rounds are never added up. Below H_r the
    // store holds one record per block and the message is COMMIT-1, as before (through the one place).
    final boolean roundBound =
        org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.commitSealFormAt(
                org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.config(), h)
            == org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.CommitSealForm.ROUND_BOUND;
    if (roundBound) {
      // review of step 4: Commits of rounds r > 0 heard without the proposal are moved under their round first
      org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.resolvePendingFor(header);
    }
    Set<Integer> verified = new HashSet<>();
    for (final java.util.Map.Entry<Integer, org.hyperledger.besu.consensus.common.bft.PqSealCache.RoundSeals> round :
        cache.roundsFor(h, header.getHash()).entrySet()) {
      final java.util.Optional<Bytes32> message =
          roundBound
              ? org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.roundBoundMessage(
                  chainId, h, round.getKey(), header.getHash().getBytes())
              : java.util.Optional.of(
                  org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.roundFreeMessage(
                      chainId, h, header.getHash().getBytes()));
      if (message.isEmpty()) {
        continue;
      }
      final Set<Integer> ofRound = new HashSet<>();
      final Set<Address> membersOfRound = new HashSet<>();
      for (final FalconSeal seal : round.getValue().falcon()) {
        if (seal == null || seal.getValidatorIndex() < 0 || seal.getSignature() == null) {
          continue;
        }
        try {
          // review of step 4: from H_r - 1 a round counts DISTINCT ELIGIBLE MEMBERS of the set (as R2 and decidedBy);
          // below H_r the count of before, call by call (L1)
          Address who = null;
          if (roundBound) {
            who = memberAt.apply(h, seal.getValidatorIndex());
            if (who == null || !validators.contains(who) || membersOfRound.contains(who)) {
              continue;
            }
          }
          if (verifier.verify(h, seal.getValidatorIndex(), message.get(), seal.getSignature())) {
            ofRound.add(seal.getValidatorIndex());
            if (who != null) {
              membersOfRound.add(who);
            }
          }
        } catch (final RuntimeException e) {
          // a seal this node cannot judge is not counted; never a pass
          LOG.debug("AERE D-412: seal of index {} for block {} could not be verified ({})", seal.getValidatorIndex(), h, e.toString());
        }
      }
      if (ofRound.size() > verified.size()) {
        verified = ofRound;
      }
    }
    final boolean ok = verified.size() >= quorum;
    if (ok) {
      return true;
    }
    wouldRefuse.incrementAndGet();
    if (!enforce) {
      // D-419: OBSERVE. Same verdict, recorded, and the block is adopted as before the gate existed.
      LOG.info(
          "{} propagated block {} at tip height {}: it holds {} verified post-quantum commit seal(s), "
              + "quorum is {}; adopting it (observe mode, D-419).",
          OBSERVE_MARKER,
          header.getHash(),
          h,
          verified.size(),
          quorum);
      return true;
    }
    LOG.info(
        "AERE D-412: propagated block {} at tip height {} holds {} verified post-quantum commit "
            + "seal(s), quorum is {}; NOT adopting it via propagation - this node's own consensus "
            + "decides this height.",
        header.getHash(),
        h,
        verified.size(),
        quorum);
    return false;
  }
}
