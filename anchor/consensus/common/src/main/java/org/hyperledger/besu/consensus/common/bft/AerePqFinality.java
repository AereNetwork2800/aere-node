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

import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.datatypes.Address;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * AERE AIP-22 stage 4 (plan 9.6.8): from H_fin ({@code aere.pq.finalityBlock}) the ECDSA signature of a
 * consensus message's envelope is no longer a criterion. The author of a message is the post-quantum id
 * of the row its seal's index names in the v3 epoch in force at the message's height, and ONLY once that
 * seal VERIFIES: a PROPOSAL, PREPARE or ROUND-CHANGE seal over its own domain, through the same verifier
 * the seal layers use; a COMMIT's index only when it names the id of the commit seal's signer (the commit
 * layer, armed at or below H_fin by AERE-PQC-FIN-02, judges the seal itself). The envelope's recovered
 * ECDSA address is not read for authorship, so a validator may sign the envelope with any secp256k1 key.
 * Anything else at or above H_fin has no author ({@link #NO_AUTHOR}, never in a set).
 *
 * <p>WHY HERE AND NOT ONLY IN THE LAYERS (read in the code 2026-09-23 ~18:02Z): QbftController relays a message
 * as soon as its author is in the set, BEFORE the layers judge it. An author read from an unverified
 * index would let anyone make every validator relay garbage in any validator's name; before H_fin that
 * needed a validator's ECDSA key. The layers keep judging exactly as before.
 *
 * <p>Requires the post-quantum identity (stage 3) and the keys read from the v3 epochs (stage 3b):
 * H_fin must be at or above H_k, else startup is refused (AERE-PQC-FIN-01). Unset: never, which is
 * every chain today.
 */
public final class AerePqFinality {

  /** The system property naming H_fin. */
  public static final String PROPERTY = "aere.pq.finalityBlock";

  /** The author of a message that cannot have one from H_fin (no seal, or an index with no row). */
  public static final Address NO_AUTHOR = Address.ZERO;

  /** Verifies a Falcon seal of a registry index at a height (the seal layers' verifier in production). */
  @FunctionalInterface
  public interface SealVerifier {
    /**
     * Whether the seal verifies.
     *
     * @param height the message's height
     * @param index the seal's registry index
     * @param message the message the seal signs
     * @param signature the seal's signature
     * @return true when it verifies under that index's key
     */
    boolean verify(long height, int index, Bytes message, Bytes signature);
  }

  private static volatile long finalityBlock = AerePqIdentity.NEVER;
  private static volatile long chainId;
  private static volatile SealVerifier verifier = (h, i, m, s) -> false;

  /**
   * AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 "The verification memo"): the memo of positive verdicts, consulted only for a
   * message of height H_e or above. It receives the verifier it stands in front of, so a miss is the verification itself.
   */
  @FunctionalInterface
  public interface VerificationMemo {
    /**
     * Verifies through the memo.
     *
     * @param height the message's height
     * @param index the registry index the seal names
     * @param message the preimage
     * @param signature the complete signature bytes
     * @param inner the verifier (a miss calls it, a positive verdict of it may be remembered)
     * @return the verdict
     */
    boolean verify(long height, int index, Bytes message, Bytes signature, SealVerifier inner);
  }

  private static volatile VerificationMemo memo;
  // E11 (2026-11-11): the verifier installed (the seal layers' in production); the field `verifier` above is the one the call sites
  // use, this one in front of the memo from H_e (memoized), so the lines of the call sites stay as the old mutants anchor them
  private static volatile SealVerifier installedVerifier = (h, i, m, s) -> false;
  // E11 (2026-11-11; AIP-22 10.8 step 3, "the generation under which its outer seals verified"): grows at every install of the
  // verifier, so a verdict held across an install is not used (the memo and the held messages read it)
  private static final AtomicLong GENERATION = new AtomicLong();

  private AerePqFinality() {}

  /**
   * Arms H_fin (tests and the startup path).
   *
   * @param hFin H_fin, or {@link AerePqIdentity#NEVER}
   * @param chain the chain id every seal message carries
   * @param sealVerifier the verifier of the seal layers
   */
  public static void install(final long hFin, final long chain, final SealVerifier sealVerifier) {
    if (hFin != AerePqIdentity.NEVER) {
      final long keysFrom =
          AerePqIdentity.installed().map(AerePqIdentity.Config::keysFrom).orElse(AerePqIdentity.NEVER);
      if (keysFrom == AerePqIdentity.NEVER || hFin < keysFrom) {
        throw new IllegalStateException(
            "AERE-PQC-FIN-01: "
                + PROPERTY
                + "="
                + hFin
                + " needs the post-quantum identity and the keys read from the v3 epochs (aere.pq.registryV3.keysFrom)"
                + " at or below it (keysFrom "
                + (keysFrom == AerePqIdentity.NEVER ? "unset" : Long.toString(keysFrom))
                + ")");
      }
      if (chain <= 0 || sealVerifier == null) {
        throw new IllegalStateException(
            "AERE-PQC-FIN-01: "
                + PROPERTY
                + "="
                + hFin
                + " needs the chain id (aere.pq.chainId) and a seal verifier: every author it gives is a verified seal");
      }
    }
    finalityBlock = hFin;
    chainId = chain;
    installedVerifier = sealVerifier == null ? (h, i, m, s) -> false : sealVerifier;
    verifier = memoized(installedVerifier);
    GENERATION.incrementAndGet();
  }

  /**
   * AERE stage E (b), E11 (2026-11-11; AIP-22 10.8): installs the memo of positive verdicts (null: no memo, every verification
   * runs). Below H_e the memo is never consulted.
   *
   * @param verificationMemo the memo, or null
   */
  public static void installMemo(final VerificationMemo verificationMemo) {
    memo = verificationMemo;
    verifier = memoized(installedVerifier);
  }

  /**
   * AERE stage E (b), E11 (2026-11-11): the generation of the verifier, grown at every {@link #install}.
   *
   * @return the generation
   */
  public static long verifierGeneration() {
    return GENERATION.get();
  }

  /**
   * AERE stage E (b), E11: the verifier the call sites use: from H_e through the memo when one is installed, below H_e (and with no
   * memo) the installed verifier itself.
   *
   * @param inner the installed verifier
   * @return the verifier of the call sites
   */
  private static SealVerifier memoized(final SealVerifier inner) {
    return (height, index, message, signature) -> verifyThroughMemo(height, index, message, signature, inner);
  }

  /**
   * AERE stage E (b), review of E11 (finding MEDIU 1, written 2026-11-12; AIP-22 10.8 "the same bytes are not verified twice on one
   * node"): the one door of a Falcon-512 verification of a consensus message's seal on this node. From H_e (the message's height) it
   * goes through the memo when one is installed; below H_e, and with no memo, the verifier given runs as today. The receive path
   * gives the installed verifier ({@link #memoized}); the FULL-PQ validation layers (PqProposalEnforcement, PqRoundChangeEnforcement,
   * PqPrepareEnforcement), armed on chain 2800 far below H_fin, give their registry's verifyAtOwnHead, so a seal the receive path
   * verified at H_e is not verified again when the height manager validates the message (before this, every Prepare, Proposal and
   * RoundChange seal of the height in progress, nested ones included, was verified twice on a fleet node).
   *
   * <p>One memo for both is sound: its key holds the key itself (the hash of the v3 key the index names at that height, the preimage
   * and the complete signature bytes), and from H_k the production verifier of the layers reads exactly that key
   * (FalconSealSupport.keyAt, AerePqIdentity.v3KeyAt); every H_e is at or above H_fin (AERE-PQC-E-01) and H_fin at or above H_k
   * (AERE-PQC-FIN-01). A positive verdict of those bytes under that key is the layer's verdict too; a negative one is never kept.
   *
   * @param height the message's height
   * @param index the registry index the seal names
   * @param message the preimage
   * @param signature the complete signature bytes
   * @param inner the verifier that runs on a miss (or always, below H_e and with no memo)
   * @return the verdict
   */
  public static boolean verifyThroughMemo(
      final long height, final int index, final Bytes message, final Bytes signature, final SealVerifier inner) {
    final VerificationMemo m = memo;
    if (m != null && AerePqEcdsaFree.active(height)) {
      return m.verify(height, index, message, signature, inner);
    }
    return inner.verify(height, index, message, signature);
  }

  /**
   * H_fin as armed on this node.
   *
   * @return H_fin, or {@link AerePqIdentity#NEVER} when unset
   */
  public static long finalityBlock() {
    return finalityBlock;
  }

  /**
   * AERE stage E (b), E09 (2026-11-09; AIP-22 10.5, 10.7): the chain id this class verifies every seal under, so the emitter
   * computes WIRE-1 from the SAME value the receivers verify it with ({@link #authorFromWireSeal}): one value for both sides.
   *
   * @return the chain id, or 0 when the regime is not installed (then nothing verifies, and nothing is emitted from H_e)
   */
  public static long chainId() {
    return chainId;
  }

  /** Disarms (tests, and the startup path with H_fin unset). */
  public static void uninstall() {
    finalityBlock = AerePqIdentity.NEVER;
    chainId = 0;
    // AERE stage E (b), review of E11 (finding 4, written 2026-11-12; D-200): the installed verifier and the memo go too, so an
    // installMemo after this (the controller builder's order: installFromSystemProperties, which uninstalls with H_fin unset, then
    // installMemo) cannot bring back a verifier installed before, and an install after it does not find the memo of before
    installedVerifier = (h, i, m, s) -> false;
    memo = null;
    verifier = (h, i, m, s) -> false;
  }

  /**
   * Arms from {@link #PROPERTY}; unset means never. Call after the identity is installed.
   *
   * @param chain the chain id of the anchor configuration (aere.pq.chainId)
   */
  public static void installFromSystemProperties(final long chain) {
    final String v = System.getProperty(PROPERTY);
    if (v == null || v.isBlank()) {
      uninstall();
      return;
    }
    final long h;
    try {
      h = Long.parseLong(v.trim());
    } catch (final NumberFormatException e) {
      throw new IllegalStateException("AERE-PQC-FIN-01: " + PROPERTY + "='" + v + "' is not a height", e);
    }
    final PqSignerRegistry layers = PqSignerRegistry.falconSealSupport();
    install(h, chain, layers::verifyAtOwnHead);
  }

  /**
   * Whether the post-quantum seal is the author of messages at this height.
   *
   * @param height the message's height
   * @return true from H_fin when armed
   */
  public static boolean active(final long height) {
    return height >= finalityBlock;
  }

  /**
   * The author of a message from H_fin: the id of its seal's index at the message's height, once the
   * seal verifies (a COMMIT: once the index names the commit seal signer's id).
   *
   * @param payload the message payload
   * @param height the message's height
   * @return the id, or {@link #NO_AUTHOR}
   */
  public static Address authorFromSeal(final Payload payload, final long height) {
    if (!(payload instanceof PqSealed sealed)) {
      return NO_AUTHOR;
    }
    final Optional<FalconSeal> seal = sealed.getFalconSeal();
    if (seal.isEmpty()) {
      return NO_AUTHOR;
    }
    // AERE stage E (b), E07 (2026-11-08; AIP-22 10.4 (b)): from H_e a commit's commit seal field holds 65 zero bytes and is
    // never recovered, and its author is the row its WIRE seal verified under (authorFromWireSeal); its own seals give none
    if (sealed.commitVote() && AerePqEcdsaFree.active(height)) {
      return NO_AUTHOR;
    }
    final int index = seal.get().getValidatorIndex();
    final Optional<Address> id = AerePqIdentity.v3IdAt(height, index);
    if (id.isEmpty()) {
      return NO_AUTHOR;
    }
    try {
      final Optional<Address> commitSigner = sealed.commitSealSigner();
      if (commitSigner.isPresent()) {
        return id.get().equals(AerePqIdentity.author(commitSigner.get(), height)) ? id.get() : NO_AUTHOR;
      }
      final Optional<Bytes32> message = sealed.pqSealMessage(chainId);
      if (message.isEmpty()) {
        return NO_AUTHOR;
      }
      return verifier.verify(height, index, message.get(), seal.get().getSignature())
          ? id.get()
          : NO_AUTHOR;
    } catch (final RuntimeException e) {
      // a seal we cannot judge authors nothing: "cannot judge" is never a pass
      return NO_AUTHOR;
    }
  }

  /**
   * AERE stage E (b), E07 (2026-11-08; AIP-22 10.4 (b), 10.5): the author of a message of height {@code height} >= H_e by its
   * WIRE seal: the id of the row its Falcon-512 seal's index names in the v3 epoch in force at that height, and only once the wire
   * seal VERIFIES under that row's key over WIRE-1 of E ({@link AereWireSeal#wire1}), through the same verifier as every other
   * seal of this class. The wire seal carries no index: it speaks for the row of the message's own Falcon-512 seal (one index per
   * message). Anything else has no author ({@link #NO_AUTHOR}). For a Proposal, RoundChange or Prepare the caller requires in
   * addition the message's own seal ({@link #authorFromSeal}); for a Commit this is the whole authorship, and COMMIT-2 with the
   * extras is judged at counting (AereVoteCounts).
   *
   * @param payload the outer payload
   * @param height its height (H_e or above)
   * @param messageCode the sub-protocol code (0x12..0x15)
   * @param e the bytes E of the outer message (its slot replaced by 0x80)
   * @param wireSeal the slot as received
   * @return the id, or {@link #NO_AUTHOR}
   */
  public static Address authorFromWireSeal(
      final Payload payload, final long height, final int messageCode, final Bytes e, final Bytes wireSeal) {
    if (!(payload instanceof PqSealed sealed) || !active(height) || wireSeal == null || wireSeal.isEmpty()) {
      return NO_AUTHOR;
    }
    final Optional<FalconSeal> seal = sealed.getFalconSeal();
    if (seal.isEmpty()) {
      return NO_AUTHOR;
    }
    final int index = seal.get().getValidatorIndex();
    final Optional<Address> id = AerePqIdentity.v3IdAt(height, index);
    if (id.isEmpty()) {
      return NO_AUTHOR;
    }
    try {
      return verifier.verify(height, index, AereWireSeal.wire1(chainId, messageCode, e), wireSeal)
          ? id.get()
          : NO_AUTHOR;
    } catch (final RuntimeException ex) {
      // a seal we cannot judge authors nothing: "cannot judge" is never a pass
      return NO_AUTHOR;
    }
  }

  /**
   * AERE stage E (b), E04 (2026-11-04; AIP-22 10.6 entry 13, the D-227 pending store): whether the Falcon-512 seal of a late
   * Commit of round {@code round} for the block with this on-chain hash verifies as the producer would verify it (M_r, from H_r).
   * The controller asks it BEFORE the seal may take a pending place, so a copy of A's late commit relabelled with another round,
   * or carrying garbage seal bytes, no longer pushes A's honest entries out of its quota or takes A's slot first. It CALLS the
   * seal cache's own judge ({@code PqSealCache.verifiesAsTheProducerDoes}), it does not copy it.
   *
   * @param blockNumber the height of the block
   * @param onchainBlockHash the on-chain (round-independent) hash of that block
   * @param round the round of the Commit
   * @param seal the Falcon-512 seal
   * @return true only when the seal verifies at that round over that block
   */
  public static boolean lateCommitSealVerifies(
      final long blockNumber,
      final org.hyperledger.besu.datatypes.Hash onchainBlockHash,
      final int round,
      final FalconSeal seal) {
    return PqSealCache.verifiesAsTheProducerDoes(
        blockNumber,
        onchainBlockHash,
        round,
        SealSchemes.FALCON_512.wireId(),
        seal.getValidatorIndex(),
        seal.getSignature());
  }
}
