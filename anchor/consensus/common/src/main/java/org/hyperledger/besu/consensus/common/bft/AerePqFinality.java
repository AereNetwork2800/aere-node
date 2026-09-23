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
    verifier = sealVerifier == null ? (h, i, m, s) -> false : sealVerifier;
  }

  /**
   * H_fin as armed on this node.
   *
   * @return H_fin, or {@link AerePqIdentity#NEVER} when unset
   */
  public static long finalityBlock() {
    return finalityBlock;
  }

  /** Disarms (tests). */
  public static void uninstall() {
    finalityBlock = AerePqIdentity.NEVER;
    chainId = 0;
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
}
