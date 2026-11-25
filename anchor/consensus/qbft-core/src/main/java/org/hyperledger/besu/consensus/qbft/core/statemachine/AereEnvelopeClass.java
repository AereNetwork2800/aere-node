/*
 * Copyright contributors to the Aere Network.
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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

import org.apache.tuweni.bytes.Bytes;

/**
 * AERE stage E (b), package E04 (2026-11-04; AIP-22 10.6 entry 9): the ONE envelope-class function of the Besu-derived client,
 * for all four message types, called by every consumer of the class (the future-message buffer {@link AereFutureMessageBuffer},
 * the D-454 pending commits of RoundState {@link AereD454PendingCommits}, the rule-D collector {@link AereDecisionEvidence} and the
 * rule-D raw store {@link AereDecidedConsensus}).
 *
 * <p>The rule (the one of the Nethermind-derived {@code ForeignEnvelope}, with the link inherited by id, AIP-22 10.9): a message is
 * SELF only when its envelope recovers to an address that {@link AerePqIdentity#author} maps, AT THE MESSAGE'S HEIGHT, to the
 * message's verified author; otherwise (another key, an envelope that does not recover, a message with no author) it is FOREIGN.
 *
 * <p>Why one function: until this date the client had two copies of ANOTHER predicate, for Commits only, with identical bodies
 * ({@code AereD454PendingCommits.envelopeOf} and {@code AereDecisionEvidence.envelopeOf}: the envelope signer equal to the signer
 * of the ECDSA commit seal, which a Prepare, Proposal or RoundChange does not carry). For a Commit with an author the two give the
 * same SELF from H_fin (the author is {@code author(S, h)}, S the commit seal's signer, and {@code author(., h)} is injective at one
 * height, so {@code author(E, h)} is the author exactly when E = S). Below H_fin they differ ON PURPOSE: the author is the
 * envelope's, so this function always gives SELF there, where the old one gave FOREIGN when the commit seal was another key's.
 * {@code AereD454PendingCommits} does not run below H_fin ({@code governs}); the rule-D collector classifies without that gate, and
 * the difference only moves the author's own copy between its two classes (written in AIP-22 10.6 entry 9, not taken as an identity).
 *
 * <p>From H_e (stage E) no consumer computes the class (10.6 "From H_e the class is not computed"): the consumers ask {@link
 * #computedAt} first and treat a message of such a height as SELF of its verified author.
 */
public final class AereEnvelopeClass {

  /** The envelope recovers to an address linked, at the message's height, to the message's verified author. */
  public static final int SELF = 0;

  /** Any other envelope: another key, one that does not recover, or a message without an author. */
  public static final int FOREIGN = 1;

  private AereEnvelopeClass() {}

  /**
   * Whether the class is computed for a message of this height: below H_e only (AIP-22 10.6, "From H_e the class is not computed").
   *
   * @param height the height in the message's payload
   * @return true below H_e, and at every height while H_e is unset
   */
  public static boolean computedAt(final long height) {
    return !org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree.active(height);
  }

  /**
   * The envelope class of a message.
   *
   * @param message a decoded QBFT message of any of the four types
   * @return {@link #SELF} or {@link #FOREIGN}; SELF from H_e (the class is not computed there)
   */
  public static int of(final BftMessage<?> message) {
    final SignedData<?> signed = message.getSignedPayload();
    return of(message, signed.encode());
  }

  /**
   * The envelope class of a message whose signed payload is already encoded (saves one encoding on a hot path).
   *
   * @param message a decoded QBFT message of any of the four types
   * @param signedEncoded {@code message.getSignedPayload().encode()}
   * @return {@link #SELF} or {@link #FOREIGN}; SELF from H_e (the class is not computed there)
   */
  public static int of(final BftMessage<?> message, final Bytes signedEncoded) {
    final long height = message.getRoundIdentifier().getSequenceNumber();
    if (!computedAt(height)) {
      return SELF;
    }
    try {
      final RLPInput in = new BytesValueRLPInput(signedEncoded, false);
      in.enterList();
      in.skipNext();
      final SECPSignature envelope = in.readBytes(SignatureAlgorithmFactory.getInstance()::decodeSignature);
      final Address envelopeSigner =
          Util.signatureToAddress(envelope, message.getSignedPayload().getPayload().hashForSignature());
      final Address author = message.getAuthor();
      return AerePqIdentity.author(envelopeSigner, height).equals(author) ? SELF : FOREIGN;
    } catch (final RuntimeException e) {
      return FOREIGN;
    }
  }
}
