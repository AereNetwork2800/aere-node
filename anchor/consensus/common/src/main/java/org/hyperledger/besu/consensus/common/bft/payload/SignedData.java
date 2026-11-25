/*
 * Copyright ConsenSys AG.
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
 * found, as section 4(c) requires. The change itself is in patches/0008-aere-pq-aip22.patch.
 */
package org.hyperledger.besu.consensus.common.bft.payload;

import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.math.BigInteger;
import java.util.Objects;
import java.util.StringJoiner;

import org.apache.tuweni.bytes.Bytes;

/**
 * The type Signed data.
 *
 * @param <M> the type parameter of Payload
 */
public class SignedData<M extends Payload> implements Authored {

  private static final BigInteger HALF_CURVE_ORDER =
      SignatureAlgorithmFactory.getInstance().getHalfCurveOrder();

  private final Address sender;
  private final SECPSignature signature;
  // AERE stage E (b), E07 (2026-11-08; AIP-22 10.5): the slot as read from H_e, an opaque byte string (the wire seal, or 65 zero
  // bytes); null below H_e and in every IBFT message, whose slot is the ECDSA signature above
  private final Bytes aereSlot;
  private final M unsignedPayload;

  /**
   * Create signed data.
   *
   * @param <T> the type parameter
   * @param payload the payload
   * @param signature the signature
   * @return the signed data
   * @throws IllegalArgumentException if the signature is invalid or does not recover to an address
   */
  public static <T extends Payload> SignedData<T> create(
      final T payload, final SECPSignature signature) {
    final Hash msgHash = payload.hashForSignature();
    // AERE AIP-22 stage 3: from H_id the author is the post-quantum id of the signer's v3 row
    // AERE AIP-22 stage 4: from H_fin the author is the id of the row the message's post-quantum seal index names, and the
    // envelope's ECDSA signature is not read for authorship (a message without a post-quantum seal has no author then)
    final long aereHeight = payload.getRoundIdentifier().getSequenceNumber();
    return new SignedData<>(
        payload,
        AerePqFinality.active(aereHeight)
            ? AerePqFinality.authorFromSeal(payload, aereHeight)
            : AerePqIdentity.author(Util.signatureToAddress(signature, msgHash), aereHeight),
        signature);
  }

  private SignedData(final M unsignedPayload, final Address sender, final SECPSignature signature) {
    if (!(signature.getS().compareTo(HALF_CURVE_ORDER) <= 0)) {
      throw new IllegalArgumentException("Signature is invalid");
    }
    // Util.signatureToAddress returns null when the signature does not recover. Signed entries
    // embedded in other messages (prepares, round changes) are not covered by the outer signature,
    // and the author is later looked up in natural-ordering sets that throw on null, so reject it
    // here, while the message is decoded and before it is validated or gossiped.
    if (sender == null) {
      throw new IllegalArgumentException("Signature does not recover to an address");
    }
    this.unsignedPayload = unsignedPayload;
    this.sender = sender;
    this.signature = signature;
    this.aereSlot = null;
  }

  private SignedData(final M unsignedPayload, final Address sender, final Bytes stageESlot) {
    this.unsignedPayload = unsignedPayload;
    this.sender = sender;
    this.signature = null;
    this.aereSlot = stageESlot;
  }

  /**
   * AERE stage E (b), E07 (2026-11-08; AIP-22 10.5): the signed data of a message of height at or above H_e as read, its slot
   * an opaque byte string, with NO author: the carrier gives it one only after its outer seals verified
   * ({@code AereStageEMessages}); never an ECDSA recovery.
   *
   * @param <T> the type parameter
   * @param payload the payload
   * @param slot the slot as read
   * @return the signed data, without an author
   */
  public static <T extends Payload> SignedData<T> aereUnverified(final T payload, final Bytes slot) {
    return new SignedData<>(payload, AerePqFinality.NO_AUTHOR, slot);
  }

  /**
   * AERE stage E (b), E07: the same signed data of stage E with the author its outer seals verified under.
   *
   * @param author the verified author
   * @return the signed data with that author
   */
  public SignedData<M> aereWithAuthor(final Address author) {
    if (!aereStageE()) {
      throw new IllegalStateException("AERE E07: only a stage-E signed data takes its author after decoding");
    }
    return new SignedData<>(unsignedPayload, author, aereSlot);
  }

  /**
   * AERE stage E (b), E07: whether the slot was read as the opaque string of stage E (the payload height at or above H_e).
   *
   * @return true from H_e
   */
  public boolean aereStageE() {
    return aereSlot != null;
  }

  /**
   * AERE stage E (b), E07: the slot as it is written (the opaque string from H_e, the encoded ECDSA signature below).
   *
   * @return the slot bytes
   */
  public Bytes aereSlot() {
    return aereStageE() ? aereSlot : signature.encodedBytes();
  }

  @Override
  public Address getAuthor() {
    return sender;
  }

  /**
   * Gets payload.
   *
   * @return the payload
   */
  public M getPayload() {
    return unsignedPayload;
  }

  /**
   * Write to.
   *
   * @param output the output
   */
  public void writeTo(final RLPOutput output) {
    output.startList();
    unsignedPayload.writeTo(output);
    output.writeBytes(aereSlot());
    output.endList();
  }

  /**
   * Encode.
   *
   * @return the bytes
   */
  public Bytes encode() {
    final BytesValueRLPOutput rlpEncode = new BytesValueRLPOutput();
    writeTo(rlpEncode);
    return rlpEncode.encoded();
  }

  @Override
  public boolean equals(final Object o) {
    if (this == o) {
      return true;
    }
    if (o == null || getClass() != o.getClass()) {
      return false;
    }
    final SignedData<?> that = (SignedData<?>) o;
    return Objects.equals(sender, that.sender)
        && Objects.equals(signature, that.signature)
        && Objects.equals(aereSlot, that.aereSlot)
        && Objects.equals(unsignedPayload, that.unsignedPayload);
  }

  @Override
  public int hashCode() {
    return aereSlot == null
        ? Objects.hash(sender, signature, unsignedPayload)
        : Objects.hash(sender, aereSlot, unsignedPayload);
  }

  @Override
  public String toString() {
    return new StringJoiner(", ", SignedData.class.getSimpleName() + "[", "]")
        .add("sender=" + sender)
        .add("signature=" + (aereSlot == null ? signature : aereSlot))
        .add("unsignedPayload=" + unsignedPayload)
        .toString();
  }
}
