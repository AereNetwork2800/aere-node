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
 * found, as section 4(c) requires. The change itself is in patches/0003-aere-pq-anchor.patch.
 */
package org.hyperledger.besu.consensus.qbft.core.payload;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.rlp.RLPException;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.util.Objects;
import java.util.Optional;
import java.util.StringJoiner;

import org.apache.tuweni.bytes.Bytes;

/**
 * The Commit payload.
 *
 * <p>AERE hybrid PQC extension: a Commit payload MAY carry an OPTIONAL parallel Falcon-512 seal, so
 * that every validator's post-quantum seal over the commit hash is GOSSIPED alongside the decisive
 * ECDSA commit seal on the same message. The Falcon seal is appended only when present, so a
 * Falcon-less Commit encodes byte-for-byte identically to upstream Besu. When present, the whole
 * payload (including the Falcon seal) is covered by the author's ECDSA signature, binding the
 * claimed Falcon validator index to the sender's identity.
 *
 * <p>AERE FIX-MALEABILITATE: this payload has exactly ONE valid encoding for a given value. See
 * {@link #readFrom(RLPInput)}.
 */
public class CommitPayload extends QbftPayload {
  private static final int TYPE = QbftV1.COMMIT;
  private final ConsensusRoundIdentifier roundIdentifier;
  private final Hash digest;
  private final SECPSignature commitSeal;
  private final Optional<FalconSeal> falconSeal;

  /**
   * Instantiates a new Commit payload (no Falcon seal).
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the commit seal
   */
  public CommitPayload(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal) {
    this(roundIdentifier, digest, commitSeal, Optional.empty());
  }

  /**
   * Instantiates a new Commit payload with an optional parallel Falcon-512 seal.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the ECDSA commit seal (decisive)
   * @param falconSeal the optional parallel post-quantum Falcon seal over the same commit hash
   */
  public CommitPayload(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal,
      final Optional<FalconSeal> falconSeal) {
    this.roundIdentifier = roundIdentifier;
    this.digest = digest;
    this.commitSeal = commitSeal;
    this.falconSeal = falconSeal == null ? Optional.empty() : falconSeal;
  }

  /**
   * Read from rlp input and return commit payload.
   *
   * <p>AERE FIX-MALEABILITATE: this decoder is STRICTLY CANONICAL. The payload is taken as an
   * isolated RLP item, decoded, re-encoded, and the re-encoding must reproduce the received bytes
   * exactly. Anything else is rejected.
   *
   * <p>Why canonical and not forward-tolerant. A Commit is an AUTHENTICATED consensus message:
   * {@code SignedData.create} recovers the author from {@link QbftPayload#hashForSignature()},
   * which is computed from the RE-ENCODED payload, not from the bytes that arrived. Any input the
   * decoder silently ignores therefore does not change the recovered author, so one genuine Commit
   * can be rewritten into several distinct byte strings that all still authenticate to the original
   * validator. QBFT itself is not fooled, because it deduplicates Commits by AUTHOR, so no vote can
   * be forged, stolen or double counted. The gossip layer is, because it deduplicates by message
   * CONTENT. Tolerating ignorable input is therefore purely a message amplification channel into
   * consensus, and it buys nothing in return, for the reason in the next paragraph.
   *
   * <p>What forward tolerance does NOT buy, stated correctly. An earlier version of this method
   * ended both lists with {@code leaveListLenient()} and claimed that this generation of nodes
   * "can never be made to discard a Commit by a newer peer". That claim was FALSE. Consider a
   * future binary that appends a MEANINGFUL element to this payload: it signs over ITS OWN
   * encoding, which includes that element. This binary would skip the element, re-encode WITHOUT
   * it, obtain a different {@code hashForSignature}, ecrecover a different address, and drop the
   * Commit anyway, as coming from a non-validator. Leniency only moves the discard from RLP
   * decoding to author validation; it does not prevent it. The only thing that actually lets an old
   * binary keep accepting a new peer's Commits is for the new peer NOT to change the signed bytes,
   * which is exactly what the attachment gate in {@code FalconSealSupport} enforces.
   *
   * <p>Consequence for future format changes: adding any element to this payload is a CONSENSUS
   * BREAKING change and must be rolled out behind a height gate, never by relying on old nodes to
   * ignore it.
   *
   * @param rlpInput the rlp input
   * @return the commit payload
   * @throws RLPException if the received bytes are not the unique canonical encoding of the payload
   */
  public static CommitPayload readFrom(final RLPInput rlpInput) {
    // Take the payload as a self-contained RLP item so the EXACT bytes received for it are
    // available for the canonicality check below. This also advances the enclosing input past the
    // payload, exactly as the previous enterList/leaveList pair did.
    final RLPInput payloadRlp = rlpInput.readAsRlp();
    final Bytes received = payloadRlp.raw();

    payloadRlp.enterList();
    final ConsensusRoundIdentifier roundIdentifier = readConsensusRound(payloadRlp);
    final Hash digest = Payload.readDigest(payloadRlp);
    final SECPSignature commitSeal =
        payloadRlp.readBytes(SignatureAlgorithmFactory.getInstance()::decodeSignature);

    // AERE hybrid PQC: an OPTIONAL parallel Falcon-512 seal [index, sig] may follow the ECDSA seal.
    // A Falcon-less commit ends the list here and decodes to Optional.empty().
    Optional<FalconSeal> falconSeal = Optional.empty();
    if (!payloadRlp.isEndOfCurrentList()) {
      payloadRlp.enterList();
      final int idx = payloadRlp.readIntScalar();
      final Bytes sig = payloadRlp.readBytes();
      payloadRlp.leaveList();
      falconSeal = Optional.of(new FalconSeal(idx, sig));
    }
    payloadRlp.leaveList();

    final CommitPayload payload = new CommitPayload(roundIdentifier, digest, commitSeal, falconSeal);

    // AERE FIX-MALEABILITATE: exactly one encoding is accepted for a given payload value. This
    // catches everything the RLP reader itself would tolerate, including any element the decode
    // path above does not consume, and any encoding difference the reader does not consider an
    // error. Cheap: one re-encode of a message that is already about to be keccak hashed for
    // signature recovery.
    final Bytes reencoded = payload.encoded();
    if (!reencoded.equals(received)) {
      throw new RLPException(
          "Non-canonical Commit payload encoding: received "
              + received.size()
              + " bytes, canonical form is "
              + reencoded.size()
              + " bytes");
    }

    return payload;
  }

  @Override
  public void writeTo(final RLPOutput rlpOutput) {
    rlpOutput.startList();
    writeConsensusRound(rlpOutput);
    rlpOutput.writeBytes(digest.getBytes());
    rlpOutput.writeBytes(commitSeal.encodedBytes());
    // AERE hybrid PQC: append the parallel Falcon seal only when present, so a Falcon-less commit is
    // byte-identical to upstream Besu. The author's ECDSA signature covers this element.
    // This method defines THE canonical encoding: readFrom rejects anything that does not
    // reproduce byte for byte what this method writes.
    if (falconSeal.isPresent()) {
      final FalconSeal fs = falconSeal.get();
      rlpOutput.startList();
      rlpOutput.writeIntScalar(fs.getValidatorIndex());
      rlpOutput.writeBytes(fs.getSignature());
      rlpOutput.endList();
    }
    rlpOutput.endList();
  }

  @Override
  public int getMessageType() {
    return TYPE;
  }

  /**
   * Gets digest.
   *
   * @return the digest
   */
  public Hash getDigest() {
    return digest;
  }

  /**
   * Gets commit seal.
   *
   * @return the commit seal
   */
  public SECPSignature getCommitSeal() {
    return commitSeal;
  }

  /**
   * Gets the optional parallel post-quantum Falcon seal.
   *
   * @return the Falcon seal if this commit carried one, otherwise empty
   */
  public Optional<FalconSeal> getFalconSeal() {
    return falconSeal;
  }

  @Override
  public ConsensusRoundIdentifier getRoundIdentifier() {
    return roundIdentifier;
  }

  @Override
  public boolean equals(final Object o) {
    if (this == o) {
      return true;
    }
    if (o == null || getClass() != o.getClass()) {
      return false;
    }
    final CommitPayload that = (CommitPayload) o;
    return Objects.equals(roundIdentifier, that.roundIdentifier)
        && Objects.equals(digest, that.digest)
        && Objects.equals(commitSeal, that.commitSeal)
        && Objects.equals(falconSeal, that.falconSeal);
  }

  @Override
  public int hashCode() {
    return Objects.hash(roundIdentifier, digest, commitSeal, falconSeal);
  }

  @Override
  public String toString() {
    return new StringJoiner(", ", CommitPayload.class.getSimpleName() + "[", "]")
        .add("roundIdentifier=" + roundIdentifier)
        .add("digest=" + digest)
        .add("commitSeal=" + commitSeal)
        .add("falconSeal=" + falconSeal)
        .toString();
  }
}
