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

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqSealed;
import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.rlp.RLPException;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.util.Objects;
import java.util.Optional;
import java.util.StringJoiner;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * The Prepare payload.
 *
 * <p>AERE PQ (2026-08-28), step 1 of PREPARE-SI-ROUNDCHANGE-SUB-PQ-PROIECTARE-2026-08-28: a PREPARE
 * MAY carry an OPTIONAL Falcon-512 seal from its author, appended at the end, exactly as
 * {@code CommitPayload} does. A PREPARE without a seal encodes <b>byte for byte as upstream</b>,
 * and that is precisely the property that lets the binary be rolled onto a live fleet without a
 * flag day.
 *
 * <p><b>NOTHING EMITS SUCH A PREPARE YET.</b> This file only makes the wire capable of carrying one
 * and of refusing a malformed one. Emission is the next step and has its own gate, following the
 * rule paid for at commit: first the binary everywhere, then emission, and only much later
 * enforcement.
 *
 * <p><b>What the seal signs is NOT this file's business</b>, and the design note states it: its own
 * domain {@code AERE-PQ-PREPARE-1} over (chainId, number, ROUND, digest). If it signed the same
 * bytes as a commit seal, a PREPARE seal given honestly could be pasted onto a forged COMMIT and
 * the enforcement there would accept it.
 */
public class PreparePayload extends QbftPayload implements PqSealed {
  private static final int TYPE = QbftV1.PREPARE;
  private final ConsensusRoundIdentifier roundIdentifier;
  private final Hash digest;
  private final Optional<FalconSeal> falconSeal;

  /**
   * Instantiates a new Prepare payload, without a post-quantum seal. Encodes byte-for-byte as
   * upstream Besu.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   */
  public PreparePayload(final ConsensusRoundIdentifier roundIdentifier, final Hash digest) {
    this(roundIdentifier, digest, Optional.empty());
  }

  /**
   * Instantiates a new Prepare payload carrying an optional Falcon-512 seal of its author.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param falconSeal the author's post-quantum seal, or empty
   */
  public PreparePayload(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final Optional<FalconSeal> falconSeal) {
    this.roundIdentifier = roundIdentifier;
    this.digest = digest;
    this.falconSeal = falconSeal == null ? Optional.empty() : falconSeal;
  }

  /**
   * Read from rlp input and return prepare payload.
   *
   * <p>STRICTLY CANONICAL, as in {@code CommitPayload} and for the same reason: a PREPARE is an
   * AUTHENTICATED message, and the author is recovered from the RE-ENCODED payload, not from the
   * bytes that arrived. Anything the decoder tolerated silently would give several byte strings that
   * authenticate to the same validator - that is malleability. Decode, re-encode, and the result
   * must be exactly what came in.
   *
   * @param rlpInput the rlp input
   * @return the prepare payload
   * @throws RLPException if the received bytes are not the payload's unique canonical encoding
   */
  public static PreparePayload readFrom(final RLPInput rlpInput) {
    final RLPInput payloadRlp = rlpInput.readAsRlp();
    final Bytes received = payloadRlp.raw();

    payloadRlp.enterList();
    final ConsensusRoundIdentifier roundIdentifier = readConsensusRound(payloadRlp);
    final Hash digest = Payload.readDigest(payloadRlp);

    // AERE stage E (b), E07 (2026-11-08; AIP-22 10.5): from H_e (by the payload height, decoded first) the payload is exactly
    // [seq, round, digest32, falconSeal]: the seal is mandatory
    if (AerePqEcdsaFree.active(roundIdentifier.getSequenceNumber()) && payloadRlp.isEndOfCurrentList()) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_GRAMMAR,
          "a prepare at height " + roundIdentifier.getSequenceNumber() + " carries no Falcon-512 seal (3 elements)");
    }

    // AERE PQ: the OPTIONAL seal [index, signature]. A PREPARE without one ends the list here and
    // decodes to Optional.empty(), so it stays identical to upstream.
    Optional<FalconSeal> falconSeal = Optional.empty();
    if (!payloadRlp.isEndOfCurrentList()) {
      payloadRlp.enterList();
      final int idx = payloadRlp.readIntScalar();
      final Bytes sig = payloadRlp.readBytes();
      payloadRlp.leaveList();
      falconSeal = Optional.of(new FalconSeal(idx, sig));
    }
    payloadRlp.leaveList();

    final PreparePayload payload = new PreparePayload(roundIdentifier, digest, falconSeal);

    final Bytes reencoded = payload.encoded();
    if (!reencoded.equals(received)) {
      throw new RLPException(
          "Non-canonical Prepare payload encoding: received "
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
    // This method DEFINES the canonical encoding: readFrom refuses anything that does not reproduce
    // it byte for byte. The seal is written only when present, so a seal-less PREPARE is identical
    // to upstream.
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
   * The author's post-quantum seal, when the message carries one.
   *
   * @return the seal, or empty
   */
  @Override
  public Optional<FalconSeal> getFalconSeal() {
    return falconSeal;
  }

  /** AIP-22 stage 4: the PREPARE seal's message, as PqPrepareEnforcement builds it. */
  @Override
  public Optional<Bytes32> pqSealMessage(final long chainId) {
    return Optional.of(
        PqAnchor.prepareMessage(
            chainId,
            roundIdentifier.getSequenceNumber(),
            roundIdentifier.getRoundNumber(),
            digest.getBytes()));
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
    final PreparePayload that = (PreparePayload) o;
    return Objects.equals(roundIdentifier, that.roundIdentifier)
        && Objects.equals(digest, that.digest)
        && Objects.equals(falconSeal, that.falconSeal);
  }

  @Override
  public int hashCode() {
    return Objects.hash(roundIdentifier, digest, falconSeal);
  }

  @Override
  public String toString() {
    return new StringJoiner(", ", PreparePayload.class.getSimpleName() + "[", "]")
        .add("roundIdentifier=" + roundIdentifier)
        .add("digest=" + digest)
        .add("falconSeal=" + (falconSeal.isPresent() ? "present" : "absent"))
        .toString();
  }
}
