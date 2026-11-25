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
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.ethereum.rlp.RLPException;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.util.Objects;
import java.util.Optional;

import com.google.common.base.MoreObjects;
import org.apache.tuweni.bytes.Bytes32;

/**
 * The Round change payload.
 *
 * <p>AERE PQ (2026-08-31), the LAST hot-path message: a ROUND-CHANGE MAY carry an OPTIONAL
 * Falcon-512 seal from its author, appended after the prepared-metadata list, exactly as {@code
 * ProposalPayload} appends its seal. A round-change without a seal encodes <b>byte for byte as
 * upstream</b>, which is the property that lets the binary be rolled onto a live fleet without a
 * flag day.
 *
 * <p><b>NOTHING EMITS SUCH A ROUND-CHANGE YET.</b> This file only makes the wire capable of
 * carrying one and of refusing a malformed one. Emission has its own gate
 * ({@code aere.pq.roundChangePq.attachBlock}); enforcement has its own height
 * ({@code aere.pq.roundChangePq.forkBlock}); both are absent on every node today, and absent means
 * never.
 *
 * <p><b>What the seal signs is NOT this file's business:</b> its own domain
 * {@code AERE-PQ-ROUNDCHANGE-1} over (chainId, height, targetRound, prepared metadata) - see
 * {@code PqAnchor.roundChangeMessage}. A round-change STEERS rounds: a quorum of them opens a new
 * round, and one claiming a prepared block decides which block gets re-proposed. Its seal must be
 * transferable neither onto a vote nor onto a proposal, nor between a bare round-change and one
 * with metadata.
 *
 * <p><b>Why the trailing element is parsed strictly:</b> the payload is AUTHENTICATED - the author
 * is recovered from the signature over the encoded payload. A decoder that silently ignored an
 * unknown trailing element would re-encode without it, so two different byte strings would
 * authenticate to the same author. When a fourth element is present it must be exactly a seal, and
 * it must be the last element; otherwise the message is refused. Messages of the upstream shape
 * (three elements) are read exactly as upstream reads them.
 */
public class RoundChangePayload extends QbftPayload implements PqSealed {
  private static final int TYPE = QbftV1.ROUND_CHANGE;
  private final ConsensusRoundIdentifier roundChangeIdentifier;
  private final Optional<PreparedRoundMetadata> preparedRoundMetadata;
  private final Optional<FalconSeal> falconSeal;

  /**
   * Instantiates a new Round change payload carrying an optional post-quantum seal of its author.
   *
   * @param roundChangeIdentifier the round change identifier
   * @param preparedRoundMetadata the prepared round metadata
   * @param falconSeal the author's post-quantum seal, or empty
   */
  public RoundChangePayload(
      final ConsensusRoundIdentifier roundChangeIdentifier,
      final Optional<PreparedRoundMetadata> preparedRoundMetadata,
      final Optional<FalconSeal> falconSeal) {
    this.roundChangeIdentifier = roundChangeIdentifier;
    this.preparedRoundMetadata = preparedRoundMetadata;
    this.falconSeal = falconSeal == null ? Optional.empty() : falconSeal;
  }

  /**
   * Instantiates a new Round change payload, without a post-quantum seal. Encodes byte-for-byte as
   * upstream Besu.
   *
   * @param roundChangeIdentifier the round change identifier
   * @param preparedRoundMetadata the prepared round metadata
   */
  public RoundChangePayload(
      final ConsensusRoundIdentifier roundChangeIdentifier,
      final Optional<PreparedRoundMetadata> preparedRoundMetadata) {
    this(roundChangeIdentifier, preparedRoundMetadata, Optional.empty());
  }

  @Override
  public ConsensusRoundIdentifier getRoundIdentifier() {
    return roundChangeIdentifier;
  }

  /**
   * Gets prepared round metadata.
   *
   * @return the prepared round metadata
   */
  public Optional<PreparedRoundMetadata> getPreparedRoundMetadata() {
    return preparedRoundMetadata;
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

  /** AIP-22 stage 4: the ROUND-CHANGE seal's message, prepared or not, as PqRoundChangeEnforcement builds it. */
  @Override
  public Optional<Bytes32> pqSealMessage(final long chainId) {
    final long height = roundChangeIdentifier.getSequenceNumber();
    final int targetRound = roundChangeIdentifier.getRoundNumber();
    return Optional.of(
        preparedRoundMetadata.isPresent()
            ? PqAnchor.roundChangeMessage(
                chainId,
                height,
                targetRound,
                preparedRoundMetadata.get().getPreparedRound(),
                preparedRoundMetadata.get().getPreparedBlockHash().getBytes())
            : PqAnchor.roundChangeMessage(chainId, height, targetRound));
  }

  @Override
  public void writeTo(final RLPOutput rlpOutput) {
    // RLP encode of the message data content (round identifier and prepared certificate)
    rlpOutput.startList();
    writeConsensusRound(rlpOutput);

    rlpOutput.startList();
    preparedRoundMetadata.ifPresent(prm -> prm.writeTo(rlpOutput));
    rlpOutput.endList();

    // The seal is written only when present, so a seal-less round-change is identical to upstream.
    if (falconSeal.isPresent()) {
      final FalconSeal fs = falconSeal.get();
      rlpOutput.startList();
      rlpOutput.writeIntScalar(fs.getValidatorIndex());
      rlpOutput.writeBytes(fs.getSignature());
      rlpOutput.endList();
    }

    rlpOutput.endList();
  }

  /**
   * Read from rlp input and return round change payload.
   *
   * @param rlpInput the rlp input
   * @return the round change payload
   */
  public static RoundChangePayload readFrom(final RLPInput rlpInput) {
    rlpInput.enterList();
    final ConsensusRoundIdentifier roundIdentifier = readConsensusRound(rlpInput);
    final Optional<PreparedRoundMetadata> preparedRoundMetadata;

    rlpInput.enterList();
    if (rlpInput.isEndOfCurrentList()) {
      preparedRoundMetadata = Optional.empty();
    } else {
      preparedRoundMetadata = Optional.of(PreparedRoundMetadata.readFrom(rlpInput));
    }
    rlpInput.leaveList();

    // AERE stage E (b), E07 (2026-11-08; AIP-22 10.5): from H_e (by the payload height, decoded first) the payload is exactly
    // [seq, round, meta, falconSeal], meta = [] or [preparedRound, preparedBlockHash32]: the author seal is mandatory
    if (AerePqEcdsaFree.active(roundIdentifier.getSequenceNumber()) && rlpInput.isEndOfCurrentList()) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_GRAMMAR,
          "a round change at height " + roundIdentifier.getSequenceNumber() + " carries no Falcon-512 seal (3 elements)");
    }

    // AERE PQ: the OPTIONAL author seal [index, signature]. A round-change without one ends the
    // list here and decodes to Optional.empty(), so the upstream shape stays untouched. When a
    // fourth element exists it must be a seal and it must be last: an unknown trailing element on
    // an authenticated payload is malleability, not extensibility.
    Optional<FalconSeal> falconSeal = Optional.empty();
    if (!rlpInput.isEndOfCurrentList()) {
      rlpInput.enterList();
      final int idx = rlpInput.readIntScalar();
      final org.apache.tuweni.bytes.Bytes sig = rlpInput.readBytes();
      rlpInput.leaveList();
      falconSeal = Optional.of(new FalconSeal(idx, sig));
      if (!rlpInput.isEndOfCurrentList()) {
        throw new RLPException(
            "RoundChange payload carries elements after the author seal; refusing an encoding the "
                + "re-encoder would silently drop");
      }
    }

    rlpInput.leaveList();
    return new RoundChangePayload(roundIdentifier, preparedRoundMetadata, falconSeal);
  }

  @Override
  public int getMessageType() {
    return TYPE;
  }

  @Override
  public boolean equals(final Object o) {
    if (this == o) {
      return true;
    }
    if (o == null || getClass() != o.getClass()) {
      return false;
    }
    RoundChangePayload that = (RoundChangePayload) o;
    return Objects.equals(roundChangeIdentifier, that.roundChangeIdentifier)
        && Objects.equals(preparedRoundMetadata, that.preparedRoundMetadata)
        && Objects.equals(falconSeal, that.falconSeal);
  }

  @Override
  public int hashCode() {
    return Objects.hash(roundChangeIdentifier, preparedRoundMetadata, falconSeal);
  }

  @Override
  public String toString() {
    return MoreObjects.toStringHelper(this)
        .add("roundChangeIdentifier", roundChangeIdentifier)
        .add("preparedRoundMetadata", preparedRoundMetadata)
        .add("falconSeal", falconSeal.isPresent() ? "present" : "absent")
        .toString();
  }
}
