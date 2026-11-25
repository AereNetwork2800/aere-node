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
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.ethereum.core.encoding.BlockAccessListDecoder;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;
import org.hyperledger.besu.ethereum.rlp.RLPException;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.util.Objects;
import java.util.Optional;

import com.google.common.base.MoreObjects;
import org.apache.tuweni.bytes.Bytes32;

/**
 * The Proposal payload.
 *
 * <p>AERE PQ (2026-08-30), the hot-path step after PREPARE: a PROPOSAL MAY carry an OPTIONAL
 * Falcon-512 seal from its proposer, appended after the block-access-list element, exactly as
 * {@code PreparePayload} appends its seal. A proposal without a seal encodes <b>byte for byte as
 * upstream</b>, which is the property that lets the binary be rolled onto a live fleet without a
 * flag day.
 *
 * <p><b>NOTHING EMITS SUCH A PROPOSAL YET.</b> This file only makes the wire capable of carrying
 * one and of refusing a malformed one. Emission has its own gate
 * ({@code aere.pq.proposalPq.attachBlock}); enforcement has its own height
 * ({@code aere.pq.proposalPq.forkBlock}); both are absent on every node today, and absent means
 * never.
 *
 * <p><b>What the seal signs is NOT this file's business:</b> its own domain
 * {@code AERE-PQ-PROPOSAL-1} over (chainId, height, ROUND, digest) - see
 * {@code PqAnchor.proposalMessage}. A proposal is an offer, not a vote: with the commit or PREPARE
 * domain, a proposal seal given honestly could be pasted onto a forged vote and counted.
 *
 * <p><b>Why the trailing element is parsed strictly:</b> the payload is AUTHENTICATED - the author
 * is recovered from the signature over the encoded payload. A decoder that silently ignored an
 * unknown trailing element would re-encode without it, so two different byte strings would
 * authenticate to the same proposer. When a fifth element is present it must be exactly a seal,
 * and it must be the last element; otherwise the message is refused. Messages of the upstream
 * shapes (three or four elements) are read exactly as upstream reads them.
 */
public class ProposalPayload extends QbftPayload implements PqSealed {

  private static final int TYPE = QbftV1.PROPOSAL;
  private final ConsensusRoundIdentifier roundIdentifier;
  private final QbftBlock proposedBlock;
  private final QbftBlockCodec blockEncoder;
  private final Optional<BlockAccessList> blockAccessList;
  private final Optional<FalconSeal> falconSeal;

  /**
   * Instantiates a new Proposal payload carrying an optional post-quantum seal of its proposer.
   *
   * @param roundIdentifier the round identifier
   * @param proposedBlock the proposed block
   * @param blockEncoder the qbft block encoder
   * @param blockAccessList the block access list
   * @param falconSeal the proposer's post-quantum seal, or empty
   */
  public ProposalPayload(
      final ConsensusRoundIdentifier roundIdentifier,
      final QbftBlock proposedBlock,
      final QbftBlockCodec blockEncoder,
      final Optional<BlockAccessList> blockAccessList,
      final Optional<FalconSeal> falconSeal) {
    this.roundIdentifier = roundIdentifier;
    this.proposedBlock = proposedBlock;
    this.blockEncoder = blockEncoder;
    this.blockAccessList = blockAccessList;
    this.falconSeal = falconSeal == null ? Optional.empty() : falconSeal;
  }

  /**
   * Instantiates a new Proposal payload, without a post-quantum seal. Encodes byte-for-byte as
   * upstream Besu.
   *
   * @param roundIdentifier the round identifier
   * @param proposedBlock the proposed block
   * @param blockEncoder the qbft block encoder
   * @param blockAccessList the block access list
   */
  public ProposalPayload(
      final ConsensusRoundIdentifier roundIdentifier,
      final QbftBlock proposedBlock,
      final QbftBlockCodec blockEncoder,
      final Optional<BlockAccessList> blockAccessList) {
    this(roundIdentifier, proposedBlock, blockEncoder, blockAccessList, Optional.empty());
  }

  /**
   * Instantiates a new Proposal payload.
   *
   * @param roundIdentifier the round identifier
   * @param proposedBlock the proposed block
   * @param blockEncoder the qbft block encoder
   */
  public ProposalPayload(
      final ConsensusRoundIdentifier roundIdentifier,
      final QbftBlock proposedBlock,
      final QbftBlockCodec blockEncoder) {
    this(roundIdentifier, proposedBlock, blockEncoder, Optional.empty(), Optional.empty());
  }

  /**
   * Read from rlp input and return proposal payload.
   *
   * @param rlpInput the rlp input
   * @param blockEncoder the qbft block encoder
   * @return the proposal payload
   */
  public static ProposalPayload readFrom(
      final RLPInput rlpInput, final QbftBlockCodec blockEncoder) {
    rlpInput.enterList();
    final ConsensusRoundIdentifier roundIdentifier = readConsensusRound(rlpInput);
    final QbftBlock proposedBlock = blockEncoder.readFrom(rlpInput);
    // AERE stage E (b), E07 (2026-11-08; AIP-22 10.5, "The grammar from H_e"): chosen by the payload height, decoded first. From
    // H_e the payload is exactly [seq, round, block, BAL, falconSeal]: the BAL slot is present and 0x80 (EIP-7928 is active for
    // no block any chain configuration of ours carries; the judgement of the block's own spec, 10.5, is not wired here and is
    // named in the E07 report), and the proposer's seal is mandatory. Below H_e the grammar is today's.
    final boolean aereEcdsaFree = AerePqEcdsaFree.active(roundIdentifier.getSequenceNumber());
    if (aereEcdsaFree && (rlpInput.isEndOfCurrentList() || !rlpInput.nextIsNull())) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_GRAMMAR,
          "the BAL slot of a proposal at height " + roundIdentifier.getSequenceNumber() + " is not 0x80");
    }
    final Optional<BlockAccessList> blockAccessList = readBlockAccessList(rlpInput);
    if (aereEcdsaFree && rlpInput.isEndOfCurrentList()) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_GRAMMAR,
          "a proposal at height " + roundIdentifier.getSequenceNumber() + " carries no Falcon-512 seal (4 elements)");
    }

    // AERE PQ: the OPTIONAL proposer seal [index, signature]. A proposal without one ends the list
    // here and decodes to Optional.empty(), so the upstream shapes stay untouched. When a fifth
    // element exists it must be a seal and it must be last: an unknown trailing element on an
    // authenticated payload is malleability, not extensibility.
    Optional<FalconSeal> falconSeal = Optional.empty();
    if (!rlpInput.isEndOfCurrentList()) {
      rlpInput.enterList();
      final int idx = rlpInput.readIntScalar();
      final org.apache.tuweni.bytes.Bytes sig = rlpInput.readBytes();
      rlpInput.leaveList();
      falconSeal = Optional.of(new FalconSeal(idx, sig));
      if (!rlpInput.isEndOfCurrentList()) {
        throw new RLPException(
            "Proposal payload carries elements after the proposer seal; refusing an encoding the "
                + "re-encoder would silently drop");
      }
    }
    rlpInput.leaveList();

    return new ProposalPayload(
        roundIdentifier, proposedBlock, blockEncoder, blockAccessList, falconSeal);
  }

  @Override
  public void writeTo(final RLPOutput rlpOutput) {
    rlpOutput.startList();
    writeConsensusRound(rlpOutput);
    blockEncoder.writeTo(proposedBlock, rlpOutput);
    blockAccessList.ifPresentOrElse((bal) -> bal.writeTo(rlpOutput), rlpOutput::writeNull);
    // The seal is written only when present, so a seal-less proposal is identical to upstream.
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
   * Gets proposed block.
   *
   * @return the proposed block
   */
  public QbftBlock getProposedBlock() {
    return proposedBlock;
  }

  /**
   * Gets block access list.
   *
   * @return the block access list
   */
  public Optional<BlockAccessList> getBlockAccessList() {
    return blockAccessList;
  }

  /**
   * The proposer's post-quantum seal, when the message carries one.
   *
   * @return the seal, or empty
   */
  @Override
  public Optional<FalconSeal> getFalconSeal() {
    return falconSeal;
  }

  /** AIP-22 stage 4: the PROPOSAL seal's message over the proposed block's hash, as PqProposalEnforcement builds it. */
  @Override
  public Optional<Bytes32> pqSealMessage(final long chainId) {
    return Optional.of(
        PqAnchor.proposalMessage(
            chainId,
            roundIdentifier.getSequenceNumber(),
            roundIdentifier.getRoundNumber(),
            proposedBlock.getHash().getBytes()));
  }

  @Override
  public int getMessageType() {
    return TYPE;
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
    ProposalPayload that = (ProposalPayload) o;
    return Objects.equals(roundIdentifier, that.roundIdentifier)
        && Objects.equals(proposedBlock, that.proposedBlock)
        && Objects.equals(blockAccessList, that.blockAccessList)
        && Objects.equals(falconSeal, that.falconSeal);
  }

  @Override
  public int hashCode() {
    return Objects.hash(roundIdentifier, proposedBlock, blockAccessList, falconSeal);
  }

  @Override
  public String toString() {
    return MoreObjects.toStringHelper(this)
        .add("roundIdentifier", roundIdentifier)
        .add("proposedBlock", proposedBlock)
        .add("blockAccessList", blockAccessList)
        .add("falconSeal", falconSeal.isPresent() ? "present" : "absent")
        .toString();
  }

  private static Optional<BlockAccessList> readBlockAccessList(final RLPInput rlpInput) {
    if (rlpInput.isEndOfCurrentList()) {
      // Backward compatibility: pre-26.1.0 messages do not include blockAccessList
      return Optional.empty();
    }
    if (!rlpInput.nextIsNull()) {
      return Optional.of(BlockAccessListDecoder.decode(rlpInput));
    }
    rlpInput.skipNext();
    return Optional.empty();
  }
}
