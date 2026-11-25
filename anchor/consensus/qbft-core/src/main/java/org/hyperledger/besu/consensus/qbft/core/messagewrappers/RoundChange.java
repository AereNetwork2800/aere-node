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
 * The change itself is in patches/0013-aere-pq-fleet-2m-upstream-fixes.patch.
 */
package org.hyperledger.besu.consensus.qbft.core.messagewrappers;

import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.ethereum.core.encoding.BlockAccessListDecoder;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLP;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;

/** The Round change payload message. */
public class RoundChange extends BftMessage<RoundChangePayload> {

  private final Optional<QbftBlock> proposedBlock;
  private final Optional<BlockAccessList> blockAccessList;
  private final QbftBlockCodec blockEncoder;
  private final List<SignedData<PreparePayload>> prepares;

  /**
   * Instantiates a new Round change.
   *
   * @param payload the payload
   * @param proposedBlock the proposed block
   * @param blockAccessList the block access list
   * @param blockEncoder the qbft block encoder
   * @param prepares the prepares
   */
  public RoundChange(
      final SignedData<RoundChangePayload> payload,
      final Optional<QbftBlock> proposedBlock,
      final Optional<BlockAccessList> blockAccessList,
      final QbftBlockCodec blockEncoder,
      final List<SignedData<PreparePayload>> prepares) {
    super(payload);
    this.proposedBlock = proposedBlock;
    this.blockAccessList = blockAccessList;
    this.blockEncoder = blockEncoder;
    this.prepares = prepares;
  }

  /**
   * Gets proposed block.
   *
   * @return the proposed block
   */
  public Optional<QbftBlock> getProposedBlock() {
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
   * Gets list of Prepare payload signed data.
   *
   * @return the prepares
   */
  public List<SignedData<PreparePayload>> getPrepares() {
    return prepares;
  }

  /**
   * Gets prepared round metadata.
   *
   * @return the prepared round metadata
   */
  public Optional<PreparedRoundMetadata> getPreparedRoundMetadata() {
    return getPayload().getPreparedRoundMetadata();
  }

  /**
   * Gets prepared round.
   *
   * @return the prepared round
   */
  public Optional<Integer> getPreparedRound() {
    return getPayload().getPreparedRoundMetadata().map(PreparedRoundMetadata::getPreparedRound);
  }

  @Override
  public Bytes encode() {
    final BytesValueRLPOutput rlpOut = new BytesValueRLPOutput();
    rlpOut.startList();
    getSignedPayload().writeTo(rlpOut);
    proposedBlock.ifPresentOrElse(pb -> blockEncoder.writeTo(pb, rlpOut), rlpOut::writeEmptyList);
    blockAccessList.ifPresentOrElse((bal) -> bal.writeTo(rlpOut), rlpOut::writeNull);
    rlpOut.writeList(prepares, SignedData::writeTo);
    rlpOut.endList();
    return rlpOut.encoded();
  }

  /**
   * Decode.
   *
   * @param data the data
   * @param blockEncoder the qbft block encoder
   * @return the round change
   */
  public static RoundChange decode(final Bytes data, final QbftBlockCodec blockEncoder) {
    return decode(data, blockEncoder, MAX_LIST_ENTRIES);
  }

  /**
   * Decode with an explicit cap on the prepares list (AERE D-620 g5j7: the controller passes the bound N of
   * the height below H_e; the RLP reader refuses a longer list after counting its headers, before any recovery).
   *
   * @param data the data
   * @param blockEncoder the qbft block encoder
   * @param maxCertEntries maximum permitted entries in each certificate list
   * @return the round change
   */
  public static RoundChange decode(
      final Bytes data, final QbftBlockCodec blockEncoder, final int maxCertEntries) {
    final RLPInput rlpIn = RLP.input(data);
    rlpIn.enterList();
    final SignedData<RoundChangePayload> payload = readPayload(rlpIn, RoundChangePayload::readFrom);

    final Optional<QbftBlock> block;
    if (rlpIn.nextIsList() && rlpIn.nextSize() == 0) {
      rlpIn.skipNext();
      block = Optional.empty();
    } else {
      block = Optional.of(blockEncoder.readFrom(rlpIn));
    }

    final Optional<BlockAccessList> blockAccessList = readBlockAccessList(rlpIn);

    final List<SignedData<PreparePayload>> prepares =
        rlpIn.readList(r -> readPayload(r, PreparePayload::readFrom), maxCertEntries);
    rlpIn.leaveList();

    return AereStageEMessages.roundChange(
        data, rlpIn, blockEncoder, new RoundChange(payload, block, blockAccessList, blockEncoder, prepares));
  }

  /**
   * Reads only the sequence number (block height) from the encoded message without full decode.
   * AERE D-620 g5j7: a payload whose round identifier is a nested list (the form AereRoundGate.peek also reads) is read too.
   *
   * @param data the raw encoded message bytes
   * @return the sequence number
   */
  public static long decodeSequence(final Bytes data) {
    final RLPInput rlp = RLP.input(data);
    rlp.enterList(); // outer RoundChange list
    rlp.enterList(); // signed-data wrapper
    rlp.enterList(); // RoundChangePayload
    if (rlp.nextIsList()) {
      rlp.enterList();
    }
    return rlp.readLongScalar();
  }

  private static Optional<BlockAccessList> readBlockAccessList(final RLPInput rlpIn) {
    if (rlpIn.isEndOfCurrentList()) {
      return Optional.empty();
    }
    if (!rlpIn.nextIsNull()) {
      return Optional.of(BlockAccessListDecoder.decode(rlpIn));
    }
    rlpIn.skipNext();
    return Optional.empty();
  }
}
