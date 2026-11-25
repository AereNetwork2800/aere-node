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
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.statemachine.PreparedCertificate;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.mainnet.block.access.list.BlockAccessList;

import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** The Message factory. */
public class MessageFactory {

  private static final Logger LOG = LoggerFactory.getLogger(MessageFactory.class);

  /**
   * AERE stage E (b), E09 (written 2026-11-09; AIP-22 10.5, 10.7): the WIRE-1 signer the emitter's second step calls, exactly
   * once per emitted message. In production it is this node's Falcon-512 key of the row the message's own seal names
   * ({@code FalconSealSupport.signWire}); a probe gives one that counts its calls.
   */
  @FunctionalInterface
  public interface WireSigner {
    /**
     * Signs WIRE-1.
     *
     * @param height the height of the message
     * @param index the index of the message's own Falcon-512 seal
     * @param wire1 WIRE-1 of the message
     * @return the wire seal (the raw Falcon-512 signature), or empty
     */
    Optional<Bytes> sign(long height, int index, Bytes32 wire1);
  }

  /**
   * AERE stage E (b), E09 (written 2026-11-09; AIP-22 10.7): what the emitter built from H_e: the message as this node keeps it
   * (the object decoded from the very bytes it sends, so the bytes sent, the copy in RoundState and the rule-D echo are one
   * object), or the reason it is not sent (the caller writes AERE-PQC-E-04 with it, and sends and records nothing).
   *
   * @param <T> the message type
   * @param message the message to send and keep, or empty
   * @param refusal why it is not sent ("" when it is)
   */
  public record StageEMessage<T>(Optional<T> message, String refusal) {
    /**
     * A message that is not sent.
     *
     * @param <T> the message type
     * @param why the reason, for the E-04 line
     * @return the refusal
     */
    public static <T> StageEMessage<T> notSent(final String why) {
      return new StageEMessage<>(Optional.empty(), why);
    }
  }

  private final NodeKey nodeKey;
  private final QbftBlockCodec blockEncoder;
  private final WireSigner wireSigner;

  /**
   * Instantiates a new Message factory.
   *
   * @param nodeKey the node key
   * @param blockEncoder the block encoder
   */
  public MessageFactory(final NodeKey nodeKey, final QbftBlockCodec blockEncoder) {
    this(nodeKey, blockEncoder, (height, index, wire1) -> FalconSealSupport.instance().signWire(height, index, wire1));
  }

  /**
   * AERE stage E (b), E09 (2026-11-09): a Message factory with its WIRE-1 signer named (the probes count the signings).
   *
   * @param nodeKey the node key (ECDSA, below H_e only)
   * @param blockEncoder the block encoder
   * @param wireSigner the WIRE-1 signer of the stage-E emitter
   */
  public MessageFactory(final NodeKey nodeKey, final QbftBlockCodec blockEncoder, final WireSigner wireSigner) {
    this.nodeKey = nodeKey;
    this.blockEncoder = blockEncoder;
    this.wireSigner = wireSigner;
  }

  /**
   * Create proposal.
   *
   * @param roundIdentifier the round identifier
   * @param block the block
   * @param blockAccessList the block access list
   * @param roundChanges the round changes
   * @param prepares the prepares
   * @return the proposal
   */
  public Proposal createProposal(
      final ConsensusRoundIdentifier roundIdentifier,
      final QbftBlock block,
      final Optional<BlockAccessList> blockAccessList,
      final List<SignedData<RoundChangePayload>> roundChanges,
      final List<SignedData<PreparePayload>> prepares) {

    final ProposalPayload payload =
        new ProposalPayload(roundIdentifier, block, blockEncoder, blockAccessList);

    return new Proposal(createSignedMessage(payload), roundChanges, prepares);
  }

  /**
   * Create proposal carrying the proposer's optional post-quantum seal (AERE PQ, 2026-08-30).
   *
   * <p>The seal rides INSIDE the signed payload, so the proposer's ECDSA signature covers it and
   * nobody can strip or replace it without failing authorship recovery. With the seal absent this
   * overload produces byte-for-byte what the upstream overload produces.
   *
   * @param roundIdentifier the round identifier
   * @param block the block
   * @param blockAccessList the block access list
   * @param roundChanges the round changes
   * @param prepares the prepares
   * @param falconSeal the proposer's post-quantum seal, or empty
   * @return the proposal
   */
  public Proposal createProposal(
      final ConsensusRoundIdentifier roundIdentifier,
      final QbftBlock block,
      final Optional<BlockAccessList> blockAccessList,
      final List<SignedData<RoundChangePayload>> roundChanges,
      final List<SignedData<PreparePayload>> prepares,
      final Optional<FalconSeal> falconSeal) {

    final ProposalPayload payload =
        new ProposalPayload(roundIdentifier, block, blockEncoder, blockAccessList, falconSeal);

    return new Proposal(createSignedMessage(payload), roundChanges, prepares);
  }

  /**
   * Create proposal.
   *
   * @param roundIdentifier the round identifier
   * @param block the block
   * @param roundChanges the round changes
   * @param prepares the prepares
   * @return the proposal
   */
  public Proposal createProposal(
      final ConsensusRoundIdentifier roundIdentifier,
      final QbftBlock block,
      final List<SignedData<RoundChangePayload>> roundChanges,
      final List<SignedData<PreparePayload>> prepares) {
    return createProposal(roundIdentifier, block, Optional.empty(), roundChanges, prepares);
  }

  /**
   * Create Prepare payload.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @return the prepare
   */
  public Prepare createPrepare(final ConsensusRoundIdentifier roundIdentifier, final Hash digest) {
    return createPrepare(roundIdentifier, digest, Optional.empty());
  }

  /**
   * Create a Prepare carrying an OPTIONAL post-quantum seal of its author.
   *
   * <p>AERE PQ (2026-08-28), step 1: the wire can carry the seal, and nothing emits it yet -
   * every call today goes through the seal-less variant above. As with commit, the author's ECDSA
   * signature covers the WHOLE payload, and so the seal too, which binds the claimed index to
   * the identity of whoever sends the message.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param falconSeal the author's post-quantum seal, or empty
   * @return the prepare
   */
  public Prepare createPrepare(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final Optional<FalconSeal> falconSeal) {
    final PreparePayload payload = new PreparePayload(roundIdentifier, digest, falconSeal);
    return new Prepare(createSignedMessage(payload));
  }

  /**
   * Create commit payload.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the commit seal
   * @return the commit
   */
  public Commit createCommit(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal) {
    return createCommit(roundIdentifier, digest, commitSeal, Optional.empty());
  }

  /**
   * Create commit payload carrying an optional parallel Falcon-512 seal. The whole payload
   * (including the Falcon seal) is signed by this node's ECDSA key.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the ECDSA commit seal
   * @param falconSeal the optional parallel post-quantum Falcon seal over the same commit hash
   * @return the commit
   */
  public Commit createCommit(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal,
      final Optional<FalconSeal> falconSeal) {
    return createCommit(roundIdentifier, digest, commitSeal, falconSeal, java.util.List.of());
  }

  /**
   * Create a commit carrying a HYBRID post-quantum certificate: the Falcon seal in its own slot
   * plus the other schemes alongside it. The whole payload, extras included, is signed by this
   * node's ECDSA key, so the extras cannot be added or stripped by anyone else.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the ECDSA commit seal
   * @param falconSeal the Falcon seal; required whenever extras are present
   * @param extraSeals the non-Falcon scheme seals
   * @return the commit
   */
  public Commit createCommit(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal,
      final Optional<FalconSeal> falconSeal,
      final java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> extraSeals) {
    final CommitPayload payload =
        new CommitPayload(roundIdentifier, digest, commitSeal, falconSeal, extraSeals);
    return new Commit(createSignedMessage(payload));
  }

  /**
   * Create round change payload.
   *
   * @param roundIdentifier the round identifier
   * @param preparedRoundData the prepared round data
   * @return the round change
   */
  public RoundChange createRoundChange(
      final ConsensusRoundIdentifier roundIdentifier,
      final Optional<PreparedCertificate> preparedRoundData) {
    return createRoundChange(roundIdentifier, preparedRoundData, Optional.empty());
  }

  /**
   * Create round change carrying the author's post-quantum seal. AERE PQ (2026-08-31): the sealed
   * twin of the method above, exactly as at PREPARE and PROPOSAL. With the gate shut every call of
   * today goes through the seal-less form, which encodes byte for byte as upstream. The author's
   * ECDSA signature covers the WHOLE payload, seal included, which binds the claimed index to the
   * identity of the sender.
   *
   * @param roundIdentifier the round identifier
   * @param preparedRoundData the prepared round data
   * @param falconSeal the author's post-quantum seal, or empty
   * @return the round change
   */
  public RoundChange createRoundChange(
      final ConsensusRoundIdentifier roundIdentifier,
      final Optional<PreparedCertificate> preparedRoundData,
      final Optional<FalconSeal> falconSeal) {

    final RoundChangePayload payload;
    if (preparedRoundData.isPresent()) {

      final QbftBlock preparedBlock = preparedRoundData.get().getBlock();
      payload =
          new RoundChangePayload(
              roundIdentifier,
              Optional.of(
                  new PreparedRoundMetadata(
                      preparedBlock.getHash(), preparedRoundData.get().getRound())),
              falconSeal);

      return new RoundChange(
          createSignedMessage(payload),
          Optional.of(preparedBlock),
          preparedRoundData.get().getBlockAccessList(),
          blockEncoder,
          preparedRoundData.get().getPrepares());

    } else {
      payload = new RoundChangePayload(roundIdentifier, Optional.empty(), falconSeal);
      return new RoundChange(
          createSignedMessage(payload),
          Optional.empty(),
          Optional.empty(),
          blockEncoder,
          Collections.emptyList());
    }
  }

  private <M extends Payload> SignedData<M> createSignedMessage(final M payload) {
    final SECPSignature signature =
        nodeKey.sign(Bytes32.wrap(payload.hashForSignature().getBytes()));
    return SignedData.create(payload, signature);
  }

  // ---------------------------------------------------------------------------------------------------------------------------
  // AERE stage E (b), E09 (written 2026-11-09; AIP-22 draft 33, 10.7 "Emission from H_e"). The emitter of a message of height
  // H_e or above. It never signs ECDSA: the outer message is built with an empty slot, E and WIRE-1 are computed and WIRE-1 is
  // signed ONCE (AereWireSeal.emit, the one place of E and WIRE-1), the wire seal is written into the slot, and the object this
  // node keeps is the one DECODED from those very bytes (the bytes sent = the bytes kept: the transmitter sends this object, not a
  // rebuild, and RoundState and the rule-D echo hold it too; and a message this node's own decoder would refuse is never sent).
  // A Prepare carries 65 zero bytes in its slot (deterministic, no wire seal), a Commit 65 zero bytes in its commit seal field
  // (never signed). Below H_e these methods are not called: the methods above build today's form, call for call (the probes and
  // fixtures that build today's form at any height keep them). Every refusal comes back named, never thrown, and the caller writes
  // AERE-PQC-E-04 with it and sends and records nothing.
  // ---------------------------------------------------------------------------------------------------------------------------

  /**
   * AERE stage E (b), E09: this node's Proposal at a height of H_e or above, in two steps.
   *
   * @param roundIdentifier the round identifier
   * @param block the block
   * @param blockAccessList the block access list (0x80 while EIP-7928 is inactive for the block)
   * @param roundChanges the nested round changes, already re-nested with 65 zero bytes (RoundChangeArtifacts.create)
   * @param prepares the prepares of the best prepared certificate, copied unchanged (the decoding checks their slots)
   * @param falconSeal this node's PROPOSAL-1 seal
   * @return the proposal to send and keep, or the reason it is not sent
   */
  public StageEMessage<Proposal> emitProposal(
      final ConsensusRoundIdentifier roundIdentifier,
      final QbftBlock block,
      final Optional<BlockAccessList> blockAccessList,
      final List<SignedData<RoundChangePayload>> roundChanges,
      final List<SignedData<PreparePayload>> prepares,
      final FalconSeal falconSeal) {
    requireStageE(roundIdentifier);
    final ProposalPayload payload =
        new ProposalPayload(roundIdentifier, block, blockEncoder, blockAccessList, Optional.of(falconSeal));
    final Bytes withEmptySlot = new Proposal(SignedData.aereUnverified(payload, Bytes.EMPTY), roundChanges, prepares).encode();
    return sealAndDecode(
        QbftV1.PROPOSAL, roundIdentifier, falconSeal, withEmptySlot, b -> Proposal.decode(b, blockEncoder), "proposal");
  }

  /**
   * AERE stage E (b), E09: this node's Prepare at a height of H_e or above: 65 zero bytes in its slot, no wire seal (10.5), so
   * it is deterministic; the object kept is the one decoded from its bytes (its PREPARE-1 seal verified).
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param falconSeal this node's PREPARE-1 seal
   * @return the prepare to send and keep, or the reason it is not sent
   */
  public StageEMessage<Prepare> emitPrepare(
      final ConsensusRoundIdentifier roundIdentifier, final Hash digest, final FalconSeal falconSeal) {
    requireStageE(roundIdentifier);
    final PreparePayload payload = new PreparePayload(roundIdentifier, digest, Optional.of(falconSeal));
    return decodeOwn(
        new Prepare(SignedData.aereUnverified(payload, AereWireSeal.ZERO_SLOT)).encode(), Prepare::decode, "prepare");
  }

  /**
   * AERE stage E (b), E09: this node's Commit at a height of H_e or above, under (b): 65 zero bytes in the commit seal field
   * (never signed), COMMIT-2 and the extras the height requires inside the payload, and the wire seal after them.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param falconSeal this node's COMMIT-2 (Falcon-512) seal
   * @param extraSeals the extras the height requires (empty where the grammar requires none)
   * @return the commit to send and keep, or the reason it is not sent
   */
  public StageEMessage<Commit> emitCommit(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final FalconSeal falconSeal,
      final List<SchemeSeal> extraSeals) {
    requireStageE(roundIdentifier);
    final CommitPayload payload =
        new CommitPayload(roundIdentifier, digest, CommitPayload.ZERO_COMMIT_SEAL, Optional.of(falconSeal), extraSeals);
    final Bytes withEmptySlot = new Commit(SignedData.aereUnverified(payload, Bytes.EMPTY)).encode();
    return sealAndDecode(QbftV1.COMMIT, roundIdentifier, falconSeal, withEmptySlot, Commit::decode, "commit");
  }

  /**
   * AERE stage E (b), E09: this node's RoundChange at a height of H_e or above, in two steps. The prepares of the prepared
   * certificate are copied unchanged (their slots are already 65 zero bytes; the decoding checks them).
   *
   * @param roundIdentifier the round identifier
   * @param preparedRoundData the prepared certificate, if any
   * @param falconSeal this node's ROUNDCHANGE-1 seal
   * @return the round change to send and keep, or the reason it is not sent
   */
  public StageEMessage<RoundChange> emitRoundChange(
      final ConsensusRoundIdentifier roundIdentifier,
      final Optional<PreparedCertificate> preparedRoundData,
      final FalconSeal falconSeal) {
    requireStageE(roundIdentifier);
    final RoundChange withEmpty;
    if (preparedRoundData.isPresent()) {
      final QbftBlock preparedBlock = preparedRoundData.get().getBlock();
      final RoundChangePayload payload =
          new RoundChangePayload(
              roundIdentifier,
              Optional.of(new PreparedRoundMetadata(preparedBlock.getHash(), preparedRoundData.get().getRound())),
              Optional.of(falconSeal));
      withEmpty =
          new RoundChange(
              SignedData.aereUnverified(payload, Bytes.EMPTY),
              Optional.of(preparedBlock),
              preparedRoundData.get().getBlockAccessList(),
              blockEncoder,
              preparedRoundData.get().getPrepares());
    } else {
      final RoundChangePayload payload =
          new RoundChangePayload(roundIdentifier, Optional.empty(), Optional.of(falconSeal));
      withEmpty =
          new RoundChange(
              SignedData.aereUnverified(payload, Bytes.EMPTY),
              Optional.empty(),
              Optional.empty(),
              blockEncoder,
              Collections.emptyList());
    }
    return sealAndDecode(
        QbftV1.ROUND_CHANGE,
        roundIdentifier,
        falconSeal,
        withEmpty.encode(),
        b -> RoundChange.decode(b, blockEncoder),
        "round change");
  }

  private <T extends BftMessage<?>> StageEMessage<T> sealAndDecode(
      final int code,
      final ConsensusRoundIdentifier roundIdentifier,
      final FalconSeal falconSeal,
      final Bytes withEmptySlot,
      final Function<Bytes, T> decoder,
      final String what) {
    requireStageE(roundIdentifier);
    final long height = roundIdentifier.getSequenceNumber();
    final Optional<Bytes> outer;
    try {
      outer =
          AereWireSeal.emit(
              code,
              AerePqFinality.chainId(),
              withEmptySlot,
              wire1 -> wireSigner.sign(height, falconSeal.getValidatorIndex(), wire1));
    } catch (final RuntimeException e) {
      return StageEMessage.notSent("the WIRE-1 seal of the " + what + " could not be signed (" + e + ")");
    }
    if (outer.isEmpty()) {
      return StageEMessage.notSent("the WIRE-1 seal of the " + what + " could not be signed");
    }
    return decodeOwn(outer.get(), decoder, what);
  }

  private static <T extends BftMessage<?>> StageEMessage<T> decodeOwn(
      final Bytes bytes, final Function<Bytes, T> decoder, final String what) {
    try {
      final T decoded = decoder.apply(bytes);
      // AERE E09 review #4 (2026-11-10; AIP-22 10.4, 10.5): E and WIRE-1 cover `bytes`, but the wire carries
      // XMessageData.create(decoded), the RE-ENCODING of the decoded object. A form whose decode then encode is not the
      // identity (a future BAL, a header field, an order of extras) would leave with a wire seal no receiver verifies: a
      // mute validator without a signal. So the equality is REQUIRED here, and a message that breaks it is not sent (E-04).
      final Bytes onTheWire = decoded.encode();
      if (!onTheWire.equals(bytes)) {
        LOG.warn("AERE E09: this node's own {} does not re-encode to the bytes its wire seal covers, so it is not sent", what);
        return StageEMessage.notSent(
            "this node's own "
                + what
                + " does not re-encode to the bytes its wire seal covers ("
                + bytes.size()
                + " bytes sealed, "
                + onTheWire.size()
                + " re-encoded)");
      }
      return new StageEMessage<>(Optional.of(decoded), "");
    } catch (final RuntimeException e) {
      // the own decoder refuses what every receiver would refuse: never sent (a seal that does not verify, a nested slot that
      // is not 65 zero bytes, a grammar the height does not admit)
      LOG.warn("AERE E09: this node's own {} does not decode, so it is not sent: {}", what, e.getMessage());
      return StageEMessage.notSent("this node's own " + what + " does not decode (" + e.getMessage() + ")");
    }
  }

  private static void requireStageE(final ConsensusRoundIdentifier roundIdentifier) {
    if (!AerePqEcdsaFree.active(roundIdentifier.getSequenceNumber())) {
      throw new IllegalStateException(
          "AERE E09: the stage-E emitter was called for height "
              + roundIdentifier.getSequenceNumber()
              + ", below H_e (or with H_e unset); below H_e messages are built in today's form");
    }
  }
}
