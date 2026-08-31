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
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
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

import org.apache.tuweni.bytes.Bytes32;

/** The Message factory. */
public class MessageFactory {

  private final NodeKey nodeKey;
  private final QbftBlockCodec blockEncoder;

  /**
   * Instantiates a new Message factory.
   *
   * @param nodeKey the node key
   * @param blockEncoder the block encoder
   */
  public MessageFactory(final NodeKey nodeKey, final QbftBlockCodec blockEncoder) {
    this.nodeKey = nodeKey;
    this.blockEncoder = blockEncoder;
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
   * <p>AERE PQ (2026-08-28), pasul 1: firul poate purta sigiliul, si nimic nu il emite inca -
   * fiecare apel de azi trece prin varianta fara sigiliu de mai sus. Ca la commit, semnatura ECDSA
   * a autorului acopera INTREG payload-ul, deci si sigiliul, ceea ce leaga indexul revendicat de
   * identitatea celui care trimite mesajul.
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
}
