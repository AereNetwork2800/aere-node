/*
 * Copyright contributors to Aere Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in
 * compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is
 * distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing permissions and limitations under the
 * License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Optional;
import org.apache.tuweni.bytes.Bytes;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.RoundTimer;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.qbft.core.network.QbftMessageTransmitter;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCreator;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMinedBlockObserver;
import org.hyperledger.besu.consensus.qbft.core.types.QbftProtocolSchedule;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidator;
import org.hyperledger.besu.consensus.qbft.core.validation.QbftBlockHeaderTestFixture;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.util.Subscribers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * D-339 (2026-09-04): a Commit teaches this node the seals of its block even when this node holds NO
 * proposal for that round.
 *
 * <p>The measured defect, on chain 2800 the same evening: anchor proposers kept refusing with "this
 * node holds 1 valid eligible Falcon seal ... 0 rejected" - they were not rejecting seals, they had
 * never heard them. The cache was fed only from a round that held the proposed block, so a node that
 * missed the proposal of the parent's round collected the Commits and dropped their seals; it then
 * could not build the next anchor's certificate, the round expired, and every 32nd height paid the
 * round-change timeout (eleven of twelve anchors before this fix).
 *
 * <p>What is pinned here: with no proposal in the round, a Commit's Falcon seal AND its hybrid extra
 * seals land in the cache under the digest the Commit names; and the negative control, a Commit
 * carrying no seals, leaves the cache empty.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
public class PqSealsWithoutProposalTest {

  private final NodeKey nodeKey = NodeKeyUtils.generate();
  private final Address localAddress = Address.extract(nodeKey.getPublicKey());
  private final NodeKey peerKey = NodeKeyUtils.generate();
  private final ConsensusRoundIdentifier roundIdentifier = new ConsensusRoundIdentifier(7, 0);
  private final Subscribers<QbftMinedBlockObserver> subscribers = Subscribers.create();
  private final Hash digest = Hash.hash(Bytes.fromHexString("0xdeadbeef"));
  private final FalconSeal falcon = new FalconSeal(4, Bytes.fromHexString("0x29aabbcc"));
  private final SchemeSeal slh = new SchemeSeal((byte) 0x02, 4, Bytes.fromHexString("0x0102030405"));

  private MessageFactory localFactory;
  private MessageFactory peerFactory;

  @Mock private org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec blockEncoder;

  @Mock private QbftProtocolSchedule protocolSchedule;
  @Mock private QbftMessageTransmitter transmitter;
  @Mock private MessageValidator messageValidator;
  @Mock private RoundTimer roundTimer;
  @Mock private QbftBlockCreator blockCreator;
  @Mock private QbftBlockInterface blockInterface;

  private final QbftBlockHeader parentHeader =
      new QbftBlockHeaderTestFixture().number(6).buildHeader();

  @BeforeEach
  public void setup() {
    PqSealCache.instance().clear();
    localFactory = new MessageFactory(nodeKey, blockEncoder);
    peerFactory = new MessageFactory(peerKey, blockEncoder);
    when(messageValidator.validateCommit(org.mockito.ArgumentMatchers.any())).thenReturn(true);
  }

  @AfterEach
  public void clean() {
    PqSealCache.instance().clear();
  }

  private QbftRound roundWithoutProposal() {
    final RoundState roundState = new RoundState(roundIdentifier, 3, messageValidator);
    assertThat(roundState.getProposedBlock()).isEmpty();
    return new QbftRound(
        roundState,
        blockCreator,
        blockInterface,
        protocolSchedule,
        subscribers,
        nodeKey,
        localAddress,
        localFactory,
        transmitter,
        roundTimer,
        parentHeader);
  }

  @Test
  public void aCommitWithoutAProposalStillTeachesItsSeals() {
    final QbftRound round = roundWithoutProposal();
    round.handleCommitMessage(
        peerFactory.createCommit(
            roundIdentifier,
            digest,
            peerKey.sign(org.apache.tuweni.bytes.Bytes32.ZERO),
            Optional.of(falcon),
            List.of(slh)));

    assertThat(PqSealCache.instance().sealsFor(roundIdentifier.getSequenceNumber(), digest, 0))
        .containsExactly(falcon);
    assertThat(PqSealCache.instance().extrasFor(roundIdentifier.getSequenceNumber(), digest, 0))
        .containsExactly(slh);
  }

  @Test
  public void aCommitWithoutSealsLeavesTheCacheEmpty() {
    // the negative control: the path must not write an entry just because a Commit arrived
    final QbftRound round = roundWithoutProposal();
    round.handleCommitMessage(
        peerFactory.createCommit(roundIdentifier, digest, peerKey.sign(org.apache.tuweni.bytes.Bytes32.ZERO)));

    assertThat(PqSealCache.instance().sealsFor(roundIdentifier.getSequenceNumber(), digest, 0))
        .isEmpty();
    assertThat(PqSealCache.instance().extrasFor(roundIdentifier.getSequenceNumber(), digest, 0))
        .isEmpty();
    assertThat(PqSealCache.instance().entryCount()).isZero();
  }

  @Test
  public void sealsLandUnderTheDigestTheCommitNames() {
    // a seal must never be filed under some other block's hash: the producer looks up by the
    // parent's on-chain hash, and a mis-filed seal would be an invisible way to poison a lookup
    final QbftRound round = roundWithoutProposal();
    round.handleCommitMessage(
        peerFactory.createCommit(
            roundIdentifier, digest, peerKey.sign(org.apache.tuweni.bytes.Bytes32.ZERO), Optional.of(falcon), List.of(slh)));

    final Hash altul = Hash.hash(Bytes.fromHexString("0xfeedface"));
    assertThat(PqSealCache.instance().sealsFor(roundIdentifier.getSequenceNumber(), altul, 0)).isEmpty();
  }
}
