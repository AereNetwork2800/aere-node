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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Collections;
import java.util.List;
import java.util.Optional;
import org.apache.tuweni.bytes.Bytes;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.RoundTimer;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.qbft.core.QbftBlockTestFixture;
import org.hyperledger.besu.consensus.qbft.core.network.QbftMessageTransmitter;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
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
 * D-337 (2026-09-28): this node's Commit seals are signed ONCE per round, not once per path.
 *
 * <p>The measured cost on chain 2800: at the parent of every anchor each Besu validator signed
 * SLH-DSA twice back to back on the consensus thread - on accepting the proposal (before its
 * Prepare) and again on becoming prepared (between "prepared" and its Commit) - and the
 * anchor-parent slot ran at 1,036 ms against 599 for the rest.
 *
 * <p>The round is driven through the real state machine: a peer's proposal, the local Prepare, a
 * peer's Prepare that makes the round prepared, and the Commit that goes on the wire. The signers
 * are stubbed on a spy so the SIGNINGS can be counted; everything between them is the production
 * code. The pair of the claim is the retry: an attempt that produced no Falcon seal must be signed
 * again on the second path, exactly as before the change, so the reuse cannot swallow a failure.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
public class PqCommitSealsSignedOnceTest {

  private static final long HEIGHT = 7L;

  private final NodeKey nodeKey = NodeKeyUtils.generate();
  private final Address localAddress = Address.extract(nodeKey.getPublicKey());
  private final NodeKey peerKey = NodeKeyUtils.generate();
  private final ConsensusRoundIdentifier roundIdentifier = new ConsensusRoundIdentifier(HEIGHT, 0);
  private final Subscribers<QbftMinedBlockObserver> subscribers = Subscribers.create();
  private final FalconSeal falcon = new FalconSeal(4, Bytes.fromHexString("0x29aabbcc"));
  private final SchemeSeal slh = new SchemeSeal((byte) 0x02, 4, Bytes.fromHexString("0x0102030405"));

  private MessageFactory localFactory;
  private MessageFactory peerFactory;
  private QbftBlock proposedBlock;

  @Mock private QbftBlockCodec blockEncoder;
  @Mock private QbftProtocolSchedule protocolSchedule;
  @Mock private QbftMessageTransmitter transmitter;
  @Mock private MessageValidator messageValidator;
  @Mock private RoundTimer roundTimer;
  @Mock private QbftBlockCreator blockCreator;
  @Mock private QbftBlockInterface blockInterface;

  private final QbftBlockHeader parentHeader =
      new QbftBlockHeaderTestFixture().number(HEIGHT - 1).buildHeader();

  @BeforeEach
  public void setup() {
    PqSealCache.instance().clear();
    localFactory = new MessageFactory(nodeKey, blockEncoder);
    peerFactory = new MessageFactory(peerKey, blockEncoder);
    when(messageValidator.validateProposal(any())).thenReturn(true);
    when(messageValidator.validatePrepare(any())).thenReturn(true);
    when(messageValidator.validateCommit(any())).thenReturn(true);
    proposedBlock =
        new QbftBlockTestFixture()
            .blockHeader(new QbftBlockHeaderTestFixture().number(HEIGHT).buildHeader())
            .build();
    when(blockInterface.replaceRoundForCommitBlock(any(), anyInt())).thenReturn(proposedBlock);
  }

  @AfterEach
  public void clean() {
    PqSealCache.instance().clear();
  }

  /** A round of quorum 2: the local Prepare plus ONE peer Prepare make it prepared. */
  private QbftRound spiedRound() {
    final RoundState roundState = new RoundState(roundIdentifier, 2, messageValidator);
    return spy(
        new QbftRound(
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
            parentHeader));
  }

  /** Proposal from the peer, then the peer's Prepare: the second path fires on the second step. */
  private void driveToPrepared(final QbftRound round) {
    round.handleProposalMessage(
        peerFactory.createProposal(
            roundIdentifier, proposedBlock, Collections.emptyList(), Collections.emptyList()));
    assertThat(round.getRoundState().isPrepared()).isFalse();
    round.handlePrepareMessage(peerFactory.createPrepare(roundIdentifier, proposedBlock.getHash()));
    assertThat(round.getRoundState().isPrepared()).isTrue();
  }

  @Test
  public void anAnchorParentCommitIsSignedOnceAndTheWireCarriesThoseSeals() {
    final QbftRound round = spiedRound();
    doReturn(Optional.of(falcon)).when(round).falconSealFor(any(), any());
    doReturn(List.of(slh)).when(round).extraSealsFor(any(), any());

    driveToPrepared(round);

    verify(round, times(1)).falconSealFor(any(), any());
    verify(round, times(1)).extraSealsFor(any(), any());
    verify(transmitter, times(1))
        .multicastCommit(
            eq(roundIdentifier),
            eq(proposedBlock.getHash()),
            any(),
            eq(Optional.of(falcon)),
            eq(List.of(slh)));
    // the local Commit, added on accepting the proposal, carries the very same extras
    assertThat(round.getRoundState().getExtraSeals()).containsExactly(slh);
  }

  @Test
  public void aFalconOnlyCommitOffTheExtrasGridIsAlsoSignedOnce() {
    // off the anchor-parent predicate the extras are legitimately empty; a Falcon-only result is
    // complete there and must be reused too, not re-signed
    assertThat(QbftRound.pqExtrasApplyAt(HEIGHT)).isFalse();
    final QbftRound round = spiedRound();
    doReturn(Optional.of(falcon)).when(round).falconSealFor(any(), any());
    doReturn(List.of()).when(round).extraSealsFor(any(), any());

    driveToPrepared(round);

    verify(round, times(1)).falconSealFor(any(), any());
    verify(transmitter, times(1))
        .multicastCommit(
            eq(roundIdentifier), eq(proposedBlock.getHash()), any(), eq(Optional.of(falcon)));
  }

  @Test
  public void aFirstAttemptWithoutAFalconSealIsSignedAgainOnTheSecondPath() {
    // the pair: reuse must never swallow a failed attempt; before D-337 the second path signed
    // anew and could succeed, and it still must
    final QbftRound round = spiedRound();
    doReturn(Optional.empty()).doReturn(Optional.of(falcon)).when(round).falconSealFor(any(), any());
    doReturn(List.of(slh)).when(round).extraSealsFor(any(), any());

    driveToPrepared(round);

    verify(round, times(2)).falconSealFor(any(), any());
    verify(transmitter, times(1))
        .multicastCommit(
            eq(roundIdentifier),
            eq(proposedBlock.getHash()),
            any(),
            eq(Optional.of(falcon)),
            eq(List.of(slh)));
  }
}
