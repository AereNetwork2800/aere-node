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
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.RoundTimer;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.core.QbftBlockTestFixture;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.network.QbftMessageTransmitter;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCreator;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockImporter;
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
 * AERE 1(b), D-470, pasul 4 (2026-10-01): the EMITTER on the real state machine at a round r &gt; 0 (the probe the step-3
 * review asked for, made sharper by the step-4 review). The block has THREE distinct forms here: the proposal of round
 * 3 (what the Commit names), its commit form at round 3 (what ECDSA seals) and its round-0 on-chain form (what COMMIT-2
 * binds), so a message over the wrong one is told apart; and only the final signing call is stubbed (pqSign), so the
 * probe sees WHICH message the node signs.
 *
 * <ul>
 *   <li>the one target (decision H9): the seal signed at round 3 is over M_3 of the round-0 on-chain hash, and the Commit
 *       on the wire carries it;
 *   <li>H8 (judgement 1, C1): from H_r - 1 the node's OWN seal enters the store of round 3 only once its Commit was SENT,
 *       keyed by the on-chain hash; and (review of step 4) the own Commit reaches the decided-head evidence only then;
 *   <li>below H_r both happen at acceptance, as before (L1).
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
public class AereRoundBoundEmitterTest {

  private static final long CHAIN = 220_887L;
  private static final long H = 1_000L;
  private static final long V2 = 1_005L;
  private static final long HR = 1_100L;
  private static final int ROUND = 3;

  private final NodeKey nodeKey = NodeKeyUtils.generate();
  private final Address localAddress = Address.extract(nodeKey.getPublicKey());
  private final NodeKey peerKey = NodeKeyUtils.generate();
  private final Subscribers<QbftMinedBlockObserver> subscribers = Subscribers.create();
  private final FalconSeal own = new FalconSeal(4, Bytes.fromHexString("0x29aabbcc04"));
  private final List<Bytes32> signed = new ArrayList<>();
  private final List<Commit> evidence = new ArrayList<>();

  private MessageFactory localFactory;
  private MessageFactory peerFactory;
  private QbftBlock onchainForm;
  private QbftBlock commitForm;

  @Mock private QbftBlockCodec blockEncoder;
  @Mock private QbftProtocolSchedule protocolSchedule;
  @Mock private QbftMessageTransmitter transmitter;
  @Mock private MessageValidator messageValidator;
  @Mock private RoundTimer roundTimer;
  @Mock private QbftBlockCreator blockCreator;
  @Mock private QbftBlockInterface blockInterface;

  @BeforeEach
  public void setup() {
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN, H, Map.of(H, 3), OptionalInt.empty(), false, OptionalInt.empty(), OptionalInt.empty(), V2)
            .withCommitRoundBlock(HR));
    localFactory = new MessageFactory(nodeKey, blockEncoder);
    peerFactory = new MessageFactory(peerKey, blockEncoder);
    when(messageValidator.validateProposal(any())).thenReturn(true);
    when(messageValidator.validatePrepare(any())).thenReturn(true);
    when(messageValidator.validateCommit(any())).thenReturn(true);
    AereDecidedHook.install(
        new AereDecidedHook() {
          @Override
          public void ownCommit(final Commit localCommit) {
            evidence.add(localCommit);
          }
        });
  }

  @AfterEach
  public void clean() {
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
    AereDecidedHook.reset();
  }

  private static QbftBlock form(final long height, final int tag) {
    return new QbftBlockTestFixture()
        .blockHeader(
            new QbftBlockHeaderTestFixture()
                .number(height)
                .hash(Hash.hash(Bytes.of(0x0f, tag, (int) (height & 0xff))))
                .buildHeader())
        .build();
  }

  /** The proposal of round 3; its commit form (any round) and its round-0 on-chain form are distinct blocks. */
  private QbftBlock proposalAt(final long height) {
    final QbftBlock proposal = form(height, 1);
    commitForm = form(height, 2);
    onchainForm = form(height, 3);
    when(blockInterface.replaceRoundForCommitBlock(any(), anyInt())).thenReturn(commitForm);
    when(blockInterface.replaceRoundForCommitBlock(any(), eq(0))).thenReturn(onchainForm);
    return proposal;
  }

  /** A round of quorum 2 at (height, ROUND): the local Prepare plus ONE peer Prepare make it prepared. */
  private QbftRound spiedRound(final long height) {
    return spiedRound(height, 2);
  }

  /** A round of the given quorum at (height, ROUND). */
  private QbftRound spiedRound(final long height, final int quorum) {
    final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(height, ROUND);
    final QbftBlockHeader parentHeader = new QbftBlockHeaderTestFixture().number(height - 1).buildHeader();
    final QbftRound round =
        spy(
            new QbftRound(
                new RoundState(id, quorum, messageValidator),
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
    doAnswer(
            inv -> {
              signed.add(inv.getArgument(1));
              return Optional.of(own);
            })
        .when(round)
        .pqSign(anyLong(), any());
    doReturn(List.of()).when(round).extraSealsFor(any(), any());
    return round;
  }

  @Test
  public void atRoundThreeTheNodeSignsMThreeOverTheOnchainHashAndTheWireCarriesThatSeal() {
    final long height = HR + 20L;
    final QbftBlock proposal = proposalAt(height);
    final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(height, ROUND);
    final QbftRound round = spiedRound(height);
    round.handleProposalMessage(
        peerFactory.createProposal(id, proposal, Collections.emptyList(), Collections.emptyList()));
    round.handlePrepareMessage(peerFactory.createPrepare(id, proposal.getHash()));
    assertThat(signed).isNotEmpty();
    assertThat(signed.get(0))
        .as("H9: the seal of round 3 signs M_3 over the round-0 ON-CHAIN hash (COMMIT-2)")
        .isEqualTo(PqAnchor.commitMessageRound(CHAIN, height, ROUND, onchainForm.getHash().getBytes()));
    assertThat(signed.get(0))
        .as("never over the commit form (what ECDSA seals) nor over the proposal hash")
        .isNotEqualTo(PqAnchor.commitMessageRound(CHAIN, height, ROUND, commitForm.getHash().getBytes()))
        .isNotEqualTo(PqAnchor.commitMessageRound(CHAIN, height, ROUND, proposal.getHash().getBytes()));
    verify(transmitter, times(1)).multicastCommit(eq(id), eq(proposal.getHash()), any(), eq(Optional.of(own)));
  }

  @Test
  public void fromHrMinusOneTheOwnSealEntersTheStoreOnlyOnceTheCommitWasSent() {
    final long height = HR + 20L;
    final QbftBlock proposal = proposalAt(height);
    final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(height, ROUND);
    final QbftRound round = spiedRound(height);
    round.handleProposalMessage(
        peerFactory.createProposal(id, proposal, Collections.emptyList(), Collections.emptyList()));
    assertThat(round.getRoundState().isPrepared()).as("control: accepted, not prepared").isFalse();
    assertThat(PqSealCache.instance().sealsFor(height, onchainForm.getHash(), ROUND))
        .as("H8: a node that only ACCEPTED the proposal never gave its seal; it is not in the store")
        .isEmpty();
    round.handlePrepareMessage(peerFactory.createPrepare(id, proposal.getHash()));
    assertThat(round.getRoundState().isPrepared()).isTrue();
    assertThat(PqSealCache.instance().sealsFor(height, onchainForm.getHash(), ROUND))
        .as("after the Commit was sent the own seal is in the store, under round 3, keyed by the on-chain hash")
        .containsExactly(own);
    assertThat(PqSealCache.instance().sealsFor(height, onchainForm.getHash(), 0))
        .as("and never under round 0")
        .isEmpty();
  }

  @Test
  public void fromHrMinusOneTheOwnCommitReachesTheDecidedHeadEvidenceOnlyOnceSent() {
    final long height = HR + 20L;
    final QbftBlock proposal = proposalAt(height);
    final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(height, ROUND);
    final QbftRound round = spiedRound(height);
    round.handleProposalMessage(
        peerFactory.createProposal(id, proposal, Collections.emptyList(), Collections.emptyList()));
    assertThat(evidence)
        .as("H8 for the evidence: an own Commit that was never sent is not handed to the decided-head proof")
        .isEmpty();
    round.handlePrepareMessage(peerFactory.createPrepare(id, proposal.getHash()));
    assertThat(evidence).as("once sent, it is").hasSize(1);
  }

  @Test
  public void belowHrTheOwnSealAndTheOwnCommitAreKeptAtAcceptanceAsBefore() {
    final long height = HR - 30L;
    final QbftBlock proposal = proposalAt(height);
    final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(height, ROUND);
    final QbftRound round = spiedRound(height);
    round.handleProposalMessage(
        peerFactory.createProposal(id, proposal, Collections.emptyList(), Collections.emptyList()));
    assertThat(round.getRoundState().isPrepared()).isFalse();
    assertThat(PqSealCache.instance().sealsFor(height, onchainForm.getHash(), 0))
        .as("L1: below H_r the own seal is stored at acceptance, call by call as before")
        .containsExactly(own);
    assertThat(evidence).as("L1: and the own Commit is handed over at acceptance, as before").hasSize(1);
  }

  // ------------------------------------------------------------------------------------------
  // RF-C1 (project 5.4, judgement 1 C1; pasul 5, 2026-10-02): N = 10, Q = 7. The node h4 (own index 4) accepts p in round 3
  // and is NOT prepared; the Commits of six others of round 3 reach its RoundState. Its round commits on six plus
  // its own Commit (upstream QBFT counts the own Commit kept at acceptance) and imports p. Its store under (p, 3) must
  // hold the six seals it HEARD, never its own: it never sent a Commit, so no other node holds its seal, and a
  // certificate over p carrying it would be a seal no Commit gave. Six < Q: the producer over p is NotReady and AIP-21 is
  // not "post-quantum" on six (PqAnchorProducerRoundTest, AereGetPqFinalityRoundTest); what is measured here is the six.
  // ------------------------------------------------------------------------------------------

  private static final int[] PEERS = {0, 1, 2, 3, 5, 6};

  @Mock private QbftBlockImporter blockImporter;

  private void importsSucceed() {
    when(blockCreator.createSealedBlock(any(), anyInt(), any(), any())).thenReturn(commitForm);
    when(protocolSchedule.getBlockImporter(any())).thenReturn(blockImporter);
    when(blockImporter.importBlock(any(), any())).thenReturn(true);
  }

  private void sixCommitsOfRoundThree(final QbftRound round, final ConsensusRoundIdentifier id, final QbftBlock proposal) {
    for (final int index : PEERS) {
      final NodeKey k = NodeKeyUtils.generate();
      round.handleCommitMessage(
          new MessageFactory(k, blockEncoder)
              .createCommit(
                  id,
                  proposal.getHash(),
                  k.sign(Bytes32.wrap(commitForm.getHash().getBytes())),
                  Optional.of(new FalconSeal(index, Bytes.of(0x29, index, 0x5e)))));
    }
  }

  @Test
  public void rfC1AnUnpreparedNodeHoldsTheSixSealsItHeardAndNeverItsOwn() {
    final long height = HR + 20L;
    final QbftBlock proposal = proposalAt(height);
    importsSucceed();
    final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(height, ROUND);
    final QbftRound round = spiedRound(height, 7);
    round.handleProposalMessage(
        peerFactory.createProposal(id, proposal, Collections.emptyList(), Collections.emptyList()));
    assertThat(round.getRoundState().isPrepared()).as("control: h4 accepted p and is not prepared").isFalse();
    sixCommitsOfRoundThree(round, id, proposal);
    assertThat(round.getRoundState().isCommitted())
        .as("control: six Commits heard and the own one kept at acceptance commit the round (upstream QBFT)")
        .isTrue();
    verify(blockImporter, times(1)).importBlock(any(), any());
    // no Commit left the node, on any of the three forms of the transmitter (review of step 5, point 9)
    verify(transmitter, times(0)).multicastCommit(any(), any(), any());
    verify(transmitter, times(0)).multicastCommit(any(), any(), any(), any());
    verify(transmitter, times(0)).multicastCommit(any(), any(), any(), any(), any());
    final List<FalconSeal> held = PqSealCache.instance().sealsFor(height, onchainForm.getHash(), ROUND);
    assertThat(held)
        .as("RF-C1: the store (p, 3) of an unprepared node holds the six seals it heard, not seven")
        .hasSize(6)
        .doesNotContain(own);
    assertThat(held.stream().map(FalconSeal::getValidatorIndex).toList()).containsExactly(0, 1, 2, 3, 5, 6);
  }

  @Test
  public void rfC1ControlAPreparedNodeHoldsItsOwnSealOnceTheCommitWasSent() {
    final long height = HR + 20L;
    final QbftBlock proposal = proposalAt(height);
    importsSucceed();
    final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(height, ROUND);
    final QbftRound round = spiedRound(height, 7);
    round.handleProposalMessage(
        peerFactory.createProposal(id, proposal, Collections.emptyList(), Collections.emptyList()));
    for (int i = 0; i < PEERS.length; i++) {
      round.handlePrepareMessage(
          new MessageFactory(NodeKeyUtils.generate(), blockEncoder).createPrepare(id, proposal.getHash()));
    }
    assertThat(round.getRoundState().isPrepared())
        .as("control: the own Prepare and six others prepare the round")
        .isTrue();
    verify(transmitter, times(1)).multicastCommit(eq(id), eq(proposal.getHash()), any(), eq(Optional.of(own)));
    sixCommitsOfRoundThree(round, id, proposal);
    assertThat(PqSealCache.instance().sealsFor(height, onchainForm.getHash(), ROUND))
        .as("positive control of RF-C1: once its Commit was sent, the own seal IS in the store, seven in all")
        .hasSize(7)
        .contains(own);
  }
}
