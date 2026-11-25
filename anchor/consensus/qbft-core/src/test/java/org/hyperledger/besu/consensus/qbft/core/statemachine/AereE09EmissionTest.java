/*
 * Copyright contributors to the Aere Network.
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
 */
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.BlockTimer;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.RoundTimer;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.events.RoundExpiry;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.network.QbftMessageTransmitter;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCreator;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockImporter;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftProtocolSchedule;
import org.hyperledger.besu.consensus.qbft.core.types.QbftValidatorProvider;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.FutureRoundProposalMessageValidator;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidator;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidatorFactory;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.consensus.qbft.core.validation.QbftBlockHeaderTestFixture;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;
import org.hyperledger.besu.ethereum.rlp.RLPException;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;
import org.hyperledger.besu.util.Subscribers;

import java.lang.reflect.Field;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Supplier;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE AIP-22 stage E (b), package E09 (written 2026-11-09; draft 33, 10.7 "Emission from H_e"; 10.11 proofs (1), (6), (12)).
 *
 * <p>Every message here is emitted by the REAL state machine (QbftRound, QbftBlockHeightManager) through the real
 * MessageFactory and QbftMessageTransmitter; the bytes "on the wire" are the bytes the transmitter hands to the multicaster, and
 * every one of them is decoded again by this client's own decoder (AereStageEMessages, E07). Only the signers are injected: the
 * Falcon-512 seal methods of the round (package-private) and the WIRE-1 signer of the factory, each COUNTING its calls, because a
 * signing more per slot is a cost of consensus (D-337) and a second WIRE-1 signing makes two valid copies of one claim.
 *
 * <ul>
 *   <li>(1) the re-nesting on the proposer's REAL path: round changes of three nodes (one with a locked value, its prepared
 *       certificate) and this node's own, through QbftBlockHeightManager to RoundChangeArtifacts.create to the proposal: every
 *       nested slot is 65 zero bytes, every nested payload verbatim, every author carried; and the motive of the refusal when a
 *       slot is kept as received ("is not 65 zero bytes", AERE-E07-SLOT).
 *   <li>(6) AERE-PQC-E-04 on every fallback path from H_e (a Falcon signer that returns nothing or throws, the extras that fail at
 *       an anchor parent the brake does not cover, WIRE-1 that fails after the payload seal succeeded): zero messages of that type
 *       counted at the transmitter, one E-04 line, no own vote or evidence recorded, an own proposal not sent leads to no
 *       Prepare; below H_e the message without its seal is sent as today; under the brake the Falcon-only Commit is sent and
 *       counted.
 *   <li>(12) one wire seal per emitted message, and the bytes on the wire = the copy in RoundState = the object of the
 *       decided-head hook (whose echo re-sends it), on both send points of the own Commit; no ECDSA signed from H_e.
 * </ul>
 *
 * <p>NOT measured here (named): the round changes of the OTHER client nested on this path (the Nethermind-derived emitter of
 * stage E is E10); the real brake configuration (the grammar predicate is the test seam of PqCommitEnforcement, the one predicate
 * the emitter reads; that it reads the brake is E07's proof); validity of COMMIT-2 and the extras (judged at counting, the
 * validator of RoundState is a mock here).
 */
public class AereE09EmissionTest {

  private static final long H_E = 40L;
  private static final long H = 41L;
  private static final long CHAIN = AereD412Fixture.CHAIN;
  private static final int QUORUM = 3;

  private AereD412Fixture fx;
  private final KnownCodec codec = new KnownCodec();
  private final List<MessageData> wire = new ArrayList<>();
  private final AtomicInteger wireSigns = new AtomicInteger();
  private final AtomicInteger proposalSigns = new AtomicInteger();
  private final AtomicInteger prepareSigns = new AtomicInteger();
  private final AtomicInteger commitSigns = new AtomicInteger();
  private final AtomicInteger extraSigns = new AtomicInteger();
  private final AtomicInteger rcSigns = new AtomicInteger();
  private final AtomicBoolean grammarExtras = new AtomicBoolean(false);
  private final List<Commit> hookOwn = new ArrayList<>();
  private final AtomicInteger importsTried = new AtomicInteger();
  // AERE E09 review #2 (2026-11-10): the rounds the height manager created, to read the RoundState of the proposer of round 1
  private final List<QbftRound> rounds = new ArrayList<>();

  // the local node is node 0; each signer below may be replaced by a test (nothing, or a throw)
  private Function<Bytes32, Optional<Bytes>> localWire;
  private BiFunction<Integer, QbftBlock, Optional<FalconSeal>> proposalSigner;
  private BiFunction<Integer, QbftBlock, Optional<FalconSeal>> prepareSigner;
  private Function<Bytes32, Optional<FalconSeal>> commitSigner;
  private Supplier<List<SchemeSeal>> extrasSigner;
  private BiFunction<ConsensusRoundIdentifier, Optional<PreparedCertificate>, Optional<FalconSeal>> rcSigner;

  private NodeKey localKey;
  private MessageFactory localFactory;
  private QbftMessageTransmitter transmitter;
  private ValidatorMulticaster multicaster;
  private MessageValidator validator;
  private QbftBlockCreator blockCreator;
  private QbftProtocolSchedule protocolSchedule;
  private QbftBlockHeader parentHeader;

  @BeforeEach
  public void setUp() {
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    AerePqEcdsaFree.install(H_E);
    AerePqEcdsaFree.resetE04();
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> grammarExtras.get());
    PqSealCache.instance().clear();
    AereDecidedHook.install(
        new AereDecidedHook() {
          @Override
          public void ownCommit(final Commit localCommit) {
            hookOwn.add(localCommit);
          }

          @Override
          public void beforeOwnImport(final QbftBlock sealed, final int round, final List<Commit> counted) {
            importsTried.incrementAndGet();
          }
        });
    localWire = w -> Optional.of(fx.falconSeal(0, 0, w).getSignature());
    proposalSigner = (r, b) -> Optional.of(fx.falconSeal(0, 0, PqAnchor.proposalMessage(CHAIN, H, r, b.getHash().getBytes())));
    prepareSigner = (r, b) -> Optional.of(fx.falconSeal(0, 0, PqAnchor.prepareMessage(CHAIN, H, r, b.getHash().getBytes())));
    commitSigner = m -> Optional.of(fx.falconSeal(0, 0, m));
    extrasSigner = List::of;
    rcSigner =
        (id, cert) ->
            Optional.of(
                fx.falconSeal(
                    0,
                    0,
                    cert.isPresent()
                        ? PqAnchor.roundChangeMessage(
                            CHAIN, H, id.getRoundNumber(), cert.get().getRound(), cert.get().getBlock().getHash().getBytes())
                        : PqAnchor.roundChangeMessage(CHAIN, H, id.getRoundNumber())));
    localKey = spy(fx.nodes.getNode(0).getNodeKey());
    localFactory =
        new MessageFactory(
            localKey,
            codec,
            (h, i, w) -> {
              wireSigns.incrementAndGet();
              return localWire.apply(w);
            });
    multicaster =
        new ValidatorMulticaster() {
          @Override
          public void send(final MessageData message) {
            wire.add(message);
          }

          @Override
          public void send(final MessageData message, final Collection<Address> denylist) {
            wire.add(message);
          }
        };
    transmitter = new QbftMessageTransmitter(localFactory, multicaster);
    validator = mock(MessageValidator.class);
    when(validator.validateProposal(any())).thenReturn(true);
    when(validator.validatePrepare(any())).thenReturn(true);
    when(validator.validateCommit(any())).thenReturn(true);
    blockCreator = mock(QbftBlockCreator.class);
    when(blockCreator.createSealedBlock(any(), anyInt(), any())).thenAnswer(i -> i.getArgument(0));
    when(blockCreator.createSealedBlock(any(), anyInt(), any(), any())).thenAnswer(i -> i.getArgument(0));
    protocolSchedule = mock(QbftProtocolSchedule.class);
    when(protocolSchedule.getBlockImporter(any())).thenReturn(mock(QbftBlockImporter.class));
    parentHeader = new QbftBlockHeaderTestFixture().number(H - 1).buildHeader();
  }

  @AfterEach
  public void tearDown() {
    AerePqEcdsaFree.uninstall();
    AerePqEcdsaFree.resetE04();
    PqCommitEnforcement.useGrammarExtrasForTesting(null);
    PqSealCache.instance().clear();
    AereDecidedHook.reset();
    AereD412Fixture.uninstallAll();
  }

  // ------------------------------------------------------------------------------------------------- (12) and the two send points

  @Test
  public void oneWireSealPerEmittedMessageAndTheWireIsRoundStateAndTheEchoAtThePreparedSendPoint() {
    final QbftRound q = localRound(0);
    final TBlock b = block(0x01, 0);
    when(blockCreator.createBlock(anyLong(), any())).thenReturn(new QbftBlockCreator.BlockCreationResult(b, Optional.empty()));
    q.startRoundWith(new RoundChangeArtifacts(List.of(), Optional.empty()), 0L);
    // the own proposal, then the own prepare (the round is not prepared yet: RoundState asks prepares >= quorum, 3)
    assertThat(codes()).containsExactly(QbftV1.PROPOSAL, QbftV1.PREPARE);
    q.handlePrepareMessage(peerPrepare(1, 0, b));
    assertThat(codes()).containsExactly(QbftV1.PROPOSAL, QbftV1.PREPARE);
    q.handlePrepareMessage(peerPrepare(2, 0, b));
    assertThat(codes()).containsExactly(QbftV1.PROPOSAL, QbftV1.PREPARE, QbftV1.COMMIT);
    assertOneSigningEachAndTheWireIsTheState(q);
  }

  @Test
  public void oneWireSealPerEmittedMessageAndTheWireIsRoundStateAndTheEchoAtTheAcceptanceSendPoint() {
    final QbftRound q = localRound(0);
    final TBlock b = block(0x02, 0);
    // three prepares before the proposal: its acceptance makes the node prepared (the first send point)
    q.handlePrepareMessage(peerPrepare(1, 0, b));
    q.handlePrepareMessage(peerPrepare(2, 0, b));
    q.handlePrepareMessage(peerPrepare(3, 0, b));
    q.handleProposalMessage(peerProposal(1, 0, b));
    assertThat(codes()).containsExactly(QbftV1.COMMIT, QbftV1.PREPARE);
    assertThat(wireSigns.get()).as("WIRE-1 once: the commit (a prepare carries no wire seal)").isEqualTo(1);
    assertThat(commitSigns.get()).as("COMMIT-2 signed once (D-337)").isEqualTo(1);
    assertThat(prepareSigns.get()).isEqualTo(1);
    assertTheOwnCommitIsTheWire(q, bytesOf(QbftV1.COMMIT));
    verify(localKey, never()).sign(any(Bytes32.class));
    assertThat(AerePqEcdsaFree.e04Lines()).as(AerePqEcdsaFree.e04LastLine()).isZero();
  }

  @Test
  public void aNodeNotPreparedDoesNotCountItsUnsentCommit() {
    final QbftRound q = localRound(0);
    final TBlock b = block(0x03, 0);
    q.handleProposalMessage(peerProposal(1, 0, b));
    assertThat(codes()).as("the own prepare only").containsExactly(QbftV1.PREPARE);
    assertThat(q.getRoundState().getCommitMessages()).as("no own Commit before it is sent").isEmpty();
    assertThat(hookOwn).as("no own Commit handed to the decided-head hook").isEmpty();
    // two peer commits: with an own Commit counted at acceptance (upstream) the quorum of 3 would be reached
    q.handleCommitMessage(peerCommit(2, 0, b));
    q.handleCommitMessage(peerCommit(3, 0, b));
    assertThat(q.getRoundState().isCommitted()).as("two received commits are not a quorum of 3").isFalse();
    assertThat(importsTried.get()).isZero();
  }

  @Test
  public void theOwnCommitThatCompletesTheQuorumImportsTheBlock() {
    final QbftRound q = localRound(0);
    final TBlock b = block(0x04, 0);
    q.handleProposalMessage(peerProposal(1, 0, b));
    q.handleCommitMessage(peerCommit(2, 0, b));
    q.handleCommitMessage(peerCommit(3, 0, b));
    assertThat(importsTried.get()).isZero();
    // the prepare that makes the node prepared sends its Commit, which completes the quorum: the import is attempted now (no
    // later commit would trigger it: every peer has already sent its own)
    q.handlePrepareMessage(peerPrepare(2, 0, b));
    assertThat(importsTried.get()).isZero();
    q.handlePrepareMessage(peerPrepare(3, 0, b));
    assertThat(codes()).containsExactly(QbftV1.PREPARE, QbftV1.COMMIT);
    assertThat(q.getRoundState().isCommitted()).isTrue();
    assertThat(importsTried.get()).as("the import is attempted when the own Commit completes the quorum").isEqualTo(1);
  }

  // ------------------------------------------------------------------------------------------------- (6) E-04, the proposal

  @Test
  public void e04TheProposalWithoutItsSealIsNotSent() {
    proposalSigner = (r, b) -> Optional.empty();
    proposeAndExpectNothing("no PROPOSAL-1");
  }

  @Test
  public void e04TheProposalWhoseSignerThrowsIsNotSent() {
    proposalSigner =
        (r, b) -> {
          throw new IllegalStateException("planted signer failure");
        };
    proposeAndExpectNothing("threw");
  }

  @Test
  public void e04TheProposalWhoseWire1FailsAfterItsSealIsNotSent() {
    localWire = w -> Optional.empty();
    proposeAndExpectNothing("WIRE-1");
    assertThat(proposalSigns.get()).as("the PROPOSAL-1 seal succeeded").isEqualTo(1);
    assertThat(wireSigns.get()).as("WIRE-1 tried once").isEqualTo(1);
  }

  // ------------------------------------------------------------------------------------------------- (6) E-04, the prepare

  @Test
  public void e04ThePrepareWithoutItsSealIsNotSentNorRecorded() {
    prepareSigner = (r, b) -> Optional.empty();
    prepareAndExpectNothing("no PREPARE-1");
  }

  @Test
  public void e04ThePrepareWhoseSignerThrowsIsNotSentNorRecorded() {
    prepareSigner =
        (r, b) -> {
          throw new IllegalStateException("planted signer failure");
        };
    prepareAndExpectNothing("threw");
  }

  // ------------------------------------------------------------------------------------------------- (6) E-04, the commit

  @Test
  public void e04TheCommitWithoutCommit2IsNotSentNorRecordedAtEitherSendPoint() {
    commitSigner = m -> Optional.empty();
    commitAtBothSendPointsAndExpectNothing("no COMMIT-2");
  }

  @Test
  public void e04TheCommitWhoseFalconSignerThrowsIsNotSentNorRecorded() {
    commitSigner =
        m -> {
          throw new IllegalStateException("planted signer failure");
        };
    commitAtBothSendPointsAndExpectNothing("COMMIT-2");
  }

  @Test
  public void e04TheCommitWithoutTheExtrasItsAnchorParentRequiresIsNotSent() {
    grammarExtras.set(true);
    extrasSigner = List::of;
    commitAtBothSendPointsAndExpectNothing("extras");
    assertThat(extraSigns.get()).as("the extras were tried").isPositive();
  }

  @Test
  public void e04TheCommitWhoseWire1FailsAfterCommit2IsNotSent() {
    localWire = w -> Optional.empty();
    commitAtBothSendPointsAndExpectNothing("WIRE-1");
    assertThat(commitSigns.get()).as("COMMIT-2 succeeded").isPositive();
  }

  @Test
  public void underTheBrakeTheFalconOnlyCommitIsSentAndCounted() {
    // the brake: at an anchor parent the grammar requires no extras (anchorParentByConfig is false under it); the SLH-DSA signing
    // that fails there must not cost the node its vote
    grammarExtras.set(false);
    extrasSigner = List::of;
    final QbftRound q = localRound(0);
    final TBlock b = block(0x05, 0);
    q.handlePrepareMessage(peerPrepare(1, 0, b));
    q.handlePrepareMessage(peerPrepare(2, 0, b));
    q.handlePrepareMessage(peerPrepare(3, 0, b));
    q.handleProposalMessage(peerProposal(1, 0, b));
    assertThat(codes()).contains(QbftV1.COMMIT);
    // 2026-11-10 (E09, plantings): the wire is judged FIRST, by an assertion (assertTheOwnCommitIsTheWire asks the decoding with
    // assertThatCode), so a transmitter that drops the wire seal makes this probe red from an ASSERTION with its motive, not from the
    // decoder's exception thrown by a bare Commit.decode (measured: e09-transmitator-fara-sigiliu, "rosii din alt motiv")
    assertTheOwnCommitIsTheWire(q, bytesOf(QbftV1.COMMIT));
    final Commit sent = Commit.decode(bytesOf(QbftV1.COMMIT));
    assertThat(sent.getExtraSeals()).isEmpty();
    assertThat(sent.getFalconSeal()).isPresent();
    assertThat(AerePqEcdsaFree.e04Lines()).isZero();
  }

  @Test
  public void belowHeTheCommitWithoutItsSealIsSentAsToday() {
    AerePqEcdsaFree.install(H + 100);
    commitSigner = m -> Optional.empty();
    final QbftRound q = localRound(0);
    final TBlock b = block(0x06, 0);
    q.handlePrepareMessage(peerPrepareToday(1, 0, b));
    q.handlePrepareMessage(peerPrepareToday(2, 0, b));
    q.handlePrepareMessage(peerPrepareToday(3, 0, b));
    q.handleProposalMessage(peerProposalToday(1, 0, b));
    assertThat(codes()).as("today: an ECDSA-only Commit, then the prepare").containsExactly(QbftV1.COMMIT, QbftV1.PREPARE);
    final Commit sent = Commit.decode(bytesOf(QbftV1.COMMIT));
    assertThat(sent.getFalconSeal()).isEmpty();
    assertThat(sent.getCommitSeal()).isNotEqualTo(CommitPayload.ZERO_COMMIT_SEAL);
    assertThat(wireSigns.get()).isZero();
    assertThat(AerePqEcdsaFree.e04Lines()).isZero();
  }

  @Test
  public void belowHeTheProposalWithoutItsSealIsSentAsToday() {
    AerePqEcdsaFree.install(H + 100);
    proposalSigner = (r, b) -> Optional.empty();
    final QbftRound q = localRound(0);
    final TBlock b = block(0x07, 0);
    when(blockCreator.createBlock(anyLong(), any())).thenReturn(new QbftBlockCreator.BlockCreationResult(b, Optional.empty()));
    q.startRoundWith(new RoundChangeArtifacts(List.of(), Optional.empty()), 0L);
    assertThat(codes()).containsExactly(QbftV1.PROPOSAL, QbftV1.PREPARE);
    assertThat(AerePqEcdsaFree.e04Lines()).isZero();
    assertThat(wireSigns.get()).isZero();
  }

  // ------------------------------------------------------------------------------------------------- (6) E-04, the round change

  @Test
  public void e04TheRoundChangeWithoutItsSealIsNotSentNorRecorded() {
    rcSigner = (id, cert) -> Optional.empty();
    roundChangeAndExpectNothing("no ROUNDCHANGE-1");
  }

  @Test
  public void e04TheRoundChangeWhoseSignerThrowsIsNotSentNorRecorded() {
    rcSigner =
        (id, cert) -> {
          throw new IllegalStateException("planted signer failure");
        };
    roundChangeAndExpectNothing("threw");
  }

  @Test
  public void e04TheRoundChangeWhoseWire1FailsIsNotSentNorRecorded() {
    localWire = w -> Optional.empty();
    roundChangeAndExpectNothing("WIRE-1");
    assertThat(rcSigns.get()).as("ROUNDCHANGE-1 succeeded").isEqualTo(1);
  }

  @Test
  public void belowHeTheRoundChangeWithoutItsSealIsSentAsToday() {
    AerePqEcdsaFree.install(H + 100);
    rcSigner = (id, cert) -> Optional.empty();
    final Mgr m = manager(rc -> Optional.empty(), false);
    m.manager.handleBlockTimerExpiry(new ConsensusRoundIdentifier(H, 0));
    m.manager.roundExpired(new RoundExpiry(new ConsensusRoundIdentifier(H, 0)));
    assertThat(codes()).containsExactly(QbftV1.ROUND_CHANGE);
    assertThat(AerePqEcdsaFree.e04Lines()).isZero();
  }

  @Test
  public void theOwnRoundChangeRecordedIsTheOneSentWithOneWireSeal() {
    final List<RoundChange> appended = new ArrayList<>();
    final Mgr m =
        manager(
            rc -> {
              appended.add(rc);
              return Optional.empty();
            },
            false);
    m.manager.handleBlockTimerExpiry(new ConsensusRoundIdentifier(H, 0));
    m.manager.roundExpired(new RoundExpiry(new ConsensusRoundIdentifier(H, 0)));
    assertThat(codes()).containsExactly(QbftV1.ROUND_CHANGE);
    assertThat(appended).hasSize(1);
    assertThat(appended.get(0).encode()).as("the round change recorded is the one sent").isEqualTo(bytesOf(QbftV1.ROUND_CHANGE));
    assertThat(RoundChange.decode(bytesOf(QbftV1.ROUND_CHANGE), codec).getAuthor()).isEqualTo(fx.address(0));
    assertThat(wireSigns.get()).isEqualTo(1);
    assertThat(rcSigns.get()).isEqualTo(1);
    verify(localKey, never()).sign(any(Bytes32.class));
  }

  // ------------------------------------------------------------------------------------------------- (1) the re-nesting

  @Test
  public void theProposalOfRoundOneReNestsEveryRoundChangeWithAZeroSlotOnTheRealProposerPath() {
    // the locked value: B0 prepared at round 0 by nodes 1, 2, 3; node 1's round change carries that certificate
    final TBlock b0 = block(0x10, 0);
    final List<SignedData<PreparePayload>> prepares = new ArrayList<>();
    for (int n = 1; n <= 3; n++) {
      prepares.add(peerPrepare(n, 0, b0).getSignedPayload());
    }
    final PreparedCertificate cert = new PreparedCertificate(b0, prepares, 0, Optional.empty());
    final RoundChange rc1 = peerRoundChange(1, 1, Optional.of(cert));
    final RoundChange rc2 = peerRoundChange(2, 1, Optional.empty());
    assertThat(rc1.getSignedPayload().aereSlot()).as("received with its wire seal").isNotEqualTo(AereWireSeal.ZERO_SLOT);
    final List<RoundChange> quorum = new ArrayList<>();
    final Mgr m =
        manager(
            rc -> {
              if (!rc.getAuthor().equals(fx.address(0))) {
                return Optional.empty();
              }
              quorum.add(rc1);
              quorum.add(rc2);
              quorum.add(rc);
              return Optional.<Collection<RoundChange>>of(List.copyOf(quorum));
            },
            true);
    m.manager.handleBlockTimerExpiry(new ConsensusRoundIdentifier(H, 0));
    m.manager.roundExpired(new RoundExpiry(new ConsensusRoundIdentifier(H, 0)));
    assertThat(AerePqEcdsaFree.e04Lines()).as("refused: %s", AerePqEcdsaFree.e04LastLine()).isZero();
    assertThat(codes()).as("the proposal of round 1 is sent").contains(QbftV1.PROPOSAL, QbftV1.ROUND_CHANGE);
    // AERE E09 review #2 (2026-11-10): the wire proposal of round 1 judged by an assertion first, its bytes = the copy in the
    // RoundState of round 1, and WIRE-1 once per wire-sealed message (the own round change and this proposal)
    final Proposal p = assertTheWireProposalDecodes(bytesOf(QbftV1.PROPOSAL));
    assertTheOwnProposalIsTheWire(
        rounds.stream().filter(r -> r.getRoundIdentifier().getRoundNumber() == 1).reduce((x, y) -> y).orElseThrow(),
        bytesOf(QbftV1.PROPOSAL));
    assertThat(wireSigns.get())
        .as("WIRE-1 once per wire-sealed message: the own round change and the proposal of round 1")
        .isEqualTo(2);
    assertThat(p.getRoundIdentifier()).isEqualTo(new ConsensusRoundIdentifier(H, 1));
    assertThat(p.getBlock().getHash()).as("the locked value, at round 1").isEqualTo(b0.atRound(1).getHash());
    assertThat(p.getRoundChanges()).hasSize(3);
    for (int i = 0; i < 3; i++) {
      final SignedData<RoundChangePayload> nested = p.getRoundChanges().get(i);
      final RoundChange original = quorum.get(i);
      assertThat(nested.aereSlot()).as("nested slot %s", i).isEqualTo(AereWireSeal.ZERO_SLOT);
      assertThat(nested.getPayload().encoded())
          .as("nested payload %s verbatim", i)
          .isEqualTo(original.getSignedPayload().getPayload().encoded());
      assertThat(nested.getAuthor()).as("nested author %s", i).isEqualTo(original.getAuthor());
    }
    assertThat(p.getPrepares()).hasSize(3);
    for (int i = 0; i < 3; i++) {
      assertThat(p.getPrepares().get(i).encode()).as("prepare %s copied unchanged", i).isEqualTo(prepares.get(i).encode());
    }
    verify(localKey, never()).sign(any(Bytes32.class));
  }

  @Test
  public void aNestedRoundChangeKeptWithItsReceivedSlotIsRefusedByTheOwnDecoderWithItsMotive() {
    // the positive control of the motive: the proposal the planting "keep the received slot" would build
    final RoundChange rc1 = peerRoundChange(1, 1, Optional.empty());
    final MessageFactory.StageEMessage<Proposal> kept =
        localFactory.emitProposal(
            new ConsensusRoundIdentifier(H, 1),
            block(0x11, 1),
            Optional.empty(),
            List.of(rc1.getSignedPayload()),
            List.of(),
            proposalSigner.apply(1, block(0x11, 1)).orElseThrow());
    assertThat(kept.message()).isEmpty();
    assertThat(kept.refusal()).contains(AereWireSeal.CODE_SLOT).contains("is not 65 zero bytes");
  }

  @Test
  public void belowHeTheNestedRoundChangesKeepTheirSignedDataAsToday() {
    AerePqEcdsaFree.install(H + 100);
    final RoundChange today = peerFactory(1).createRoundChange(new ConsensusRoundIdentifier(H, 1), Optional.empty());
    final RoundChangeArtifacts a = RoundChangeArtifacts.create(List.of(today));
    assertThat(a.getRoundChanges().get(0)).isSameAs(today.getSignedPayload());
  }

  // ------------------------------------------------------------------------------------------------- the review fixes (2026-11-10)

  @Test
  public void theAcceptanceSendPointTriesAFailedImportOnceAsBelowHe() {
    // AERE E09 review #1 (2026-11-10): the reproduction of the review (AereE09RevizieTest, 2 attempts) with the bound the fix
    // asks: the importer fails (the mock answers false), the own Commit sent at the acceptance completes the quorum, and the
    // import is attempted ONCE, as below H_e (a second beforeOwnImport would be a second block execution on the QBFT thread)
    final QbftRound q = localRound(0);
    final TBlock b = block(0x31, 0);
    q.handlePrepareMessage(peerPrepare(1, 0, b));
    q.handlePrepareMessage(peerPrepare(2, 0, b));
    q.handlePrepareMessage(peerPrepare(3, 0, b));
    q.handleCommitMessage(peerCommit(2, 0, b));
    q.handleCommitMessage(peerCommit(3, 0, b));
    assertThat(importsTried.get()).as("no import before the proposal").isZero();
    q.handleProposalMessage(peerProposal(1, 0, b));
    assertThat(codes()).as("the own commit at the acceptance send point").contains(QbftV1.COMMIT);
    assertThat(q.getRoundState().isCommitted()).as("two held commits and the own one: a quorum of 3").isTrue();
    assertThat(importsTried.get())
        .as("ONE import attempt (beforeOwnImport) at the acceptance send point with an importer that fails (review #1: was 2)")
        .isEqualTo(1);
  }

  @Test
  public void theAcceptanceSendPointTriesASuccessfulImportOnce() {
    // AERE E09 review #1 (2026-11-10): the control of the counter: a successful import is attempted once too
    final QbftBlockImporter ok = mock(QbftBlockImporter.class);
    when(ok.importBlock(any(), any())).thenReturn(true);
    when(protocolSchedule.getBlockImporter(any())).thenReturn(ok);
    final QbftRound q = localRound(0);
    final TBlock b = block(0x32, 0);
    q.handlePrepareMessage(peerPrepare(1, 0, b));
    q.handlePrepareMessage(peerPrepare(2, 0, b));
    q.handlePrepareMessage(peerPrepare(3, 0, b));
    q.handleCommitMessage(peerCommit(2, 0, b));
    q.handleCommitMessage(peerCommit(3, 0, b));
    q.handleProposalMessage(peerProposal(1, 0, b));
    assertThat(importsTried.get()).as("a successful import is attempted once").isEqualTo(1);
  }

  @Test
  public void e04TheProposalThatDoesNotReEncodeToItsSealedBytesIsNotSent() {
    // AERE E09 review #4 (2026-11-10): E and WIRE-1 cover the emitter's bytes, while the wire carries the RE-ENCODING of the
    // decoded object (XMessageData.create(object)); with a block codec that does not re-encode identically (DriftingCodec) the
    // own emitter refuses with that motive (E-04), and nothing is sent
    localFactory =
        new MessageFactory(
            localKey,
            new DriftingCodec(),
            (h, i, w) -> {
              wireSigns.incrementAndGet();
              return localWire.apply(w);
            });
    transmitter = new QbftMessageTransmitter(localFactory, multicaster);
    proposeAndExpectNothing("does not re-encode to the bytes its wire seal covers");
    assertThat(wireSigns.get()).as("WIRE-1 was signed: the refusal is at the re-encoding, after the seal").isEqualTo(1);
  }

  @Test
  public void belowHeTheEmittersRefuseSoTheReEncodingGuardIsNotOnTodaysPath() {
    // AERE E09 review #4 (2026-11-10): the re-encoding guard lives in decodeOwn, reached only through emit*, and every emit*
    // refuses below H_e (requireStageE): with H_e above the height, today's builders (create*) remain the only path
    AerePqEcdsaFree.install(H + 100);
    final ConsensusRoundIdentifier r0 = new ConsensusRoundIdentifier(H, 0);
    final TBlock b = block(0x41, 0);
    final FalconSeal seal = fx.falconSeal(0, 0, Bytes32.ZERO);
    assertThatThrownBy(() -> localFactory.emitCommit(r0, b.getHash(), seal, List.of()))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("below H_e");
    assertThatThrownBy(() -> localFactory.emitPrepare(r0, b.getHash(), seal))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("below H_e");
    assertThatThrownBy(() -> localFactory.emitProposal(r0, b, Optional.empty(), List.of(), List.of(), seal))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("below H_e");
    assertThat(wireSigns.get()).as("no WIRE-1 below H_e").isZero();
  }

  // ------------------------------------------------------------------------------------------------- the helpers

  private void assertOneSigningEachAndTheWireIsTheState(final QbftRound q) {
    assertThat(wireSigns.get()).as("WIRE-1 once per wire-sealed message: the proposal and the commit").isEqualTo(2);
    assertThat(proposalSigns.get()).as("PROPOSAL-1 once").isEqualTo(1);
    assertThat(prepareSigns.get()).as("PREPARE-1 once").isEqualTo(1);
    assertThat(commitSigns.get()).as("COMMIT-2 once (D-337)").isEqualTo(1);
    assertThat(extraSigns.get()).as("the extras at most once").isLessThanOrEqualTo(1);
    verify(localKey, never()).sign(any(Bytes32.class));
    assertTheOwnProposalIsTheWire(q, bytesOf(QbftV1.PROPOSAL));
    final Prepare own = Prepare.decode(bytesOf(QbftV1.PREPARE));
    assertThat(own.getAuthor()).isEqualTo(fx.address(0));
    assertThat(own.getSignedPayload().aereSlot()).isEqualTo(AereWireSeal.ZERO_SLOT);
    assertThat(q.getRoundState().constructPreparedCertificate().orElseThrow().getPrepares())
        .as("the own prepare recorded is the one sent")
        .anyMatch(sd -> sd.encode().equals(bytesOf(QbftV1.PREPARE)));
    assertTheOwnCommitIsTheWire(q, bytesOf(QbftV1.COMMIT));
    assertThat(AerePqEcdsaFree.e04Lines()).as(AerePqEcdsaFree.e04LastLine()).isZero();
  }

  private Proposal assertTheWireProposalDecodes(final Bytes onTheWire) {
    // AERE E09 review #2 (2026-11-10): the wire proposal is judged FIRST by an assertion with its motive (assertThatCode), so a
    // transmitter that drops or replaces its wire seal makes the probe red from an ASSERTION, not from the decoder's exception
    assertThatCode(() -> Proposal.decode(onTheWire, codec))
        .as("the wire proposal decodes (its wire seal verifies)")
        .doesNotThrowAnyException();
    final Proposal p = Proposal.decode(onTheWire, codec);
    assertThat(p.getAuthor()).as("the wire proposal decodes with this node as author").isEqualTo(fx.address(0));
    assertThat(p.getSignedPayload().aereSlot()).as("the wire proposal carries a wire seal").isNotEqualTo(AereWireSeal.ZERO_SLOT);
    return p;
  }

  private void assertTheOwnProposalIsTheWire(final QbftRound q, final Bytes onTheWire) {
    // AERE E09 review #2 (2026-11-10): the BYTES of the proposal kept in RoundState are the bytes on the wire (not only its block
    // hash): the half of 10.11 (12) about the Proposal, as assertTheOwnCommitIsTheWire is for the Commit
    final Proposal p = assertTheWireProposalDecodes(onTheWire);
    assertThat(heldProposal(q.getRoundState()).encode()).as("RoundState = the wire (the bytes of the proposal)").isEqualTo(onTheWire);
    assertThat(q.getRoundState().getProposedBlock().orElseThrow().getHash()).isEqualTo(p.getBlock().getHash());
  }

  private static Proposal heldProposal(final RoundState rs) {
    try {
      final Field f = RoundState.class.getDeclaredField("proposalMessage");
      f.setAccessible(true);
      return ((Optional<?>) f.get(rs)).map(Proposal.class::cast).orElseThrow();
    } catch (final ReflectiveOperationException e) {
      throw new IllegalStateException("AereE09EmissionTest: RoundState.proposalMessage is not readable", e);
    }
  }

  private void assertTheOwnCommitIsTheWire(final QbftRound q, final Bytes onTheWire) {
    assertThatCode(() -> Commit.decode(onTheWire)).as("the wire commit decodes (its wire seal verifies)").doesNotThrowAnyException();
    verify(localKey, never()).sign(any(Bytes32.class));
    final Commit decoded = Commit.decode(onTheWire);
    assertThat(decoded.getAuthor()).as("the wire commit decodes with this node as author").isEqualTo(fx.address(0));
    assertThat(decoded.getCommitSeal()).as("the commit seal field: 65 zero bytes").isEqualTo(CommitPayload.ZERO_COMMIT_SEAL);
    final List<Commit> mine =
        q.getRoundState().getCommitMessages().stream().filter(c -> c.getAuthor().equals(fx.address(0))).toList();
    assertThat(mine).as("one own Commit in RoundState").hasSize(1);
    assertThat(mine.get(0).encode()).as("RoundState = the wire").isEqualTo(onTheWire);
    assertThat(hookOwn).as("the decided-head hook got the own Commit once").hasSize(1);
    assertThat(hookOwn.get(0)).as("the hook (and its echo) holds the SAME object as RoundState").isSameAs(mine.get(0));
  }

  private void proposeAndExpectNothing(final String reason) {
    final QbftRound q = localRound(0);
    final TBlock b = block(0x20, 0);
    when(blockCreator.createBlock(anyLong(), any())).thenReturn(new QbftBlockCreator.BlockCreationResult(b, Optional.empty()));
    q.startRoundWith(new RoundChangeArtifacts(List.of(), Optional.empty()), 0L);
    assertThat(codes()).as("nothing on the wire: no proposal, and no prepare after a proposal not sent").isEmpty();
    assertThat(q.getRoundState().getProposedBlock()).as("no own proposal in RoundState").isEmpty();
    assertThat(prepareSigns.get()).as("no prepare built").isZero();
    assertE04(AerePqEcdsaFree.MessageKind.PROPOSAL, reason);
    verify(localKey, never()).sign(any(Bytes32.class));
  }

  private void prepareAndExpectNothing(final String reason) {
    final QbftRound q = localRound(0);
    final TBlock b = block(0x21, 0);
    q.handleProposalMessage(peerProposal(1, 0, b));
    q.handlePrepareMessage(peerPrepare(2, 0, b));
    q.handlePrepareMessage(peerPrepare(3, 0, b));
    assertThat(codes()).as("no prepare on the wire").doesNotContain(QbftV1.PREPARE);
    // two received prepares are under the quorum of 3: had the own prepare been recorded, the round would be prepared
    assertThat(q.getRoundState().isPrepared()).as("no own prepare recorded").isFalse();
    assertE04(AerePqEcdsaFree.MessageKind.PREPARE, reason);
    verify(localKey, never()).sign(any(Bytes32.class));
  }

  private void commitAtBothSendPointsAndExpectNothing(final String reason) {
    // the acceptance send point
    final QbftRound a = localRound(0);
    final TBlock b = block(0x22, 0);
    a.handlePrepareMessage(peerPrepare(1, 0, b));
    a.handlePrepareMessage(peerPrepare(2, 0, b));
    a.handlePrepareMessage(peerPrepare(3, 0, b));
    a.handleProposalMessage(peerProposal(1, 0, b));
    // the prepared send point (a second round of the same height: another round, so E-04 is logged once per height and type)
    final QbftRound p = localRound(1);
    final TBlock b1 = block(0x23, 1);
    p.handleProposalMessage(peerProposal(2, 1, b1));
    p.handlePrepareMessage(peerPrepare(1, 1, b1));
    p.handlePrepareMessage(peerPrepare(3, 1, b1));
    assertThat(codes()).as("no commit on the wire").doesNotContain(QbftV1.COMMIT);
    for (final QbftRound q : List.of(a, p)) {
      assertThat(q.getRoundState().getCommitMessages()).as("no own commit recorded").isEmpty();
    }
    assertThat(hookOwn).as("no own commit as evidence").isEmpty();
    assertThat(AerePqEcdsaFree.e04Withheld()).as("withheld at both send points").isEqualTo(2);
    assertE04(AerePqEcdsaFree.MessageKind.COMMIT, reason);
    verify(localKey, never()).sign(any(Bytes32.class));
  }

  private void roundChangeAndExpectNothing(final String reason) {
    final List<RoundChange> appended = new ArrayList<>();
    final Mgr m =
        manager(
            rc -> {
              appended.add(rc);
              return Optional.empty();
            },
            false);
    m.manager.handleBlockTimerExpiry(new ConsensusRoundIdentifier(H, 0));
    m.manager.roundExpired(new RoundExpiry(new ConsensusRoundIdentifier(H, 0)));
    assertThat(codes()).as("no round change on the wire").isEmpty();
    assertThat(appended).as("no own round change recorded").isEmpty();
    assertE04(AerePqEcdsaFree.MessageKind.ROUND_CHANGE, reason);
    verify(localKey, never()).sign(any(Bytes32.class));
  }

  private void assertE04(final AerePqEcdsaFree.MessageKind kind, final String reason) {
    assertThat(AerePqEcdsaFree.e04Lines()).as("one E-04 line per height and type").isEqualTo(1);
    assertThat(AerePqEcdsaFree.e04LastLine())
        .startsWith(AerePqEcdsaFree.CODE_E04)
        .contains("a " + kind + " for height " + H + " is NOT sent")
        .contains(reason);
  }

  private List<Integer> codes() {
    return wire.stream().map(MessageData::getCode).toList();
  }

  private Bytes bytesOf(final int code) {
    final List<Bytes> b = wire.stream().filter(m -> m.getCode() == code).map(MessageData::getData).toList();
    assertThat(b).as("exactly one message of code %s on the wire", code).hasSize(1);
    return b.get(0);
  }

  private TBlock block(final int salt, final int round) {
    return new TBlock(H, parentHeader.getHash(), Bytes.of(salt), round);
  }

  private QbftRound localRound(final int r) {
    final RoundState rs = new RoundState(new ConsensusRoundIdentifier(H, r), QUORUM, validator);
    final QbftRound q =
        spy(
            new QbftRound(
                rs,
                blockCreator,
                fx.blockInterface,
                protocolSchedule,
                Subscribers.create(),
                localKey,
                fx.address(0),
                localFactory,
                transmitter,
                mock(RoundTimer.class),
                parentHeader));
    doAnswer(
            inv -> {
              proposalSigns.incrementAndGet();
              return proposalSigner.apply(r, inv.getArgument(0));
            })
        .when(q)
        .proposalSealFor(any());
    doAnswer(
            inv -> {
              prepareSigns.incrementAndGet();
              return prepareSigner.apply(r, inv.getArgument(0));
            })
        .when(q)
        .prepareSealFor(any());
    doAnswer(
            inv -> {
              commitSigns.incrementAndGet();
              return commitSigner.apply(inv.getArgument(1));
            })
        .when(q)
        .pqSign(anyLong(), any());
    doAnswer(
            inv -> {
              extraSigns.incrementAndGet();
              return extrasSigner.get();
            })
        .when(q)
        .extraSealsFor(any(), any());
    return q;
  }

  private MessageFactory peerFactory(final int n) {
    return new MessageFactory(
        fx.nodes.getNode(n).getNodeKey(), codec, (h, i, w) -> Optional.of(fx.falconSeal(n, n, w).getSignature()));
  }

  private Proposal peerProposal(final int n, final int r, final QbftBlock b) {
    return peerFactory(n)
        .emitProposal(
            new ConsensusRoundIdentifier(H, r),
            b,
            Optional.empty(),
            List.of(),
            List.of(),
            fx.falconSeal(n, n, PqAnchor.proposalMessage(CHAIN, H, r, b.getHash().getBytes())))
        .message()
        .orElseThrow();
  }

  private Prepare peerPrepare(final int n, final int r, final QbftBlock b) {
    return peerFactory(n)
        .emitPrepare(
            new ConsensusRoundIdentifier(H, r),
            b.getHash(),
            fx.falconSeal(n, n, PqAnchor.prepareMessage(CHAIN, H, r, b.getHash().getBytes())))
        .message()
        .orElseThrow();
  }

  private Commit peerCommit(final int n, final int r, final QbftBlock b) {
    // COMMIT-2 is not judged here (RoundState's validator is a mock); the wire seal is, by the decoder
    return peerFactory(n)
        .emitCommit(new ConsensusRoundIdentifier(H, r), b.getHash(), fx.falconSeal(n, n, Bytes32.ZERO), List.of())
        .message()
        .orElseThrow();
  }

  private RoundChange peerRoundChange(final int n, final int r, final Optional<PreparedCertificate> cert) {
    final Bytes32 m =
        cert.isPresent()
            ? PqAnchor.roundChangeMessage(CHAIN, H, r, cert.get().getRound(), cert.get().getBlock().getHash().getBytes())
            : PqAnchor.roundChangeMessage(CHAIN, H, r);
    return peerFactory(n)
        .emitRoundChange(new ConsensusRoundIdentifier(H, r), cert, fx.falconSeal(n, n, m))
        .message()
        .orElseThrow();
  }

  private Proposal peerProposalToday(final int n, final int r, final QbftBlock b) {
    return peerFactory(n)
        .createProposal(
            new ConsensusRoundIdentifier(H, r),
            b,
            Optional.empty(),
            List.of(),
            List.of(),
            Optional.of(fx.falconSeal(n, n, PqAnchor.proposalMessage(CHAIN, H, r, b.getHash().getBytes()))));
  }

  private Prepare peerPrepareToday(final int n, final int r, final QbftBlock b) {
    return peerFactory(n)
        .createPrepare(
            new ConsensusRoundIdentifier(H, r),
            b.getHash(),
            Optional.of(fx.falconSeal(n, n, PqAnchor.prepareMessage(CHAIN, H, r, b.getHash().getBytes()))));
  }

  /** The height manager under test and its spy. */
  private static final class Mgr {
    private final QbftBlockHeightManager manager;

    private Mgr(final QbftBlockHeightManager manager) {
      this.manager = manager;
    }
  }

  private Mgr manager(final Function<RoundChange, Optional<Collection<RoundChange>>> onAppend, final boolean proposerOfRoundOne) {
    final QbftFinalState finalState = mock(QbftFinalState.class);
    when(finalState.getValidatorMulticaster()).thenReturn(multicaster);
    when(finalState.getBlockTimer()).thenReturn(mock(BlockTimer.class));
    when(finalState.getRoundTimer()).thenReturn(mock(RoundTimer.class));
    when(finalState.getQuorum()).thenReturn(QUORUM);
    final Clock clock = mock(Clock.class);
    when(finalState.getClock()).thenReturn(clock);
    when(finalState.isLocalNodeProposerForRound(any()))
        .thenAnswer(inv -> proposerOfRoundOne && ((ConsensusRoundIdentifier) inv.getArgument(0)).getRoundNumber() == 1);
    final RoundChangeManager rcm = mock(RoundChangeManager.class);
    when(rcm.appendRoundChangeMessage(any())).thenAnswer(inv -> onAppend.apply(inv.getArgument(0)));
    // AERE D-620 hhgq (put by the hhgq port): the height validates once and adds with the "Validated" variant
    when(rcm.isMessageValid(any())).thenReturn(true);
    when(rcm.appendValidatedRoundChangeMessage(any())).thenAnswer(inv -> onAppend.apply(inv.getArgument(0)));
    final QbftRoundFactory roundFactory = mock(QbftRoundFactory.class);
    when(roundFactory.createNewRound(any(), anyInt()))
        .thenAnswer(
            inv -> {
              final int round = inv.getArgument(1);
              final QbftRound created = localRound(round);
              rounds.add(created);
              return created;
            });
    final MessageValidatorFactory mvf = mock(MessageValidatorFactory.class);
    final FutureRoundProposalMessageValidator future = mock(FutureRoundProposalMessageValidator.class);
    when(future.validateProposalMessage(any())).thenReturn(true);
    when(mvf.createFutureRoundProposalMessageValidator(anyLong(), any())).thenReturn(future);
    when(mvf.createMessageValidator(any(), any())).thenReturn(validator);
    final QbftBlockHeightManager m =
        spy(
            new QbftBlockHeightManager(
                parentHeader, finalState, rcm, roundFactory, clock, mvf, localFactory, mock(QbftValidatorProvider.class)));
    doAnswer(
            inv -> {
              rcSigns.incrementAndGet();
              return rcSigner.apply(inv.getArgument(0), inv.getArgument(1));
            })
        .when(m)
        .roundChangeSealFor(any(), any());
    return new Mgr(m);
  }

  /**
   * AERE E09 review #4 (2026-11-10): a block codec whose FIRST writing of a block is the one KnownCodec writes and every later
   * writing appends one byte (both are read back): the bytes the emitter seals are not the bytes the decoded object re-encodes to.
   */
  private static final class DriftingCodec implements QbftBlockCodec {
    private final Map<Hash, QbftBlock> known = new HashMap<>();
    private final Map<Hash, Integer> writes = new HashMap<>();

    @Override
    public QbftBlock readFrom(final RLPInput in) {
      final Bytes read = in.readBytes();
      final QbftBlock b = known.get(Hash.wrap(Bytes32.wrap(read.slice(0, 32))));
      if (b == null) {
        throw new RLPException("AereE09EmissionTest: unknown block " + read);
      }
      return b;
    }

    @Override
    public void writeTo(final QbftBlock block, final RLPOutput out) {
      known.put(block.getHash(), block);
      final int n = writes.merge(block.getHash(), 1, Integer::sum);
      out.writeBytes(n == 1 ? block.getHash().getBytes() : Bytes.concatenate(block.getHash().getBytes(), Bytes.of(n)));
    }
  }

  /** A block codec that writes a block's hash and reads back the very block written (the round trip of the test's blocks). */
  private static final class KnownCodec implements QbftBlockCodec {
    private final Map<Hash, QbftBlock> known = new HashMap<>();

    @Override
    public QbftBlock readFrom(final RLPInput in) {
      final Hash h = Hash.wrap(Bytes32.wrap(in.readBytes()));
      final QbftBlock b = known.get(h);
      if (b == null) {
        throw new RLPException("AereE09EmissionTest: unknown block " + h);
      }
      return b;
    }

    @Override
    public void writeTo(final QbftBlock block, final RLPOutput out) {
      known.put(block.getHash(), block);
      out.writeBytes(block.getHash().getBytes());
    }
  }
}
