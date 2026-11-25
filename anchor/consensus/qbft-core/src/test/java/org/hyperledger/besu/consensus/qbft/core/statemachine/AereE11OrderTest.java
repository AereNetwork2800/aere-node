/*
 * Copyright contributors to Besu / AERE Network.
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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereE11Messages.EBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftNewChainHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

/**
 * AERE stage E (b), package E11 (written 2026-11-11; AIP-22 draft 33, 10.8 and proofs 10.11 (4), (5), (9), (10), (11)), the
 * Besu-derived controller from H_e: the order of the checks (the windows, the round, the row, the nested lists, then the outer
 * seals), the memo of positive verdicts (the form of 10.8 E11 chose: the memo, not the (row, preimage) key), the relay gate per
 * author and claim, and the refusals counted under their named reasons. Real Falcon-512 keys and the real v3 identity of {@link
 * AereD412Fixture} (N = 4, H_fin = 20), H_e = 40, chain head 40, height in progress 41; every Falcon-512 verification goes through
 * the one verifier of {@link AerePqFinality}, counted. Each refusal is asserted by its named reason AND by the verifications it
 * cost; each admission by the consumer that received it and by the relays.
 */
public class AereE11OrderTest {

  private static final long H_E = 40L;
  private static final long HEAD = 40L;
  private static final long H = 41L;

  private AereD412Fixture fx;
  private AereE11Messages msgs;
  private final AtomicLong verifications = new AtomicLong();
  private final AtomicLong headNumber = new AtomicLong(HEAD);
  private BaseQbftBlockHeightManager hm41;
  private BaseQbftBlockHeightManager hm42;
  private QbftGossiper gossiper;
  private final List<Address> validators = new ArrayList<>();

  @BeforeEach
  public void setUp() {
    AereDecidedHook.reset();
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    msgs = new AereE11Messages(fx);
    AerePqEcdsaFree.install(H_E);
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, this::counted);
    AerePqFinality.installMemo(new AereVerificationMemo());
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> false);
    verifications.set(0L);
    headNumber.set(HEAD);
    validators.clear();
    validators.addAll(fx.addresses(0, 1, 2, 3));
  }

  @AfterEach
  public void tearDown() {
    AerePqFinality.installMemo(null);
    AerePqEcdsaFree.uninstall();
    PqCommitEnforcement.useGrammarExtrasForTesting(null);
    AereD412Fixture.uninstallAll();
    AereDecidedHook.reset();
  }

  // ---------------------------------------------------------------------------------------- 10.11 (4): memo and deduplication

  @Test
  public void aCopyWithGarbageSealBytesAfterTheHonestMessageIsRefusedOnEveryType() {
    final EBlock b = AereE11Messages.block(H, 1);
    final Bytes commitOuter = AereE11Messages.commitOuter(msgs.commitPayload(1, H, 1, b.getHash()));
    final Bytes rcOuter = AereE11Messages.roundChangeOuter(msgs.roundChangePayload(3, H, 1, Optional.empty()), Optional.empty(), List.of());
    final Bytes pOuter = AereE11Messages.proposalOuter(msgs.proposalPayload(0, H, 0, b), List.of(), List.of());
    final Object[][] cases = {
      {QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, H, 1, b.getHash())),
        AereE11Messages.prepare(AereE11Messages.preparePayloadGarbage(2, H, 1, b.getHash())), AereRelayGate.Reason.SEAL},
      {QbftV1.COMMIT, msgs.wireSealed(QbftV1.COMMIT, commitOuter, 1), AereE11Messages.garbageWire(QbftV1.COMMIT, commitOuter),
        AereRelayGate.Reason.WIRE},
      {QbftV1.ROUND_CHANGE, msgs.wireSealed(QbftV1.ROUND_CHANGE, rcOuter, 3), AereE11Messages.garbageWire(QbftV1.ROUND_CHANGE, rcOuter),
        AereRelayGate.Reason.WIRE},
      {QbftV1.PROPOSAL, msgs.wireSealed(QbftV1.PROPOSAL, pOuter, 0), AereE11Messages.garbageWire(QbftV1.PROPOSAL, pOuter),
        AereRelayGate.Reason.WIRE},
    };
    for (final Object[] k : cases) {
      final int code = (Integer) k[0];
      final QbftController c = controller();
      final QbftMessage honest = wire(code, (Bytes) k[1]);
      final QbftMessage garbage = wire(code, (Bytes) k[2]);
      arrive(c, honest);
      final long before = c.aereE11RefusedCount((AereRelayGate.Reason) k[3]);
      arrive(c, garbage);
      assertThat(c.aereE11RefusedCount((AereRelayGate.Reason) k[3])).as("type %s: the copy refused under its reason", code).isEqualTo(before + 1);
      assertThat(handled(code)).as("type %s: only the honest message reaches the engine", code).isEqualTo(1);
      verify(gossiper, never()).send(argThat(m -> m == garbage), anyBoolean(), any());
      verify(gossiper, times(1)).send(argThat(m -> m == honest), anyBoolean(), any());
    }
  }

  @Test
  public void aSecondValidSignatureOfTheAuthorIsHandledAndNeverRelayed() {
    final EBlock b = AereE11Messages.block(H, 1);
    final Bytes commitOuter = AereE11Messages.commitOuter(msgs.commitPayload(1, H, 1, b.getHash()));
    final Bytes rcOuter = AereE11Messages.roundChangeOuter(msgs.roundChangePayload(3, H, 1, Optional.empty()), Optional.empty(), List.of());
    final Bytes pOuter = AereE11Messages.proposalOuter(msgs.proposalPayload(0, H, 0, b), List.of(), List.of());
    final Object[][] cases = {
      {QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, H, 1, b.getHash())),
        AereE11Messages.prepare(msgs.preparePayload(2, H, 1, b.getHash()))},
      {QbftV1.COMMIT, msgs.wireSealed(QbftV1.COMMIT, commitOuter, 1), msgs.wireSealed(QbftV1.COMMIT, commitOuter, 1)},
      {QbftV1.ROUND_CHANGE, msgs.wireSealed(QbftV1.ROUND_CHANGE, rcOuter, 3), msgs.wireSealed(QbftV1.ROUND_CHANGE, rcOuter, 3)},
      {QbftV1.PROPOSAL, msgs.wireSealed(QbftV1.PROPOSAL, pOuter, 0), msgs.wireSealed(QbftV1.PROPOSAL, pOuter, 0)},
    };
    for (final Object[] k : cases) {
      final int code = (Integer) k[0];
      // the precondition of the case: Falcon-512 is randomized, so the second signature is other bytes of the same claim
      assertThat(k[2]).as("type %s: the second signature is other bytes", code).isNotEqualTo(k[1]);
      final QbftController c = controller();
      final QbftMessage first = wire(code, (Bytes) k[1]);
      final QbftMessage second = wire(code, (Bytes) k[2]);
      arrive(c, first);
      arrive(c, second);
      // the form of the memo (10.11 (4)): M' is verified and admitted as a message of its author, handed to the engine (which
      // counts one vote per author), and relayed zero times by the gate on the claim
      assertThat(handled(code)).as("type %s: both copies handed to the engine", code).isEqualTo(2);
      verify(gossiper, times(1)).send(argThat(m -> m == first), anyBoolean(), any());
      verify(gossiper, never()).send(argThat(m -> m == second), anyBoolean(), any());
      assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.CLAIM_RELAYED)).as("type %s", code).isEqualTo(1L);
    }
  }

  @Test
  public void theHonestMessageAfterGarbageCopiesIsVerifiedHandledAndRelayed() {
    final EBlock b = AereE11Messages.block(H, 1);
    // a Prepare right after the proposal (the garbage copies first: its index's and another row's)
    final QbftController c = controller();
    final QbftMessage g1 = wire(QbftV1.PREPARE, AereE11Messages.prepare(AereE11Messages.preparePayloadGarbage(2, H, 0, b.getHash())));
    final QbftMessage g2 = wire(QbftV1.PREPARE, AereE11Messages.prepare(AereE11Messages.preparePayloadGarbage(3, H, 0, b.getHash())));
    final QbftMessage honest = wire(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash())));
    arrive(c, g1);
    arrive(c, g2);
    arrive(c, honest);
    verify(hm41, times(1)).handlePreparePayload(any());
    verify(gossiper, times(1)).send(argThat(m -> m == honest), anyBoolean(), any());
    // a bare RoundChange sent in advance for a future round within the window, its garbage copy first
    final QbftController c2 = controller();
    final Bytes rcOuter = AereE11Messages.roundChangeOuter(msgs.roundChangePayload(1, H, 3, Optional.empty()), Optional.empty(), List.of());
    final QbftMessage rcGarbage = wire(QbftV1.ROUND_CHANGE, AereE11Messages.garbageWire(QbftV1.ROUND_CHANGE, rcOuter));
    final QbftMessage rcHonest = wire(QbftV1.ROUND_CHANGE, msgs.wireSealed(QbftV1.ROUND_CHANGE, rcOuter, 1));
    arrive(c2, rcGarbage);
    arrive(c2, rcHonest);
    verify(hm41, times(1)).handleRoundChangePayload(any());
    verify(gossiper, times(1)).send(argThat(m -> m == rcHonest), anyBoolean(), any());
  }

  @Test
  public void theMemoServesTheSealOfARoundChangeThatArrivedAloneWhenAProposalCarriesIt() {
    final long on = proposalAfterItsRoundChange(true);
    final long off = proposalAfterItsRoundChange(false);
    // memo off: the outer seals (2), three nested round changes and three nested prepares (one each); memo on: the round change
    // of row 1 verified alone before is served from the memo (one verification less)
    assertThat(off).isEqualTo(8L);
    assertThat(on).isEqualTo(7L);
  }

  // ---------------------------------------------------------------------------------------- 10.11 (5): the nested lists

  @Test
  public void anHonestPreparedRoundChangeAndItsReProposalAreAdmittedWithTheBeneficiarysOwnPrepare() {
    final EBlock b = AereE11Messages.block(H, 7);
    final QbftController c = controller();
    // the certificate holds Q = 3 explicit prepares, among them the proposer's own (row 0): no implicit prepare is put first
    arrive(c, wire(QbftV1.ROUND_CHANGE, msgs.roundChange(3, H, 2, Optional.of(b), msgs.prepares(H, 1, b.getHash(), 0, 1, 2))));
    arrive(c, wire(QbftV1.PROPOSAL, roundTwoProposal(b, 0)));
    verify(hm41, times(1)).handleRoundChangePayload(any());
    verify(hm41, times(1)).handleProposalPayload(any());
  }

  @Test
  public void eachNestedRelationRefusesTheCarrierBeforeAnyVerificationUnderItsReason() {
    final EBlock b = AereE11Messages.block(H, 7);
    final PreparedRoundMetadata pr1 = new PreparedRoundMetadata(b.getHash(), 1);
    // N + 1 entries (N = 4, the set of the height in progress): the bound, a refusal of state
    refusedFree(
        QbftV1.PROPOSAL,
        msgs.proposal(0, H, 2, b,
            List.of(msgs.nestedRoundChange(0, H, 2, Optional.of(pr1)), msgs.nestedRoundChange(1, H, 2, Optional.empty()),
                msgs.nestedRoundChange(2, H, 2, Optional.empty()), msgs.nestedRoundChange(3, H, 2, Optional.empty()),
                msgs.nestedRoundChange(0, H, 2, Optional.empty())),
            msgs.prepares(H, 1, b.getHash(), 0, 1, 2)),
        AereRelayGate.Reason.BOUND_N);
    // a repeated index among the round changes: the whole carrier
    refusedFree(
        QbftV1.PROPOSAL,
        msgs.proposal(0, H, 2, b,
            List.of(msgs.nestedRoundChange(1, H, 2, Optional.of(pr1)), msgs.nestedRoundChange(1, H, 2, Optional.empty()),
                msgs.nestedRoundChange(2, H, 2, Optional.empty())),
            msgs.prepares(H, 1, b.getHash(), 0, 1, 2)),
        AereRelayGate.Reason.REPEATED_INDEX);
    // a repeated index among the prepares
    refusedFree(
        QbftV1.ROUND_CHANGE, msgs.roundChange(3, H, 2, Optional.of(b), msgs.prepares(H, 1, b.getHash(), 0, 1, 1)),
        AereRelayGate.Reason.REPEATED_INDEX);
    // a nested round change of another round than the proposal's
    refusedFree(
        QbftV1.PROPOSAL,
        msgs.proposal(0, H, 2, b,
            List.of(msgs.nestedRoundChange(1, H, 2, Optional.of(pr1)), msgs.nestedRoundChange(2, H, 3, Optional.empty()),
                msgs.nestedRoundChange(3, H, 2, Optional.empty())),
            msgs.prepares(H, 1, b.getHash(), 0, 1, 2)),
        AereRelayGate.Reason.NESTED);
    // nested prepares of a round change at a round other than its prepared round
    refusedFree(
        QbftV1.ROUND_CHANGE, msgs.roundChange(3, H, 2, Optional.of(b), msgs.prepares(H, 0, b.getHash(), 0, 1, 2)),
        AereRelayGate.Reason.NESTED);
    // nested prepares whose digest is not the prepared block hash
    refusedFree(
        QbftV1.ROUND_CHANGE,
        msgs.roundChange(3, H, 2, Optional.of(b), msgs.prepares(H, 1, AereE11Messages.block(H, 8).getHash(), 0, 1, 2)),
        AereRelayGate.Reason.NESTED);
    // the prepared round at the target round
    refusedFree(
        QbftV1.ROUND_CHANGE,
        msgs.wireSealed(
            QbftV1.ROUND_CHANGE,
            AereE11Messages.roundChangeOuter(
                msgs.roundChangePayload(3, H, 2, Optional.of(new PreparedRoundMetadata(b.getHash(), 2))),
                Optional.of(b),
                msgs.prepares(H, 2, b.getHash(), 0, 1, 2)),
            3),
        AereRelayGate.Reason.NESTED);
    // prepares in a proposal whose round changes carry no metadata
    refusedFree(
        QbftV1.PROPOSAL,
        msgs.proposal(0, H, 2, b,
            List.of(msgs.nestedRoundChange(1, H, 2, Optional.empty()), msgs.nestedRoundChange(2, H, 2, Optional.empty()),
                msgs.nestedRoundChange(3, H, 2, Optional.empty())),
            msgs.prepares(H, 1, b.getHash(), 0, 1, 2)),
        AereRelayGate.Reason.NESTED);
  }

  @Test
  public void aRefusalOfStepFourIsRememberedOnItsExactBytesAndAStateRefusalIsNot() {
    final EBlock b = AereE11Messages.block(H, 7);
    final QbftController c = controller();
    // a relation of step 4 (a nested round change of another round): it depends on the bytes alone, so the same frame sent again is
    // dropped at the lookup of the byte refusals, read from the counter of hits (not from "zero verifications": a refusal judged
    // again before any verification costs none either)
    final QbftMessage nested =
        wire(
            QbftV1.PROPOSAL,
            msgs.proposal(0, H, 2, b,
                List.of(msgs.nestedRoundChange(1, H, 2, Optional.of(new PreparedRoundMetadata(b.getHash(), 1))),
                    msgs.nestedRoundChange(2, H, 3, Optional.empty()), msgs.nestedRoundChange(3, H, 2, Optional.empty())),
                msgs.prepares(H, 1, b.getHash(), 0, 1, 2)));
    arrive(c, nested);
    arrive(c, wire(QbftV1.PROPOSAL, nested.getData().getData()));
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.NESTED)).isEqualTo(1L);
    assertThat(c.aereRefusedBytesHits()).isEqualTo(1L);
    // a refusal of state (the wire seal of the moment) is never remembered on the bytes: the same frame once the verifier admits it
    // (the generation and the set moved) is admitted
    final QbftController c2 = controller();
    final Bytes commit = msgs.commit(1, H, 1, b.getHash());
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, (h, i, msg, sig) -> false);
    arrive(c2, wire(QbftV1.COMMIT, commit));
    assertThat(c2.aereE11RefusedCount(AereRelayGate.Reason.WIRE)).isEqualTo(1L);
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, this::counted);
    validators.add(Address.fromHexString("0x00000000000000000000000000000000000000ee"));
    arrive(c2, wire(QbftV1.COMMIT, commit));
    assertThat(c2.aereRefusedBytesHits()).isZero();
    verify(hm41, times(1)).handleCommitPayload(any());
  }

  @Test
  public void theRecordOfAdmittedMessagesIsHeldPerAuthorAndAnotherAuthorsTrafficDoesNotEvictIt() {
    // 10.8 "The record of admitted messages", 10.11 (11): A's admitted prepare, then 150 distinct admitted prepares of B (more than
    // the 100 global keys of today's MessageTracker), then A's exact bytes again: dropped at the lookup on exact bytes (DUPLICATE),
    // handed to the engine once, never decoded or verified again
    final EBlock b = AereE11Messages.block(H, 1);
    final QbftController c = controller();
    final Bytes a = AereE11Messages.prepare(msgs.preparePayload(2, H, 0, b.getHash()));
    arrive(c, wire(QbftV1.PREPARE, a));
    for (int r = 1; r <= 150; r++) {
      arrive(c, wire(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(3, H, r, b.getHash()))));
    }
    final long cost = arrive(c, wire(QbftV1.PREPARE, a));
    assertThat(cost).isZero();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.DUPLICATE)).isEqualTo(1L);
    assertThat(handled(QbftV1.PREPARE)).isEqualTo(151);
    assertThat(c.aereAdmittedRecord().heldBy(fx.address(2))).isEqualTo(1);
    assertThat(c.aereAdmittedRecord().heldBy(fx.address(3))).isEqualTo(150);
  }

  @Test
  public void theThreeVectorsOfMoreThanOneRuleAreRefusedUnderTheFirstRuleOfTheBesuOrder() {
    // the Besu order from H_e: the grammar of 10.5 (E07, at decoding: a round-0 proposal carries no lists; prepares = [] iff
    // meta is empty), then step 4 (E11), then validation (validateRoundZeroProposalHasNoRoundChangesOrPrepares); each nested
    // entry of the carrier's height, from a distinct member, with a seal that verifies, so that no unnamed rule can refuse it
    final EBlock b = AereE11Messages.block(H, 7);
    refusedFree(
        QbftV1.PROPOSAL, msgs.proposal(0, H, 0, b, List.of(msgs.nestedRoundChange(1, H, 1, Optional.empty())), List.of()),
        AereRelayGate.Reason.GRAMMAR);
    refusedFree(
        QbftV1.PROPOSAL, msgs.proposal(0, H, 0, b, List.of(), msgs.prepares(H, 0, b.getHash(), 1)), AereRelayGate.Reason.GRAMMAR);
    refusedFree(
        QbftV1.ROUND_CHANGE, msgs.roundChange(3, H, 2, Optional.empty(), msgs.prepares(H, 1, b.getHash(), 0)),
        AereRelayGate.Reason.GRAMMAR);
  }

  // ---------------------------------------------------------------------------------------- 10.11 (9), (10): windows and replay

  @Test
  public void theWindowTheRoundAndTheRowRefuseBeforeAnyVerification() {
    final EBlock far = AereE11Messages.block(H + 20, 3);
    refusedFree(QbftV1.PROPOSAL, msgs.proposal(0, H + 20, 0, far, List.of(), List.of()), AereRelayGate.Reason.WINDOW);
    final Bytes rc1001 =
        msgs.wireSealed(
            QbftV1.ROUND_CHANGE,
            AereE11Messages.roundChangeOuter(msgs.roundChangePayload(1, H, 1001, Optional.empty()), Optional.empty(), List.of()),
            1);
    refusedFree(QbftV1.ROUND_CHANGE, rc1001, AereRelayGate.Reason.ROUND);
    validators.clear();
    validators.addAll(fx.addresses(0, 1, 2));
    refusedFree(QbftV1.COMMIT, msgs.commit(3, H, 1, AereE11Messages.block(H, 1).getHash()), AereRelayGate.Reason.ROW);
  }

  @Test
  public void aHeldVerdictIsNotUsedAcrossAChangeOfTheVerifierGeneration() {
    final QbftController c = controller();
    final long arrival = arrive(c, wire(QbftV1.PROPOSAL, msgs.proposal(1, H + 1, 0, AereE11Messages.block(H + 1, 3), List.of(), List.of())));
    // the verifier installed again between arrival and replay (an epoch or registry change): the held verdict is not used
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, this::counted);
    final long replay = startNextHeight(c);
    assertThat(arrival).isEqualTo(2L);
    assertThat(replay).isEqualTo(2L);
    verify(hm42, times(1)).handleProposalPayload(any());
  }

  @Test
  public void aHeldMessageIsReplayedWithoutAnyVerificationAndRelayedOnceAtItsHeight() {
    final QbftController c = controller();
    final QbftMessage m = wire(QbftV1.PROPOSAL, msgs.proposal(1, H + 1, 0, AereE11Messages.block(H + 1, 3), List.of(), List.of()));
    final long arrival = arrive(c, m);
    verify(gossiper, never()).send(any(), anyBoolean(), any());
    final long replay = startNextHeight(c);
    assertThat(arrival).isEqualTo(2L);
    assertThat(replay).isZero();
    verify(hm42, times(1)).handleProposalPayload(any());
    verify(gossiper, times(1)).send(argThat(x -> x == m), anyBoolean(), any());
  }

  // ---------------------------------------------------------------------------------------- the controller and its helpers

  private long proposalAfterItsRoundChange(final boolean memo) {
    AerePqFinality.installMemo(memo ? new AereVerificationMemo() : null);
    final EBlock b = AereE11Messages.block(H, 7);
    final Bytes rcAlone = msgs.roundChangePayload(1, H, 2, Optional.empty());
    final QbftController c = controller();
    arrive(c, wire(QbftV1.ROUND_CHANGE,
        msgs.wireSealed(QbftV1.ROUND_CHANGE, AereE11Messages.roundChangeOuter(rcAlone, Optional.empty(), List.of()), 1)));
    final Bytes p =
        msgs.proposal(0, H, 2, b,
            List.of(AereE11Messages.nested(rcAlone),
                msgs.nestedRoundChange(2, H, 2, Optional.of(new PreparedRoundMetadata(b.getHash(), 1))),
                msgs.nestedRoundChange(3, H, 2, Optional.empty())),
            msgs.prepares(H, 1, b.getHash(), 0, 1, 2));
    final long n = arrive(c, wire(QbftV1.PROPOSAL, p));
    verify(hm41, times(1)).handleProposalPayload(any());
    return n;
  }

  private Bytes roundTwoProposal(final EBlock b, final int proposer) {
    return msgs.proposal(proposer, H, 2, b,
        List.of(msgs.nestedRoundChange(1, H, 2, Optional.of(new PreparedRoundMetadata(b.getHash(), 1))),
            msgs.nestedRoundChange(2, H, 2, Optional.empty()), msgs.nestedRoundChange(3, H, 2, Optional.empty())),
        msgs.prepares(H, 1, b.getHash(), 0, 1, 2));
  }

  /** A carrier refused under {@code reason}, at no verification, reaching no consumer and no relay. */
  private void refusedFree(final int code, final Bytes data, final AereRelayGate.Reason reason) {
    final QbftController c = controller();
    final long before = c.aereE11RefusedCount(reason);
    final long n = arrive(c, wire(code, data));
    assertThat(c.aereE11RefusedCount(reason)).as("refused under %s", reason).isEqualTo(before + 1);
    assertThat(n).as("verifications spent on a carrier refused under %s", reason).isZero();
    assertThat(handled(code)).as("the engine received the carrier refused under %s", reason).isZero();
    verify(gossiper, never()).send(any(), anyBoolean(), any());
  }

  /** How many times the engine of the height in progress received a message of this type. */
  private int handled(final int code) {
    final String name =
        switch (code) {
          case QbftV1.PROPOSAL -> "handleProposalPayload";
          case QbftV1.PREPARE -> "handlePreparePayload";
          case QbftV1.COMMIT -> "handleCommitPayload";
          default -> "handleRoundChangePayload";
        };
    return (int)
        Mockito.mockingDetails(hm41).getInvocations().stream().filter(i -> i.getMethod().getName().equals(name)).count();
  }

  private QbftController controller() {
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
    hm41 = mock(BaseQbftBlockHeightManager.class);
    hm42 = mock(BaseQbftBlockHeightManager.class);
    gossiper = mock(QbftGossiper.class);
    final QbftBlockHeader head = header(HEAD, Hash.ZERO);
    final QbftBlockHeightManagerFactory factoryOfManagers = mock(QbftBlockHeightManagerFactory.class);
    when(blockchain.getChainHeadHeader()).thenReturn(head);
    when(blockchain.getChainHeadBlockNumber()).thenAnswer(inv -> headNumber.get());
    when(factoryOfManagers.create(any())).thenReturn(hm41, hm42);
    when(hm41.getChainHeight()).thenReturn(H);
    when(hm41.getParentBlockHeader()).thenReturn(head);
    when(hm42.getChainHeight()).thenReturn(H + 1);
    when(finalState.getValidators()).thenAnswer(inv -> List.copyOf(validators));
    when(finalState.isLocalNodeValidator()).thenReturn(true);
    final QbftController c =
        new QbftController(
            blockchain,
            finalState,
            factoryOfManagers,
            gossiper,
            new MessageTracker(100),
            new AereFutureMessageBuffer(10, 1000, HEAD, (h, msg) -> {}),
            AereE11Messages.CODEC);
    c.start();
    return c;
  }

  private long arrive(final QbftController c, final QbftMessage m) {
    final long before = verifications.get();
    final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
    when(e.getMessage()).thenReturn(m);
    c.handleMessageEvent(e);
    return verifications.get() - before;
  }

  private long startNextHeight(final QbftController c) {
    final long before = verifications.get();
    headNumber.set(H);
    c.handleNewBlockEvent(new QbftNewChainHead(header(H, Hash.hash(Bytes.of(4, 1)))));
    return verifications.get() - before;
  }

  private boolean counted(final long h, final int i, final Bytes msg, final Bytes sig) {
    verifications.incrementAndGet();
    return AerePqIdentity.v3KeyAt(h, i, "falcon-512")
        .map(k -> SealSchemes.FALCON_512.verifyRaw(k, msg.toArrayUnsafe(), sig.toArrayUnsafe()))
        .orElse(false);
  }

  private static QbftMessage wire(final int code, final Bytes data) {
    final RawMessage m = new RawMessage(code, data);
    return () -> m;
  }

  private static QbftBlockHeader header(final long n, final Hash hash) {
    final QbftBlockHeader h = mock(QbftBlockHeader.class);
    when(h.getNumber()).thenReturn(n);
    when(h.getHash()).thenReturn(hash);
    return h;
  }
}
