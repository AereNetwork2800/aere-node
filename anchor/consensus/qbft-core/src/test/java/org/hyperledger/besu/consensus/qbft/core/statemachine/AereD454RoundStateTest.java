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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.CommitValidator;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidator;
import org.hyperledger.besu.datatypes.Hash;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE D-454 (2026-09-30): the regression proof of RoundState from H_fin (AIP-22 stage 4), the
 * probe AereD412RoundStateProbe turned around. The fixture is the D-412 one (AereD412Fixture): real
 * Falcon keys, the finality regime installed, the REAL CommitValidator with the post-quantum
 * enforcement armed. Two actors, two contents, two positions: A (node 0) with its own commit, X
 * (node 3) with a copy of A's commit seal in X's envelope, and the copy before or after A's own
 * message and the proposal. Every test has a planted twin (planteaza-d454.py) that must turn it red;
 * the harness d454-roundstate.sh checks that each plant reddens exactly the tests it names.
 */
public class AereD454RoundStateTest {

  private static final long H = 100L;
  private static final int ROUND = 1;
  private static final Hash P = Hash.hash(Bytes.of(9));

  // static regimes (finality, identity, anchor form) are reset before AND after each test, so no
  // other class sharing the JVM can decide which side of H_fin a test runs on (lesson D-200)
  @BeforeEach
  public void clean() {
    AereD412Fixture.uninstallAll();
  }

  @AfterEach
  public void disarm() {
    AereD412Fixture.uninstallAll();
  }

  /** A RoundState on block b whose commit validation is the REAL CommitValidator, every call recorded. */
  private static RoundState round(final AereD412Fixture fx, final TBlock b, final List<Commit> validated) {
    final TBlock proposal = b.atRound(ROUND);
    final Hash commitHash = fx.blockInterface.replaceRoundForCommitBlock(proposal, ROUND).getHash();
    final CommitValidator real =
        new CommitValidator(
            fx.addresses(0, 1, 2, 3),
            new ConsensusRoundIdentifier(H, ROUND),
            proposal.getHash(),
            commitHash,
            commitHash,
            fx.armed());
    final MessageValidator mv = mock(MessageValidator.class);
    when(mv.validateProposal(any())).thenReturn(true);
    when(mv.validateCommit(any()))
        .thenAnswer(
            inv -> {
              final Commit c = inv.getArgument(0);
              validated.add(c);
              return real.validate(c);
            });
    return new RoundState(new ConsensusRoundIdentifier(H, ROUND), 3, mv);
  }

  /** X's copy of A's commit seal, with a garbage Falcon seal claiming A's index. */
  private static Commit garbageCopy(final AereD412Fixture fx, final Commit ofA, final int variant) {
    return fx.copyOf(
        ofA, 3, ROUND, Optional.of(new FalconSeal(0, Bytes.repeat((byte) (0x31 + variant), 600))));
  }

  private static AereD412Fixture finality() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    return fx;
  }

  // ------------------------------------------------------------------------------------------ T1

  @Test
  public void fromHFinACopyBeforeTheProposalNoLongerTakesTheHonestSlot() {
    final AereD412Fixture fx = finality();
    final TBlock b = new TBlock(H, P, Bytes.of(0x0b), 0);
    final Commit ofA = fx.honest(0, b, ROUND);
    final Commit copy = garbageCopy(fx, ofA, 0);
    assertThat(copy.getAuthor()).as("precondition: from H_fin the copy is authored by A").isEqualTo(fx.address(0));
    final RoundState rs = round(fx, b, new ArrayList<>());
    rs.addCommitMessage(copy);
    rs.addCommitMessage(ofA);
    rs.addCommitMessage(fx.honest(1, b, ROUND));
    rs.addCommitMessage(fx.honest(2, b, ROUND));
    assertThat(rs.isCommitted()).as("nothing is committed before the proposal").isFalse();
    assertThat(rs.setProposedBlock(mock(Proposal.class))).isTrue();
    assertThat(rs.getCommitSeals()).as("A's vote is counted: the copy took no slot").hasSize(3);
    assertThat(rs.isCommitted()).as("three honest commits heard: the round is committed").isTrue();
    assertThat(rs.getFalconSeals())
        .as("the copy's garbage Falcon seal is not among the round's seals")
        .doesNotContain(copy.getFalconSeal().orElseThrow())
        .contains(ofA.getFalconSeal().orElseThrow());
  }

  // ------------------------------------------------------------------------------------------ T2

  @Test
  public void fromHFinCopiesFillOnlyTheForeignQuota() {
    final AereD412Fixture fx = finality();
    final TBlock b = new TBlock(H, P, Bytes.of(0x0b), 0);
    final Commit ofA = fx.honest(0, b, ROUND);
    final RoundState rs = round(fx, b, new ArrayList<>());
    for (int i = 0; i < 20; i++) {
      rs.addCommitMessage(garbageCopy(fx, ofA, i));
    }
    rs.addCommitMessage(ofA);
    rs.addCommitMessage(fx.honest(1, b, ROUND));
    rs.addCommitMessage(fx.honest(2, b, ROUND));
    assertThat(rs.setProposedBlock(mock(Proposal.class))).isTrue();
    assertThat(rs.isCommitted())
        .as("twenty copies before A's own message: A's vote still counts")
        .isTrue();
    assertThat(rs.getFalconSeals()).hasSize(3).contains(ofA.getFalconSeal().orElseThrow());
  }

  // ------------------------------------------------------------------------------------------ T3

  @Test
  public void fromHFinAnUnvalidatedCopyNeverCounts() {
    final AereD412Fixture fx = finality();
    final TBlock b = new TBlock(H, P, Bytes.of(0x0b), 0);
    final Commit ofA = fx.honest(0, b, ROUND);
    final RoundState rs = round(fx, b, new ArrayList<>());
    rs.addCommitMessage(garbageCopy(fx, ofA, 0));
    rs.addCommitMessage(fx.honest(1, b, ROUND));
    rs.addCommitMessage(fx.honest(2, b, ROUND));
    assertThat(rs.setProposedBlock(mock(Proposal.class))).isTrue();
    assertThat(rs.getCommitSeals()).as("the copy is not A's vote").hasSize(2);
    assertThat(rs.isCommitted()).as("two honest commits and a copy: not committed").isFalse();
    rs.addCommitMessage(ofA);
    assertThat(rs.isCommitted()).as("A's own message after the proposal completes the round").isTrue();
  }

  // ------------------------------------------------------------------------------------------ T4

  @Test
  public void fromHFinTheReleaseValidatesSelfFirstAndSkipsCountedAuthors() {
    final AereD412Fixture fx = finality();
    final TBlock b = new TBlock(H, P, Bytes.of(0x0b), 0);
    final Commit ofA = fx.honest(0, b, ROUND);
    final Commit ofB = fx.honest(1, b, ROUND);
    final List<Commit> validated = new ArrayList<>();
    final RoundState rs = round(fx, b, validated);
    rs.addCommitMessage(garbageCopy(fx, ofA, 0));
    rs.addCommitMessage(garbageCopy(fx, ofA, 1));
    rs.addCommitMessage(ofA);
    rs.addCommitMessage(ofB);
    assertThat(validated).as("nothing is validated before the proposal").isEmpty();
    assertThat(rs.setProposedBlock(mock(Proposal.class))).isTrue();
    // BftMessage.equals compares the whole signed payload: each copy differs from ofA (envelope, seal)
    assertThat(validated)
        .as("A's and B's own messages validated, the copies never (A's slot was taken)")
        .containsExactly(ofA, ofB);
    assertThat(rs.getCommitSeals()).hasSize(2);
    rs.addCommitMessage(fx.honest(2, b, ROUND));
    assertThat(rs.isCommitted()).isTrue();
  }

  // ------------------------------------------------------------------------------------------ T5

  @Test
  public void fromHFinACountedAuthorIsNotValidatedAgainAfterTheProposal() {
    final AereD412Fixture fx = finality();
    final TBlock b = new TBlock(H, P, Bytes.of(0x0b), 0);
    final Commit ofA = fx.honest(0, b, ROUND);
    final Commit ofB = fx.honest(1, b, ROUND);
    final Commit ofC = fx.honest(2, b, ROUND);
    final List<Commit> validated = new ArrayList<>();
    final RoundState rs = round(fx, b, validated);
    assertThat(rs.setProposedBlock(mock(Proposal.class))).isTrue();
    rs.addCommitMessage(ofA);
    for (int i = 0; i < 3; i++) {
      rs.addCommitMessage(garbageCopy(fx, ofA, i));
    }
    rs.addCommitMessage(ofB);
    rs.addCommitMessage(ofC);
    assertThat(validated)
        .as("copies of an author already counted are not validated")
        .containsExactly(ofA, ofB, ofC);
    assertThat(rs.isCommitted()).isTrue();
  }

  // ------------------------------------------------------------------------------------------ T6

  @Test
  public void fromHFinTheCheapGuardDropsBeforeAnyRecovery() {
    final AereD412Fixture fx = finality();
    final TBlock b = new TBlock(H, P, Bytes.of(0x0b), 0);
    final Commit ofA = fx.honest(0, b, ROUND);
    // three distinct SELF messages of A (its envelope, its commit seal; Falcon by three different keys)
    final Commit s1 = fx.commit(0, b, ROUND, 0, 0);
    final Commit s2 = fx.commit(0, b, ROUND, 0, 1);
    final Commit s3 = fx.commit(0, b, ROUND, 0, 2);
    final AereD454PendingCommits pending = new AereD454PendingCommits();
    assertThat(pending.hold(s1)).isTrue();
    assertThat(pending.hold(s2)).isTrue();
    assertThat(pending.hold(s3)).as("A's SELF quota is full").isFalse();
    int held = 0;
    for (int i = 0; i < 50; i++) {
      if (pending.hold(garbageCopy(fx, ofA, i))) {
        held++;
      }
    }
    assertThat(held).as("the FOREIGN quota").isEqualTo(AereD454PendingCommits.MAX_PER_CLASS);
    assertThat(pending.size()).isEqualTo(2 * AereD454PendingCommits.MAX_PER_CLASS);
    assertThat(pending.classifications())
        .as("once both classes of A are full, nothing more is recovered for A")
        .isEqualTo(3L + AereD454PendingCommits.MAX_PER_CLASS);
  }

  // ------------------------------------------------------------------------------------------ T7

  @Test
  public void fromHFinTheSameMessageTwiceTakesOnePlace() {
    final AereD412Fixture fx = finality();
    final TBlock b = new TBlock(H, P, Bytes.of(0x0b), 0);
    final Commit ofA = fx.honest(0, b, ROUND);
    final Commit c1 = garbageCopy(fx, ofA, 1);
    final AereD454PendingCommits pending = new AereD454PendingCommits();
    assertThat(pending.hold(ofA)).isTrue();
    assertThat(pending.hold(ofA)).as("the same bytes again").isFalse();
    assertThat(pending.hold(c1)).isTrue();
    assertThat(pending.hold(c1)).as("the same copy again").isFalse();
    assertThat(pending.size()).isEqualTo(2);
    assertThat(pending.hold(garbageCopy(fx, ofA, 2)))
        .as("a second, distinct copy still fits the FOREIGN quota: repeats took no place")
        .isTrue();
    assertThat(pending.hold(garbageCopy(fx, ofA, 3))).as("the FOREIGN quota is full").isFalse();
    assertThat(pending.size()).isEqualTo(3);
    assertThat(pending.hold(fx.honest(1, b, ROUND))).as("another author has its own quota").isTrue();
  }

  // ------------------------------------------------------------------------------------------ T8

  @Test
  public void belowHFinTheUpstreamPathIsKeptCallByCall() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final TBlock b = new TBlock(H, P, Bytes.of(0x0b), 0);
    final Commit ofA = fx.honest(0, b, ROUND);
    final Commit ofA2 = fx.commit(0, b, ROUND, 0, 1);
    final Commit copy = garbageCopy(fx, ofA, 0);
    final Commit ofB = fx.honest(1, b, ROUND);
    final Commit ofC = fx.honest(2, b, ROUND);
    assertThat(copy.getAuthor()).as("precondition: below H_fin the copy is X's").isEqualTo(fx.address(3));
    final List<Commit> validated = new ArrayList<>();
    final RoundState rs = round(fx, b, validated);
    rs.addCommitMessage(copy);
    rs.addCommitMessage(ofA);
    rs.addCommitMessage(ofA2);
    rs.addCommitMessage(ofB);
    assertThat(validated).as("upstream: nothing is validated before the proposal").isEmpty();
    assertThat(rs.setProposedBlock(mock(Proposal.class))).isTrue();
    rs.addCommitMessage(ofC);
    rs.addCommitMessage(ofA);
    // upstream: the first message of each author is kept before the proposal (putIfAbsent; A's second
    // dropped), validated at the proposal in insertion order, then every later message is validated
    assertThat(validated)
        .as("the upstream sequence of validations, call by call")
        .containsExactly(copy, ofA, ofB, ofC, ofA);
    assertThat(rs.isCommitted()).isTrue();
    assertThat(rs.getCommitSeals()).hasSize(3);
  }

  // ------------------------------------------------------------------------------------------ T9

  @Test
  public void fromHFinAValidForeignCopyIsAnHonestVote() {
    final AereD412Fixture fx = finality();
    final TBlock b = new TBlock(H, P, Bytes.of(0x0b), 0);
    final Commit ofA = fx.honest(0, b, ROUND);
    // X re-envelopes A's whole vote: A's commit seal AND A's valid Falcon seal
    final Commit reEnveloped = fx.copyOf(ofA, 3, ROUND, ofA.getFalconSeal());
    assertThat(reEnveloped.getAuthor()).isEqualTo(fx.address(0));
    final RoundState rs = round(fx, b, new ArrayList<>());
    rs.addCommitMessage(reEnveloped);
    rs.addCommitMessage(fx.honest(1, b, ROUND));
    rs.addCommitMessage(fx.honest(2, b, ROUND));
    assertThat(rs.setProposedBlock(mock(Proposal.class))).isTrue();
    assertThat(rs.isCommitted())
        .as("from H_fin the envelope does not decide the author: A's vote in X's envelope counts")
        .isTrue();
    assertThat(rs.getCommitSeals()).hasSize(3);
  }
}
