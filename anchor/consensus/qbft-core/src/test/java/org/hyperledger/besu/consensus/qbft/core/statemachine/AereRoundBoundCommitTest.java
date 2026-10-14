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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV3;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts;
import org.hyperledger.besu.consensus.qbft.core.validation.CommitValidator;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidator;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), D-470, pasul 5 (2026-10-02): RF2 REDONE ON THE NEW FORM (project 5.4; marker AERE-Q3-RF2-V3). The adversary of
 * AIP-22 holds every classical key and no post-quantum key: it signs a commit of round 4 with A's classical key and copies A's
 * genuine post-quantum seal from A's honest round-0 (or round-2) commit. {@link AereRoundFreeCommitTest} measures the gap below
 * H_r (RED by design: the round-free seal vouches for any round). Here each defect probe is run on BOTH sides of H_r: below H_r
 * it must count (the control that the fixture expresses the attack; if it did not, the probe above would prove nothing), from
 * H_r - 1 it must not, and the honest round-4 vote must still count (the refusal is about the round, nothing else).
 *
 * <ul>
 *   <li>RF2-A: the copy is refused with AERE-PQ-COMMIT-R-01;
 *   <li>RF2-Q1: the collector of the decided head does not assemble a round-2 quorum from seals of rounds 0 and 2;
 *   <li>RF2-RS (closes a NEMASURAT of D-470): the RoundState of the lab (the D-454 path from H_fin, the REAL CommitValidator
 *       on the one target) does not commit on Q forged round-4 commits carrying seals of rounds 0 and 2.
 * </ul>
 */
public class AereRoundBoundCommitTest {

  private static final long ANCHOR = 50L;
  private static final long V2 = 51L;
  private static final long HR = 52L;
  private static final long N = 100L;
  private static final Hash P = Hash.hash(Bytes.of(9));

  private AereD412Fixture fx;
  private TBlock block;
  private TBlock other;

  @BeforeEach
  public void arm() {
    AereD412Fixture.uninstallAll();
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    block = new TBlock(N, P, Bytes.of(0x0b), 0);
    other = new TBlock(N, P, Bytes.of(0x0c), 0);
  }

  @AfterEach
  public void disarm() {
    AereD412Fixture.uninstallAll();
  }

  private static void below() {
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(AereD412Fixture.CHAIN, ANCHOR, Map.of(ANCHOR, 0), OptionalInt.empty(), false)
            .withAnchorV2Block(V2));
  }

  private static void above() {
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(AereD412Fixture.CHAIN, ANCHOR, Map.of(ANCHOR, 0), OptionalInt.empty(), false)
            .withAnchorV2Block(V2)
            .withCommitRoundBlock(HR));
  }

  /** The adversary's commit of {@code round} on {@code b}: A's classical seal over the round's digest, a copied PQ seal. */
  private Commit forged(final int who, final TBlock b, final int round, final Optional<FalconSeal> seal) {
    final TBlock proposal = b.atRound(round);
    final Hash commitHash = fx.blockInterface.replaceRoundForCommitBlock(proposal, round).getHash();
    final SECPSignature ecdsa = fx.nodes.getNode(who).getNodeKey().sign(Bytes32.wrap(commitHash.getBytes()));
    return fx.nodes
        .getMessageFactory(who)
        .createCommit(new ConsensusRoundIdentifier(N, round), proposal.getHash(), ecdsa, seal);
  }

  private AereVoteCounts.Target target(final int round) {
    return AereVoteCounts.Target.atRound(fx.blockInterface, block, N, round);
  }

  // ------------------------------------------------------------------------------------------ RF2-A

  @Test
  public void rf2aBelowHrTheCopyCountsWhichIsTheGapTheFixtureExpresses() {
    below();
    final Collection<Address> set = fx.addresses(0, 1, 2, 3);
    final Commit copied = forged(0, block, 4, fx.honest(0, block, 0).getFalconSeal());
    assertThat(AereVoteCounts.refusal(copied.getSignedPayload(), set, target(4), fx.armed()))
        .as("control: below H_r the round-0 seal vouches for the round-4 vote (the gap A_q, documented)")
        .isEmpty();
  }

  @Test
  public void rf2aFromHrMinusOneTheCopyIsRefusedWithR01AndTheHonestVoteCounts() {
    above();
    final Collection<Address> set = fx.addresses(0, 1, 2, 3);
    final Commit copied = forged(0, block, 4, fx.honest(0, block, 0).getFalconSeal());
    final Optional<String> refusal = AereVoteCounts.refusal(copied.getSignedPayload(), set, target(4), fx.armed());
    assertThat(refusal).as("AERE-Q3-RF2-V3 RF2-A: a round-0 seal does not vouch for a round-4 vote").isPresent();
    assertThat(refusal.get()).startsWith(PqAnchorV3.COMMIT_R_01);
    assertThat(AereVoteCounts.refusal(fx.honest(0, block, 4).getSignedPayload(), set, target(4), fx.armed()))
        .as("control: the honest round-4 vote over M_4 counts")
        .isEmpty();
    assertThat(
            AereVoteCounts.refusal(
                forged(0, block, 4, fx.honest(0, other, 4).getFalconSeal()).getSignedPayload(), set, target(4), fx.armed()))
        .as("control: a genuine seal over another block is refused")
        .isPresent();
  }

  // ------------------------------------------------------------------------------------------ RF2-Q1

  private AereDecisionEvidence evidence() {
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    return new AereDecisionEvidence(
        fx.blockInterface,
        new AereDecisionEvidence.ValidatorSets() {
          @Override
          public Optional<Collection<Address>> afterBlock(final Hash onchainHash) {
            return Optional.of(all);
          }

          @Override
          public Collection<Address> admission(final long height) {
            return all;
          }
        },
        fx.armed(),
        fx::generation,
        fx::sizeOf,
        ANCHOR,
        AereDecisionEvidence.DEFAULT_WINDOW);
  }

  /**
   * A and B commit honestly at round 0, C at round 2; then A and B's classical seals for round 2 with their round-0 PQ seals.
   * With {@code cToo}, C committed at round 0 (and the collector never heard a round-2 commit of C), and the adversary copies
   * C's round-0 seal into round 2 as well: every copied seal of ONE other round, and no honest vote of C to shadow the copy (review
   * of step 5, second pass, point 7: a counted honest vote of the same author and digest would make the copy invisible).
   */
  private Optional<?> quorumAfterTheAttack(final boolean cToo) {
    final AereDecisionEvidence ev = evidence();
    final Commit a0 = fx.honest(0, block, 0);
    final Commit b0 = fx.honest(1, block, 0);
    ev.observeCommit(a0);
    ev.observeCommit(b0);
    if (!cToo) {
      ev.observeCommit(fx.honest(2, block, 2));
    }
    assertThat(ev.quorumFor(block)).as("control: honestly no round holds Q = 3 commits").isEmpty();
    ev.observeCommit(forged(0, block, 2, a0.getFalconSeal()));
    ev.observeCommit(forged(1, block, 2, b0.getFalconSeal()));
    if (cToo) {
      ev.observeCommit(forged(2, block, 2, fx.honest(2, block, 0).getFalconSeal()));
    }
    return ev.quorumFor(block);
  }

  @Test
  public void rf2q1BelowHrTheQuorumIsAssembledWhichIsTheGap() {
    below();
    assertThat(quorumAfterTheAttack(false))
        .as("control: below H_r the collector assembles a round-2 quorum from seals made in rounds 0 and 2 (the gap)")
        .isPresent();
  }

  @Test
  public void rf2q1FromHrMinusOneNoQuorumIsAssembledFromSealsOfOtherRounds() {
    above();
    assertThat(quorumAfterTheAttack(false))
        .as("AERE-Q3-RF2-V3 RF2-Q1: only the seals of round 2 count, so there is no round-2 quorum")
        .isEmpty();
    assertThat(quorumAfterTheAttack(true))
        .as("AERE-Q3-RF2-V3 RF2-Q1: nor from three copied seals of round 0")
        .isEmpty();
    final AereDecisionEvidence ev = evidence();
    ev.observeCommit(fx.honest(0, block, 2));
    ev.observeCommit(fx.honest(1, block, 2));
    ev.observeCommit(fx.honest(2, block, 2));
    assertThat(ev.quorumFor(block)).as("control: three honest round-2 commits ARE a quorum").isPresent();
  }

  // ------------------------------------------------------------------------------------------ RF2-RS

  /** A RoundState of round 4 on the block, whose commit validation is the REAL CommitValidator on the one target. */
  private RoundState roundFour() {
    final CommitValidator real = new CommitValidator(fx.addresses(0, 1, 2, 3), target(4), fx.armed());
    final MessageValidator mv = mock(MessageValidator.class);
    when(mv.validateProposal(any())).thenReturn(true);
    when(mv.validateCommit(any()))
        .thenAnswer(
            inv -> {
              final Commit c = inv.getArgument(0);
              return real.validate(c);
            });
    return new RoundState(new ConsensusRoundIdentifier(N, 4), 3, mv);
  }

  /**
   * Q forged round-4 commits: A's and B's classical seals with their post-quantum seals of round 0, and C's with its seal of
   * round 2 (or of round 0, {@code cOfRoundZero}: then every copied seal is of ONE other round, the variant a defect that
   * judges every vote against round 0 would let through; review of step 5, point 7).
   */
  private boolean committedOnForgedCommits(final boolean cOfRoundZero) {
    final Commit a0 = fx.honest(0, block, 0);
    final Commit b0 = fx.honest(1, block, 0);
    final Commit c = fx.honest(2, block, cOfRoundZero ? 0 : 2);
    final RoundState rs = roundFour();
    rs.addCommitMessage(forged(0, block, 4, a0.getFalconSeal()));
    rs.addCommitMessage(forged(1, block, 4, b0.getFalconSeal()));
    rs.addCommitMessage(forged(2, block, 4, c.getFalconSeal()));
    rs.setProposedBlock(mock(Proposal.class));
    return rs.isCommitted();
  }

  @Test
  public void rf2rsBelowHrTheRoundStateCommitsOnTheForgedRoundWhichIsTheGap() {
    below();
    assertThat(committedOnForgedCommits(false))
        .as("control: below H_r three forged round-4 commits with copied seals commit the round (the gap)")
        .isTrue();
  }

  @Test
  public void rf2rsFromHrMinusOneTheRoundStateDoesNotCommitOnTheForgedRound() {
    above();
    assertThat(committedOnForgedCommits(false))
        .as("AERE-Q3-RF2-V3 RF2-RS: seals of rounds 0 and 2 do not commit round 4")
        .isFalse();
    assertThat(committedOnForgedCommits(true))
        .as("AERE-Q3-RF2-V3 RF2-RS: nor do three seals of round 0")
        .isFalse();
    final RoundState rs = roundFour();
    rs.addCommitMessage(fx.honest(0, block, 4));
    rs.addCommitMessage(fx.honest(1, block, 4));
    rs.addCommitMessage(fx.honest(2, block, 4));
    rs.setProposedBlock(mock(Proposal.class));
    assertThat(rs.isCommitted()).as("control: three honest round-4 commits commit the round").isTrue();
  }
}
