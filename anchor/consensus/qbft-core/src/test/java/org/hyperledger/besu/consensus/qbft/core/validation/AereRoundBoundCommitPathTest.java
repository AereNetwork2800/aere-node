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
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV3;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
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
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), step 3 (2026-10-01): the commit path through the ONE target object (decision H9) once the commit seal
 * is round-bound. Two actors' worth of material: the honest round-4 vote of node A, and the vote an adversary that
 * breaks ECDSA (A_q) assembles for round 4 out of A's HONEST round-0 post-quantum seal. Below H_r the two are the
 * same bytes, so the copy counts (the gap D-470 names, shown here as the control that the fixture can express the
 * attack); from H_r - 1 the copy is refused with AERE-PQ-COMMIT-R-01 and the honest vote counts. A round outside
 * 0..1024 has no message: refused with AERE-PQ-COMMIT-R-03 under armed enforcement, never an exception. The full RF2
 * proofs (Q1, the RoundState of the laboratory) are step 5.
 */
public class AereRoundBoundCommitPathTest {

  private static final long HR = 50L;
  private static final long HEIGHT = 60L;

  private final AereD412Fixture fx = new AereD412Fixture(4, true);
  private final TBlock block = new TBlock(HEIGHT, Hash.hash(Bytes.of(1)), Bytes.of(0x0c), 0);

  @AfterEach
  public void forgetAnchorConfig() {
    PqAnchorProducer.useConfigForTesting(null);
  }

  private static PqAnchorConfig withHr(final boolean hr) {
    final PqAnchorConfig base =
        new PqAnchorConfig(AereD412Fixture.CHAIN, 5L, Map.of(5L, 0), OptionalInt.empty(), false).withAnchorV2Block(5L);
    return hr ? base.withCommitRoundBlock(HR) : base;
  }

  /** The A_q vote: the ECDSA commit seal of {@code author} for {@code round}, the PQ seal of its round-0 vote. */
  private Commit copiedFromRoundZero(final int author, final int round) {
    final Commit honestZero = fx.honest(author, block, 0);
    final TBlock proposal = block.atRound(round);
    final Hash commitHash = fx.blockInterface.replaceRoundForCommitBlock(proposal, round).getHash();
    final SECPSignature ecdsa = fx.nodes.getNode(author).getNodeKey().sign(Bytes32.wrap(commitHash.getBytes()));
    return fx.nodes
        .getMessageFactory(author)
        .createCommit(new ConsensusRoundIdentifier(HEIGHT, round), proposal.getHash(), ecdsa, honestZero.getFalconSeal(), List.of());
  }

  private Optional<String> judge(final Commit c, final int round, final PqCommitEnforcement e) {
    final AereVoteCounts.Target t = AereVoteCounts.Target.atRound(fx.blockInterface, block, HEIGHT, round);
    final Collection<Address> set = fx.addresses(0, 1, 2, 3);
    return AereVoteCounts.refusal(c.getSignedPayload(), set, t, e);
  }

  @Test
  public void belowHrTheRoundZeroSealCountsForRoundFourWhichIsTheGap() {
    PqAnchorProducer.useConfigForTesting(withHr(false));
    assertThat(judge(fx.honest(1, block, 4), 4, fx.armed())).as("honest round-4 vote").isEmpty();
    assertThat(judge(copiedFromRoundZero(1, 4), 4, fx.armed()))
        .as("control: below H_r the copy is indistinguishable and counts (the fixture expresses the attack)")
        .isEmpty();
  }

  @Test
  public void fromHrMinusOneTheCopyIsRefusedWithR01AndTheHonestVoteCounts() {
    PqAnchorProducer.useConfigForTesting(withHr(true));
    assertThat(PqAnchorProducer.commitSealFormAt(withHr(true), HEIGHT)).isEqualTo(PqAnchorProducer.CommitSealForm.ROUND_BOUND);
    assertThat(judge(fx.honest(1, block, 4), 4, fx.armed())).as("honest round-4 vote over M_4").isEmpty();
    final Optional<String> copy = judge(copiedFromRoundZero(1, 4), 4, fx.armed());
    assertThat(copy).as("the round-0 seal under a round-4 commit").isPresent();
    assertThat(copy.get()).startsWith(PqAnchorV3.COMMIT_R_01);
    // the honest round-0 vote still counts for round 0: the refusal is about the ROUND, nothing else
    assertThat(judge(fx.honest(1, block, 0), 0, fx.armed())).isEmpty();
  }

  @Test
  public void theTargetCarriesTheMessageOfItsOwnRound() {
    PqAnchorProducer.useConfigForTesting(withHr(true));
    final Bytes32 onchain = Bytes32.wrap(block.onchain().getBytes());
    for (final int r : new int[] {0, 1, 4, 1024}) {
      final AereVoteCounts.Target t = AereVoteCounts.Target.atRound(fx.blockInterface, block, HEIGHT, r);
      assertThat(t.pqSealMessage())
          .as("round %s", r)
          .hasValue(Hash.wrap(PqAnchor.commitMessageRound(AereD412Fixture.CHAIN, HEIGHT, r, onchain)));
    }
    PqAnchorProducer.useConfigForTesting(withHr(false));
    final AereVoteCounts.Target t0 = AereVoteCounts.Target.atRound(fx.blockInterface, block, HEIGHT, 0);
    final AereVoteCounts.Target t4 = AereVoteCounts.Target.atRound(fx.blockInterface, block, HEIGHT, 4);
    assertThat(t4.pqSealMessage()).as("below H_r one message for every round (L1)").isEqualTo(t0.pqSealMessage());
    assertThat(t0.pqSealMessage()).hasValue(Hash.wrap(PqAnchor.commitMessage(AereD412Fixture.CHAIN, HEIGHT, onchain)));
  }

  @Test
  public void aRoundOutsideTheRangeHasNoMessageAndIsRefusedWithR03OnlyWhenArmed() {
    PqAnchorProducer.useConfigForTesting(withHr(true));
    final int r = 1025;
    final AereVoteCounts.Target t = AereVoteCounts.Target.atRound(fx.blockInterface, block, HEIGHT, r);
    assertThat(t.pqSealMessage()).isEmpty();
    final TBlock proposal = block.atRound(r);
    final Hash commitHash = fx.blockInterface.replaceRoundForCommitBlock(proposal, r).getHash();
    final SECPSignature ecdsa = fx.nodes.getNode(2).getNodeKey().sign(Bytes32.wrap(commitHash.getBytes()));
    final Commit noSeal =
        fx.nodes.getMessageFactory(2).createCommit(new ConsensusRoundIdentifier(HEIGHT, r), proposal.getHash(), ecdsa, Optional.<FalconSeal>empty(), List.of());
    final Optional<String> armed = judge(noSeal, r, fx.armed());
    assertThat(armed).isPresent();
    assertThat(armed.get()).startsWith(PqAnchorV3.COMMIT_R_03);
    assertThat(judge(noSeal, r, new PqCommitEnforcement(PqCommitEnforcement.DISARMED, fx.registry)))
        .as("unarmed enforcement: nothing changes, as for every other PQ question")
        .isEmpty();
    assertThat(judge(noSeal, r, null)).as("no enforcement: upstream").isEmpty();
  }

  @Test
  public void belowHrTheRefusalTextIsTodaysWithoutTheCode() {
    PqAnchorProducer.useConfigForTesting(withHr(false));
    final Commit badSeal = fx.commit(1, block, 4, 1, 2);
    final Optional<String> r = judge(badSeal, 4, fx.armed());
    assertThat(r).isPresent();
    assertThat(r.get()).doesNotStartWith(PqAnchorV3.COMMIT_R_01).contains("does NOT verify");
    PqAnchorProducer.useConfigForTesting(withHr(true));
    final Optional<String> r2 = judge(fx.commit(1, block, 4, 1, 2), 4, fx.armed());
    assertThat(r2).isPresent();
    assertThat(r2.get()).startsWith(PqAnchorV3.COMMIT_R_01).contains("does NOT verify");
  }
}
