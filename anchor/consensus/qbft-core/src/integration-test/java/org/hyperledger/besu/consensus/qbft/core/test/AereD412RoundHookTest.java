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
package org.hyperledger.besu.consensus.qbft.core.test;

import static java.util.Collections.emptyList;
import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockInterfaceAdaptor;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedConsensus;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedHook;
import org.hyperledger.besu.consensus.qbft.core.support.RoundSpecificPeers;
import org.hyperledger.besu.consensus.qbft.core.support.TestContext;
import org.hyperledger.besu.consensus.qbft.core.support.TestContextBuilder;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 3: the two wiring points inside the REAL {@code
 * QbftRound} (and the observe point inside the real {@code QbftController}), run by the upstream
 * integration harness (TestContext: the real controller, rounds, block importer and chain).
 *
 * <p>A recording hook is installed as the process hook; height 1 is decided at round 5 (a future-round
 * proposal with a round-change certificate, the peers' prepares, the peers' commits). What the round
 * must hand the hook:
 *
 * <ul>
 *   <li>its own Commit, when it creates it (at the proposal), exactly once, authored by the local node;
 *   <li>the decision of its own round, exactly once, AFTER the block is in the chain, with the block
 *       the chain now holds at height 1;
 *   <li>and those two must fit the wiring's own filter ({@code
 *       AereDecidedConsensus.isVoteOfOwnDecision}): the real own commit is a vote of the real decision
 *       (2026-10-01).
 * </ul>
 *
 * And the controller must have shown the hook the consensus messages it received.
 */
public class AereD412RoundHookTest {

  private static final int NETWORK_SIZE = 5;
  private static final int ROUND = 5;

  private final Clock fixedClock = Clock.fixed(Instant.ofEpochSecond(100), ZoneId.systemDefault());
  private final TestContext context =
      new TestContextBuilder()
          .validatorCount(NETWORK_SIZE)
          .indexOfFirstLocallyProposedBlock(0)
          .clock(fixedClock)
          .buildAndStart();
  private final ConsensusRoundIdentifier futureRoundId = new ConsensusRoundIdentifier(1, ROUND);
  private final RoundSpecificPeers futurePeers = context.roundSpecificPeers(futureRoundId);

  /** What the round and the controller hand the hook, and the chain height at each call. */
  private final class Recording extends AereDecidedHook {
    private final List<Commit> ownCommits = new ArrayList<>();
    private final List<QbftBlock> decided = new ArrayList<>();
    private final List<Integer> decidedRounds = new ArrayList<>();
    private final List<Long> heightAtDecision = new ArrayList<>();
    private final List<Long> heightBeforeImport = new ArrayList<>();
    private final List<QbftBlock> journaled = new ArrayList<>();
    private final List<Integer> journaledRounds = new ArrayList<>();
    private final List<Integer> journaledCommits = new ArrayList<>();
    private int observed;

    @Override
    public void observe(final BftMessage<?> message, final QbftMessage raw) {
      observed++;
    }

    @Override
    public void ownCommit(final Commit localCommit) {
      ownCommits.add(localCommit);
    }

    @Override
    public void beforeOwnImport(final QbftBlock sealed, final int round, final List<Commit> counted) {
      journaled.add(sealed);
      journaledRounds.add(round);
      journaledCommits.add(counted.size());
      heightBeforeImport.add(context.getBlockchain().getChainHeadBlockNumber());
    }

    @Override
    public void ownRoundDecided(final QbftBlock imported, final int round) {
      decided.add(imported);
      decidedRounds.add(round);
      heightAtDecision.add(context.getBlockchain().getChainHeadBlockNumber());
    }
  }

  @AfterEach
  public void resetHook() {
    AereDecidedHook.reset();
  }

  @Test
  public void theRealRoundHandsTheHookItsOwnCommitAndItsDecisionAfterTheImport() {
    final Recording hook = new Recording();
    AereDecidedHook.install(hook);
    final QbftBlock proposal =
        context.createBlockForProposalFromChainHead(
            60, futurePeers.getProposer().getNodeAddress(), ROUND);
    final int quorum = BftHelpers.calculateRequiredValidatorQuorum(NETWORK_SIZE);
    final List<SignedData<RoundChangePayload>> roundChanges =
        futurePeers.createSignedRoundChangePayload(futureRoundId);
    futurePeers
        .getProposer()
        .injectProposalForFutureRound(futureRoundId, roundChanges, emptyList(), proposal);
    assertThat(hook.ownCommits)
        .as("the round hands its own commit to the hook when it creates it (proposal accepted)")
        .hasSize(1);
    assertThat(hook.ownCommits.get(0).getAuthor())
        .isEqualTo(context.getLocalNodeParams().getAddress());
    assertThat(hook.ownCommits.get(0).getRoundIdentifier()).isEqualTo(futureRoundId);
    assertThat(hook.decided).as("nothing is decided at the proposal").isEmpty();
    for (int i = 0; i < quorum - 1; i++) {
      futurePeers.getNonProposing(i).injectPrepare(futureRoundId, proposal.getHash());
    }
    for (int i = 0; i < quorum - 1; i++) {
      futurePeers.getNonProposing(i).injectCommit(futureRoundId, proposal);
    }
    assertThat(context.getBlockchain().getChainHeadBlockNumber()).as("height 1 imported").isEqualTo(1);
    assertThat(hook.decided).as("the decision of the own round, once").hasSize(1);
    assertThat(hook.decided.get(0).getHeader().getNumber()).isEqualTo(1);
    assertThat(hook.decided.get(0).getHash())
        .as("the decided block is the block the chain holds at height 1")
        .isEqualTo(context.getBlockchain().getChainHeadHeader().getHash());
    assertThat(hook.heightAtDecision)
        .as("the hook is told after the block is in the chain")
        .containsExactly(1L);
    assertThat(hook.decidedRounds)
        .as("with the round that COMMITTED, the round of the own commit handed at the proposal")
        .containsExactly(ROUND);
    assertThat(hook.ownCommits.get(0).getRoundIdentifier().getRoundNumber())
        .isEqualTo(hook.decidedRounds.get(0));
    // 2026-10-01: the wiring keeps an own commit as a vote only through AereDecidedConsensus
    // .isVoteOfOwnDecision; its own proofs build the own commit the way the filter presumes, so here
    // the filter is asked about the REAL round's own commit, the REAL imported (sealed) block and the
    // REAL round. If it said no, the wiring would drop every own commit in production, and a node that
    // is one of exactly Q deciders would never retain the proof the echo needs.
    final QbftBlockInterface blockInterface =
        new QbftBlockInterfaceAdaptor(new BftBlockInterface(new QbftExtraDataCodec()));
    assertThat(
            AereDecidedConsensus.isVoteOfOwnDecision(
                blockInterface, hook.ownCommits.get(0), hook.decided.get(0), hook.decidedRounds.get(0)))
        .as("the wiring's filter keeps the real round's own commit, on the real imported block and round")
        .isTrue();
    assertThat(
            AereDecidedConsensus.isVoteOfOwnDecision(
                blockInterface, hook.ownCommits.get(0), hook.decided.get(0), 0))
        .as("control: at round 0, where this node never voted, the same commit is no vote")
        .isFalse();
    assertThat(hook.ownCommits).as("still one own commit").hasSize(1);
    // D-412, project 2(c), J1: the decision is handed to the journal BEFORE the import (the chain still at 0), with the
    // block the chain then holds, the committing round and the commits it counted. Plant "scrie-dupa-import" -> RED.
    assertThat(hook.heightBeforeImport)
        .as("J1: the journal is written before the block is in the chain")
        .containsExactly(0L);
    assertThat(hook.journaled.get(0).getHash())
        .as("the journaled block is the block the chain then holds")
        .isEqualTo(hook.decided.get(0).getHash());
    assertThat(hook.journaledRounds).containsExactly(ROUND);
    assertThat(hook.journaledCommits.get(0))
        .as("with at least a quorum of counted commits")
        .isGreaterThanOrEqualTo(quorum);
    assertThat(hook.observed)
        .as("the controller showed the hook every message it received (proposal, prepares, commits)")
        .isGreaterThanOrEqualTo(1 + 2 * (quorum - 1));
  }
}
