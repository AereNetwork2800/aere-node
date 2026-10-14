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

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts;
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
 * AERE teza Q3, proba RF2 (2026-10-01; PROIECT-PASUL3-BLOCANTE-2026-10-01.md, sectiunea 2.5): under the
 * adversary of AIP-22 (every classical key, no post-quantum key), from H_fin the ROUND of a commit is
 * bound only by its ECDSA commit seal, because under the anchor form the post-quantum commit seal
 * signs M(b) = keccak(RLP["AERE-PQ-COMMIT-1", chainId, n, hash(b)]), which carries no round
 * (QbftRound.pqSealMessageFor, PqAnchorProducer.commitSealMessage).
 *
 * <p>The adversary is simulated by signing the classical commit seal with A's own key (the adversary
 * holds it) over p's digest at round 4, and copying the post-quantum seal from A's honest round-0
 * commit. The defect probes assert the property a round-bound seal would give and are expected to be
 * RED on today's code, each with its marker in the failure text (RF2-A, RF2-Q1); the controls are
 * expected GREEN: the fixture can count an honest round-4 vote, it refuses the same copy carrying a
 * seal over another block, and below the anchor form (the seal signs the round's commit digest) the
 * copy is refused. Real ECDSA keys, real Falcon-512 keys, the real finality regime of the fixture.
 */
public class AereRoundFreeCommitTest {

  private static final long D = 1_000_000L;
  private static final long N = D + 1;
  private static final Hash P = Hash.hash(Bytes.of(9));

  private AereD412Fixture fx;
  private TBlock block;
  private TBlock other;

  @BeforeEach
  public void arm() {
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(
            AereD412Fixture.CHAIN, D - 10, Map.of(D - 10, 0), OptionalInt.empty(), false));
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    block = new TBlock(N, P, Bytes.of(0x0b), 0);
    other = new TBlock(N, P, Bytes.of(0x0c), 0);
  }

  @AfterEach
  public void disarm() {
    AereD412Fixture.uninstallAll();
  }

  /**
   * Node {@code who}'s commit "of round {@code round}" on {@code b}, as the adversary makes it: the
   * classical commit seal over the round's commit digest signed with the node's own classical key,
   * the envelope signed with it too, and the given post-quantum seal.
   */
  private Commit forged(
      final int who, final TBlock b, final int round, final Optional<FalconSeal> seal) {
    final TBlock proposal = b.atRound(round);
    final Hash commitHash = fx.blockInterface.replaceRoundForCommitBlock(proposal, round).getHash();
    final SECPSignature ecdsa =
        fx.nodes.getNode(who).getNodeKey().sign(Bytes32.wrap(commitHash.getBytes()));
    return fx.nodes
        .getMessageFactory(who)
        .createCommit(new ConsensusRoundIdentifier(N, round), proposal.getHash(), ecdsa, seal);
  }

  private AereVoteCounts.Target target(final int round) {
    return AereVoteCounts.Target.atRound(fx.blockInterface, block, N, round);
  }

  @Test
  public void controlsTheFixtureCountsAnHonestRoundFourVoteAndRefusesASealOverAnotherBlock() {
    final Collection<Address> set = fx.addresses(0, 1, 2, 3);
    assertThat(target(4).pqSealMessage())
        .as("control, the fact under test: under the anchor form the post-quantum message is the same in every round")
        .isEqualTo(target(0).pqSealMessage());
    assertThat(target(4).commitDigest())
        .as("control: while the classical commit digest carries the round")
        .isNotEqualTo(target(0).commitDigest());
    assertThat(
            AereVoteCounts.refusal(
                fx.honest(0, block, 4).getSignedPayload(), set, target(4), fx.armed()))
        .as("control: A's honest round-4 commit counts (the fixture can express a counted round-4 vote)")
        .isEmpty();
    final Commit overOther = fx.honest(0, other, 0);
    assertThat(
            AereVoteCounts.refusal(
                forged(0, block, 4, overOther.getFalconSeal()).getSignedPayload(),
                set,
                target(4),
                fx.armed()))
        .as("control: the same copy carrying A's genuine seal over ANOTHER block is refused")
        .isPresent();
  }

  @Test
  public void controlBelowTheAnchorFormTheSealCarriesTheRoundAndTheCopyIsRefused() {
    PqAnchorProducer.useConfigForTesting(PqAnchorConfig.never(AereD412Fixture.CHAIN));
    final Collection<Address> set = fx.addresses(0, 1, 2, 3);
    final Commit honestRoundZero = fx.honest(0, block, 0);
    assertThat(
            AereVoteCounts.refusal(
                forged(0, block, 4, honestRoundZero.getFalconSeal()).getSignedPayload(),
                set,
                target(4),
                fx.armed()))
        .as(
            "control: below the anchor form the post-quantum seal signs the round's commit digest, so a"
                + " round-0 seal does not vote in round 4")
        .isPresent();
  }

  @Test
  public void aCommitOfRoundFourCarryingARoundZeroSealDoesNotCount() {
    final Collection<Address> set = fx.addresses(0, 1, 2, 3);
    final Commit honestRoundZero = fx.honest(0, block, 0);
    final Commit copied = forged(0, block, 4, honestRoundZero.getFalconSeal());
    assertThat(copied.getAuthor())
        .as("control: from H_fin the copy is authored by A (index 0, the signer of its commit seal)")
        .isEqualTo(fx.address(0));
    assertThat(AereVoteCounts.refusal(copied.getSignedPayload(), set, target(4), fx.armed()))
        .as(
            "RF2-A: a post-quantum seal made in round 0 must not vouch for a round-4 vote; under the anchor"
                + " form the seal message carries no round, so only the classical commit seal binds it")
        .isPresent();
  }

  @Test
  public void aQuorumOfOneRoundIsNotAssembledFromSealsOfOtherRounds() {
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence.ValidatorSets sets =
        new AereDecisionEvidence.ValidatorSets() {
          @Override
          public Optional<Collection<Address>> afterBlock(final Hash onchainHash) {
            return Optional.of(all);
          }

          @Override
          public Collection<Address> admission(final long height) {
            return all;
          }
        };
    final AereDecisionEvidence ev =
        new AereDecisionEvidence(
            fx.blockInterface,
            sets,
            fx.armed(),
            fx::generation,
            fx::sizeOf,
            D,
            AereDecisionEvidence.DEFAULT_WINDOW);
    // honestly: A and B commit at round 0, C at round 2; no round holds Q = 3 commits on the block
    final Commit a0 = fx.honest(0, block, 0);
    final Commit b0 = fx.honest(1, block, 0);
    ev.observeCommit(a0);
    ev.observeCommit(b0);
    ev.observeCommit(fx.honest(2, block, 2));
    assertThat(ev.quorumFor(block))
        .as("control: honestly no round holds Q = 3 commits on the block")
        .isEmpty();
    // the adversary: A's and B's classical commit seals for round 2, their post-quantum seals copied from round 0
    ev.observeCommit(forged(0, block, 2, a0.getFalconSeal()));
    ev.observeCommit(forged(1, block, 2, b0.getFalconSeal()));
    assertThat(ev.quorumFor(block))
        .as(
            "RF2-Q1: Q1 must not hold a round-2 quorum assembled from post-quantum seals made in round 0"
                + " (A, B) and round 2 (C)")
        .isEmpty();
  }
}
