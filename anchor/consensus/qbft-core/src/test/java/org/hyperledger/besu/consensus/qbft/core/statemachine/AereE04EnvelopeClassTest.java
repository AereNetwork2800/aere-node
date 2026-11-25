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

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqSealed;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.datatypes.Hash;

import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), E04 (2026-11-04; AIP-22 10.6 entry 9): the ONE envelope-class function, on real messages of three types (the
 * Proposal shares the Prepare's path in {@link AereEnvelopeClass#of}: its signed data is read the same way), from H_fin, below
 * H_fin and from H_e. Two actors in every vector: A's honest message and a copy of it in another validator's envelope.
 */
public class AereE04EnvelopeClassTest {

  private static final long H = 100L;
  private static final int ROUND = 1;
  private final Hash digest = Hash.hash(Bytes.of(0x44));

  @BeforeEach
  @AfterEach
  public void clean() {
    AereD412Fixture.uninstallAll();
    AerePqEcdsaFree.uninstall();
  }

  private static AereD412Fixture finality() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    return fx;
  }

  private Prepare prepareOf(final AereD412Fixture fx, final int envelopeNode, final int sealNode) {
    final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(H, ROUND);
    return fx.nodes
        .getMessageFactory(envelopeNode)
        .createPrepare(
            id,
            digest,
            Optional.of(fx.falconSeal(sealNode, sealNode, PqAnchor.prepareMessage(AereD412Fixture.CHAIN, H, ROUND, digest.getBytes()))));
  }

  private RoundChange roundChangeOf(final AereD412Fixture fx, final int envelopeNode, final int sealNode) {
    return fx.nodes
        .getMessageFactory(envelopeNode)
        .createRoundChange(
            new ConsensusRoundIdentifier(H, ROUND),
            Optional.empty(),
            Optional.of(fx.falconSeal(sealNode, sealNode, PqAnchor.roundChangeMessage(AereD412Fixture.CHAIN, H, ROUND))));
  }

  /** The Commit vector: A's honest commit is SELF, A's public commit seal in node 3's envelope is FOREIGN. */
  @Test
  public void fromHFinACommitCopyInAnotherEnvelopeIsForeign() {
    final AereD412Fixture fx = finality();
    final Commit ofA = fx.honest(0, new TBlock(H, digest, Bytes.of(0x0b), 0), ROUND);
    final Commit copy = fx.copyOf(ofA, 3, ROUND, ofA.getFalconSeal());
    assertThat(copy.getAuthor()).as("precondition: from H_fin the copy is authored by A").isEqualTo(ofA.getAuthor());
    assertThat(AereEnvelopeClass.of(ofA)).isEqualTo(AereEnvelopeClass.SELF);
    assertThat(AereEnvelopeClass.of(copy)).isEqualTo(AereEnvelopeClass.FOREIGN);
  }

  /** The vector on the other types: A's Prepare and RoundChange in node 3's envelope keep A as author and are FOREIGN. */
  @Test
  public void fromHFinAPrepareOrRoundChangeCopyInAnotherEnvelopeIsForeign() {
    final AereD412Fixture fx = finality();
    final Prepare ofA = prepareOf(fx, 0, 0);
    final Prepare copy = prepareOf(fx, 3, 0);
    assertThat(copy.getAuthor()).as("precondition: the seal authors the copy as A").isEqualTo(ofA.getAuthor()).isEqualTo(fx.address(0));
    assertThat(AereEnvelopeClass.of(ofA)).isEqualTo(AereEnvelopeClass.SELF);
    assertThat(AereEnvelopeClass.of(copy)).isEqualTo(AereEnvelopeClass.FOREIGN);
    final RoundChange rcA = roundChangeOf(fx, 0, 0);
    final RoundChange rcCopy = roundChangeOf(fx, 3, 0);
    assertThat(rcCopy.getAuthor()).isEqualTo(rcA.getAuthor()).isEqualTo(fx.address(0));
    assertThat(AereEnvelopeClass.of(rcA)).isEqualTo(AereEnvelopeClass.SELF);
    assertThat(AereEnvelopeClass.of(rcCopy)).isEqualTo(AereEnvelopeClass.FOREIGN);
  }

  /**
   * Below H_fin the author IS the envelope's signer, so the class is always SELF, also for a commit whose ECDSA commit seal is
   * another key's (the old commit-only predicate gave FOREIGN there): the written difference of AIP-22 10.6 entry 9.
   */
  @Test
  public void belowHFinTheEnvelopeIsTheAuthorSoEveryMessageIsSelf() {
    final AereD412Fixture fx = new AereD412Fixture(4, false);
    final Prepare p = fx.nodes.getMessageFactory(2).createPrepare(new ConsensusRoundIdentifier(H, ROUND), digest);
    assertThat(AereEnvelopeClass.of(p)).isEqualTo(AereEnvelopeClass.SELF);
    final Commit sealOfOther =
        fx.nodes
            .getMessageFactory(2)
            .createCommit(new ConsensusRoundIdentifier(H, ROUND), digest, fx.nodes.getNode(1).getNodeKey().sign(Bytes32.wrap(digest.getBytes())));
    assertThat(sealOfOther.getAuthor()).isEqualTo(fx.nodes.getNode(2).getAddress());
    assertThat(AereEnvelopeClass.of(sealOfOther)).isEqualTo(AereEnvelopeClass.SELF);
  }

  /**
   * A Proposal of {@code sealNode} (its Falcon-512 seal over the payload's own seal message) in {@code envelopeNode}'s envelope.
   */
  private Proposal proposalOf(final AereD412Fixture fx, final int envelopeNode, final int sealNode) {
    final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(H, ROUND);
    final TBlock block = new TBlock(H, digest, Bytes.of(0x0d), ROUND);
    final Proposal plain = fx.nodes.getMessageFactory(sealNode).createProposal(id, block, List.of(), List.of());
    final Bytes32 message =
        ((PqSealed) plain.getSignedPayload().getPayload()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return fx.nodes
        .getMessageFactory(envelopeNode)
        .createProposal(
            id, block, Optional.empty(), List.of(), List.of(), Optional.of(fx.falconSeal(sealNode, sealNode, message)));
  }

  /**
   * R2-6 (3), review of 2026-11-04: the Proposal vector the class proof lacked. From H_fin A's Proposal is SELF and A's Proposal in
   * node 3's envelope keeps A as author and is FOREIGN; below H_fin (no finality) a Proposal is SELF of its envelope.
   */
  @Test
  public void fromHFinAProposalCopyInAnotherEnvelopeIsForeign() {
    final AereD412Fixture fx = finality();
    final Proposal ofA = proposalOf(fx, 0, 0);
    final Proposal copy = proposalOf(fx, 3, 0);
    assertThat(copy.getAuthor()).as("precondition: the seal authors the copy as A").isEqualTo(ofA.getAuthor()).isEqualTo(fx.address(0));
    assertThat(AereEnvelopeClass.of(ofA)).isEqualTo(AereEnvelopeClass.SELF);
    assertThat(AereEnvelopeClass.of(copy)).isEqualTo(AereEnvelopeClass.FOREIGN);
    AereD412Fixture.uninstallAll();
    final AereD412Fixture plain = new AereD412Fixture(4, false);
    final Proposal below =
        plain.nodes.getMessageFactory(2).createProposal(new ConsensusRoundIdentifier(H, ROUND), new TBlock(H, digest, Bytes.of(0x0d), ROUND), List.of(), List.of());
    assertThat(AereEnvelopeClass.of(below)).isEqualTo(AereEnvelopeClass.SELF);
  }

  /** From H_e the class is not computed: a copy in another envelope is SELF of its verified author. */
  @Test
  public void fromHeTheClassIsNotComputed() {
    final AereD412Fixture fx = finality();
    AerePqEcdsaFree.install(H);
    assertThat(AereEnvelopeClass.computedAt(H - 1)).isTrue();
    assertThat(AereEnvelopeClass.computedAt(H)).isFalse();
    assertThat(AereEnvelopeClass.of(prepareOf(fx, 3, 0))).isEqualTo(AereEnvelopeClass.SELF);
  }
}
