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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.AerePreparedBlock;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), E04 (2026-11-04; AIP-22 10.6 entry 16 and "The key and the bounds"): the proposed-block store of rule D counts
 * the places of a height by DISTINCT block, charges a block once whatever its carriers, and keeps a re-proposal's message for a
 * block already held without one; the prepared block of a RoundChange is held only when its metadata names it. Proof 10.11 (3),
 * "the proposed-block store of rule D", on ten validators (f = 3).
 */
public class AereE04BlockStoreTest {

  private static final long D = 1_000_000L;
  private static final long N = D + 1;
  private static final Hash P = Hash.hash(Bytes.of(9));

  @AfterEach
  public void disarm() {
    AereD412Fixture.uninstallAll();
  }

  private static AereDecisionEvidence collector(final AereD412Fixture fx, final Collection<Address> all) {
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
    return new AereDecisionEvidence(fx.blockInterface, sets, null, fx::generation, fx::sizeOf, D, AereDecisionEvidence.DEFAULT_WINDOW);
  }

  /**
   * f = 3 authors pre-fill 12 places; block X of round 0 is held by its proposer and carried by the RoundChanges of three
   * others; then Y, the proposal of round 1, must be HELD (with pairs it was the 17th place and refused).
   */
  @Test
  public void theRoundChangeBlockOfTheNextRoundIsHeld() {
    final AereD412Fixture fx = new AereD412Fixture(10, false);
    final List<Address> all = fx.addresses(0, 1, 2, 3, 4, 5, 6, 7, 8, 9);
    final AereDecisionEvidence ev = collector(fx, all);
    for (int f = 7; f < 10; f++) {
      for (int k = 0; k < AereDecisionEvidence.MAX_PROPOSALS_PER_AUTHOR; k++) {
        assertThat(ev.observeProposedBlock(fx.address(f), new TBlock(N, P, Bytes.of(f, k), 0), Optional.empty())).isTrue();
      }
    }
    final TBlock x = new TBlock(N, P, Bytes.of(0x0a), 0);
    assertThat(ev.observeProposedBlock(fx.address(0), x, Optional.empty())).isTrue();
    for (int carrier = 1; carrier <= 3; carrier++) {
      ev.observeProposedBlock(fx.address(carrier), x, Optional.empty());
    }
    assertThat(ev.heardPlacesAt(N)).as("X takes one place whatever its carriers").isEqualTo(13);
    final TBlock y = new TBlock(N, P, Bytes.of(0x0b), 1);
    assertThat(ev.observeProposedBlock(fx.address(4), y, Optional.empty())).as("Y, the proposal of round 1, is held").isTrue();
  }

  /** A large block carried by k authors is charged once (B, not (1 + k) x B). */
  @Test
  public void aBlockCarriedByManyIsChargedOnce() {
    final AereD412Fixture fx = new AereD412Fixture(4, false);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, all);
    final TBlock big = new TBlock(N, P, Bytes.of(0x0c), 0, 1L << 20);
    for (int a = 0; a < 4; a++) {
      ev.observeProposedBlock(fx.address(a), big, Optional.empty());
    }
    assertThat(ev.proposalBytes()).isEqualTo(fx.sizeOf(big));
  }

  /** The re-proposal of round 1 arrives after the RoundChanges that carry its block: the store keeps its message. */
  @Test
  public void aReProposalLeavesItsMessageOnTheBlockHeldWithout() {
    final AereD412Fixture fx = new AereD412Fixture(4, false);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, all);
    final TBlock x = new TBlock(N, P, Bytes.of(0x0d), 0);
    ev.observeProposedBlock(fx.address(1), x, Optional.empty());
    final Proposal reProposal = mock(Proposal.class);
    when(reProposal.encode()).thenReturn(Bytes.repeat((byte) 1, 300));
    assertThat(ev.observeProposedBlock(fx.address(2), x, Optional.of(reProposal))).isTrue();
    assertThat(ev.heardMessage(N, fx.blockInterface.replaceRoundForCommitBlock(x, 0).getHash()))
        .as("Proof.childProposal has the message")
        .containsSame(reProposal);
  }

  /** The prepared block is held only with metadata naming its own-round hash. */
  @Test
  public void aPreparedBlockIsHeldOnlyWhenItsMetadataNamesIt() {
    final QbftBlock block = mock(QbftBlock.class);
    final Hash h = Hash.hash(Bytes.of(0x0e));
    when(block.getHash()).thenReturn(h);
    assertThat(AerePreparedBlock.namesItsBlock(Optional.empty(), Optional.empty())).as("no block").isTrue();
    assertThat(AerePreparedBlock.namesItsBlock(Optional.empty(), Optional.of(block))).as("a block without metadata").isFalse();
    assertThat(AerePreparedBlock.namesItsBlock(Optional.of(new PreparedRoundMetadata(Hash.ZERO, 0)), Optional.of(block)))
        .as("another hash")
        .isFalse();
    assertThat(AerePreparedBlock.namesItsBlock(Optional.of(new PreparedRoundMetadata(h, 0)), Optional.of(block)))
        .as("its own hash")
        .isTrue();
  }
}
