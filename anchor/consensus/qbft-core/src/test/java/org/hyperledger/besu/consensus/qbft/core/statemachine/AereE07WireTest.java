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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.payload.ProposalPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLP;
import org.hyperledger.besu.ethereum.rlp.RLPException;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), package E07 (written 2026-11-08; AIP-22 draft 33, 10.3 - 10.6, proofs 10.11 (1)-(3)), the Besu-derived
 * client: the wire seal, the slot, the grammar from H_e, the author of a commit and its counting, and the quotas of the author's
 * own messages. The emitter of stage E is package E09; here the messages are built as the emitter of 10.7 builds them (E over the
 * message with an empty slot through {@link AereWireSeal#e}, WIRE-1, the Falcon-512 seal of the row in the slot), with the real
 * Falcon-512 keys and the real v3 identity of {@link AereD412Fixture}. H_fin = 20 (fixture), H_e = 40; the proofs run at 41
 * (round 1 or more where COMMIT-2 matters: at round 0 it is computed from the digest and would hide the defect), the boundary at
 * 39 and 40. Every refusal is asserted by its NAMED reason, not by the refusal alone.
 */
public class AereE07WireTest {

  private static final long H_E = 40L;
  private static final long H = 41L;
  private static final int PROPOSAL = 0x12;
  private static final int PREPARE = 0x13;
  private static final int COMMIT = 0x14;
  private static final int ROUND_CHANGE = 0x15;
  private static final ECodec CODEC = new ECodec();

  private AereD412Fixture fx;

  @BeforeEach
  public void setUp() {
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    AerePqEcdsaFree.install(H_E);
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> false);
  }

  @AfterEach
  public void tearDown() {
    AerePqEcdsaFree.uninstall();
    PqCommitEnforcement.useGrammarExtrasForTesting(null);
    AereD412Fixture.uninstallAll();
  }

  // ------------------------------------------------------------------------------------------ 10.11 (1): the commit at H_e

  @Test
  public void theWireSealOfTheRowAuthorsACommitAtHe() {
    final Commit today = fx.honest(0, block(H, 1), 1);
    final Bytes wire = commitAtHe(today, today.getFalconSeal(), List.of(), 0);
    final Commit c = Commit.decode(wire);
    assertThat(c.getAuthor()).isEqualTo(fx.address(0));
    assertThat(c.getCommitSeal().encodedBytes()).isEqualTo(AereWireSeal.ZERO_SLOT);
    assertThat(c.getSignedPayload().aereStageE()).isTrue();
    assertThat(c.encode()).isEqualTo(wire);
    // the commit seal field is never recovered from H_e
    assertThat(c.getSignedPayload().getPayload().commitSealSigner()).isEmpty();
  }

  @Test
  public void theOldFormOfACommitIsRefusedAtHeByTheZeroField() {
    final Commit today = fx.honest(0, block(H, 1), 1);
    refused(() -> Commit.decode(today.encode()), AereWireSeal.CODE_GRAMMAR, "is not 65 zero bytes");
  }

  @Test
  public void aCommitWithoutItsWireSealIsRefusedAtHe() {
    final Commit today = fx.honest(0, block(H, 1), 1);
    final Bytes payload = commitPayload(today, CommitPayload.ZERO_COMMIT_SEAL, today.getFalconSeal(), List.of()).encoded();
    refused(() -> Commit.decode(signedData(payload, AereWireSeal.ZERO_SLOT)), AereWireSeal.CODE_SLOT, "carries no wire seal");
    refused(() -> Commit.decode(signedData(payload, Bytes.EMPTY)), AereWireSeal.CODE_SLOT, "carries no wire seal");
  }

  @Test
  public void aNonZeroCommitSealFieldIsRefusedAtHeEvenUnderAValidWireSeal() {
    final Commit today = fx.honest(0, block(H, 1), 1);
    final Bytes payload = commitPayload(today, today.getCommitSeal(), today.getFalconSeal(), List.of()).encoded();
    refused(() -> Commit.decode(wireSealed(COMMIT, signedData(payload, Bytes.EMPTY), 0)), AereWireSeal.CODE_GRAMMAR, "is not 65 zero bytes");
  }

  @Test
  public void aCommitWithoutItsFalconSealIsRefusedAtHe() {
    final Commit today = fx.honest(0, block(H, 1), 1);
    final Bytes payload = commitPayload(today, CommitPayload.ZERO_COMMIT_SEAL, Optional.empty(), List.of()).encoded();
    refused(() -> Commit.decode(signedData(payload, Bytes.repeat((byte) 1, 600))), AereWireSeal.CODE_GRAMMAR, "carries no Falcon-512 seal");
  }

  @Test
  public void theExtrasArePresentExactlyWhereTheGrammarRequiresThemAndForTheSameRow() {
    final Commit today = fx.honest(0, block(H, 1), 1);
    final List<SchemeSeal> sameRow = List.of(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 0, Bytes.repeat((byte) 3, 64)));
    final List<SchemeSeal> otherRow = List.of(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 1, Bytes.repeat((byte) 3, 64)));
    // where none is required (and so nowhere under the brake)
    refused(() -> Commit.decode(commitAtHe(today, today.getFalconSeal(), sameRow, 0)), AereWireSeal.CODE_GRAMMAR, "where the schedule requires none");
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> h == H);
    refused(() -> Commit.decode(commitAtHe(today, today.getFalconSeal(), List.of(), 0)), AereWireSeal.CODE_GRAMMAR, "where the schedule requires them");
    refused(() -> Commit.decode(commitAtHe(today, today.getFalconSeal(), otherRow, 0)), AereWireSeal.CODE_GRAMMAR, "names row 1");
    // the parent of an anchor: with the extras of its own row the commit decodes (counting judges them, rule (iii))
    final Commit c = Commit.decode(commitAtHe(today, today.getFalconSeal(), sameRow, 0));
    assertThat(c.getAuthor()).isEqualTo(fx.address(0));
    assertThat(c.getExtraSeals()).hasSize(1);
  }

  @Test
  public void anEmptyExtrasListAndAnElementAfterTheSixthAreRefusedAtHe() {
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> true);
    final Commit today = fx.honest(0, block(H, 1), 1);
    final Bytes five = commitPayload(today, CommitPayload.ZERO_COMMIT_SEAL, today.getFalconSeal(), List.of()).encoded();
    assertThatThrownBy(() -> Commit.decode(wireSealed(COMMIT, signedData(appended(five, Bytes.fromHexString("0xc202c0")), Bytes.EMPTY), 0)))
        .isInstanceOf(RLPException.class)
        .hasMessageContaining("empty extra certificate");
    final List<SchemeSeal> sameRow = List.of(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 0, Bytes.repeat((byte) 3, 64)));
    final Bytes six = commitPayload(today, CommitPayload.ZERO_COMMIT_SEAL, today.getFalconSeal(), sameRow).encoded();
    assertThatThrownBy(() -> Commit.decode(wireSealed(COMMIT, signedData(appended(six, Bytes.fromHexString("0x01")), Bytes.EMPTY), 0)))
        .isInstanceOf(RLPException.class)
        .isNotInstanceOf(AereWireSeal.Refused.class);
  }

  @Test
  public void bytesAfterACommitAreRefusedAtHe() {
    final Commit today = fx.honest(0, block(H, 1), 1);
    final Bytes wire = commitAtHe(today, today.getFalconSeal(), List.of(), 0);
    // refused by the RLP layer itself (RLP.input), at every height, before the stage-E decoding
    assertThatThrownBy(() -> Commit.decode(Bytes.concatenate(wire, Bytes.of(0))))
        .isInstanceOf(RLPException.class)
        .hasMessageContaining("extra data");
  }

  @Test
  public void aWireSealOfAnotherRowGivesNoAuthorAndTheRefusalIsOfState() {
    final Commit today = fx.honest(0, block(H, 1), 1);
    // node 1 re-wraps node 0's commit: it cannot sign as row 0
    final Bytes copy = commitAtHe(today, today.getFalconSeal(), List.of(), 1);
    final Throwable t = catchRefusal(() -> Commit.decode(copy));
    assertThat(t).hasMessageContaining(AereWireSeal.CODE_WIRE);
    assertThat(AereWireSeal.ofState(t)).isTrue();
    // the form refusals are of the bytes alone
    assertThat(AereWireSeal.ofState(catchRefusal(() -> Commit.decode(today.encode())))).isFalse();
  }

  // ------------------------------------------------------------------------------------------ the boundary H_e - 1 / H_e

  @Test
  public void theBoundaryHeMinusOneAndHe() {
    final long below = H_E - 1;
    final Commit todayBelow = fx.honest(0, block(below, 1), 1);
    // below H_e: today's form decodes as today (stage 4: the id of the commit seal signer's row)
    assertThat(Commit.decode(todayBelow.encode()).getAuthor()).isEqualTo(fx.address(0));
    assertThat(Commit.decode(todayBelow.encode()).getSignedPayload().aereStageE()).isFalse();
    // the stage-E form below H_e is not a message (its 65 zero bytes and its wire seal are not ECDSA signatures)
    final Bytes eFormBelow = commitAtHe(todayBelow, todayBelow.getFalconSeal(), List.of(), 0);
    assertThatThrownBy(() -> Commit.decode(eFormBelow)).isNotInstanceOf(AereWireSeal.Refused.class);
    // at H_e exactly: the stage-E form decodes, today's form is refused
    final Commit todayAt = fx.honest(0, block(H_E, 1), 1);
    assertThat(Commit.decode(commitAtHe(todayAt, todayAt.getFalconSeal(), List.of(), 0)).getAuthor()).isEqualTo(fx.address(0));
    refused(() -> Commit.decode(todayAt.encode()), AereWireSeal.CODE_GRAMMAR, "is not 65 zero bytes");
    // the class is computed below H_e only
    assertThat(AereEnvelopeClass.computedAt(below)).isTrue();
    assertThat(AereEnvelopeClass.computedAt(H_E)).isFalse();
  }

  // ------------------------------------------------------------------------------------------ 10.11 (2): pairing

  @Test
  public void thePairingRefusesAnotherHonestCommitOfTheSameRowWithReasonTwo() {
    final TBlock b = block(H, 1);
    final AereVoteCounts.Target target =
        AereVoteCounts.Target.of(fx.blockInterface, b.atRound(1), new ConsensusRoundIdentifier(H, 1));
    final PqCommitEnforcement enforcement = fx.armed();
    final List<Address> set = fx.addresses(0, 1, 2, 3);
    final Commit honest = fx.honest(0, b, 1);
    // the proposal is delivered first: the target is its block at round 1; the honest commit counts
    assertThat(AereVoteCounts.judge(Commit.decode(commitAtHe(honest, honest.getFalconSeal(), List.of(), 0)).getSignedPayload(), set, target, enforcement).counts()).isTrue();
    // the erratum of 2026-10-01: the same validator committed to another block at round 2; its COMMIT-2 pasted here, under a VALID
    // wire seal of the same row re-signed over this message (so check (i) passes and the proof measures (ii))
    final Commit other = fx.honest(0, block(H, 2), 2);
    final Commit pasted = Commit.decode(commitAtHe(honest, other.getFalconSeal(), List.of(), 0));
    assertThat(pasted.getAuthor()).isEqualTo(fx.address(0));
    final AereVoteCounts.Judgement j = AereVoteCounts.judge(pasted.getSignedPayload(), set, target, enforcement);
    assertThat(j.counts()).isFalse();
    assertThat(j.refusal().orElse("")).contains("does NOT verify over the commit digest");
    // a meaningless COMMIT-2 under a valid wire seal
    final Commit garbage = Commit.decode(commitAtHe(honest, Optional.of(new FalconSeal(0, Bytes.repeat((byte) 9, 640))), List.of(), 0));
    final AereVoteCounts.Judgement g = AereVoteCounts.judge(garbage.getSignedPayload(), set, target, enforcement);
    assertThat(g.counts()).isFalse();
    assertThat(g.refusal().orElse("")).contains("does NOT verify over the commit digest");
  }

  @Test
  public void fromHeAVoteDoesNotCountWithoutTheEnforcement() {
    final TBlock b = block(H, 1);
    final AereVoteCounts.Target target =
        AereVoteCounts.Target.of(fx.blockInterface, b.atRound(1), new ConsensusRoundIdentifier(H, 1));
    final Commit honest = fx.honest(0, b, 1);
    final AereVoteCounts.Judgement j =
        AereVoteCounts.judge(Commit.decode(commitAtHe(honest, honest.getFalconSeal(), List.of(), 0)).getSignedPayload(), fx.addresses(0, 1, 2, 3), target, null);
    assertThat(j.counts()).isFalse();
    assertThat(j.refusal().orElse("")).contains("AERE-E07-COUNT");
  }

  // ------------------------------------------------------------------------------------------ 10.11 (3): quotas

  @Test
  public void copiesByOthersAreRefusedAtEntryAndTheAuthorsCommitIsHeld() {
    final TBlock b = block(H, 1);
    final Commit honest = fx.honest(0, b, 1);
    final AereD454PendingCommits pending = new AereD454PendingCommits();
    int refusedAtEntry = 0;
    // two copies, then 64, with garbage COMMIT-2, each wrapped by another row's key, arriving BEFORE the original and the proposal
    for (int i = 0; i < 66; i++) {
      final int copier = 1 + (i % 3);
      final Bytes copy = commitAtHe(honest, Optional.of(new FalconSeal(0, Bytes.repeat((byte) (i + 1), 640))), List.of(), copier);
      final Throwable t = catchRefusal(() -> Commit.decode(copy));
      assertThat(t).hasMessageContaining(AereWireSeal.CODE_WIRE);
      refusedAtEntry++;
    }
    assertThat(refusedAtEntry).isEqualTo(66);
    final Commit original = Commit.decode(commitAtHe(honest, honest.getFalconSeal(), List.of(), 0));
    assertThat(pending.hold(original)).isTrue();
    assertThat(pending.size()).isEqualTo(1);
  }

  @Test
  public void theAuthorsOwnFloodTakesTwoPlacesPerRoundAndLeavesTheHonestCommitHeld() {
    final TBlock b = block(H, 1);
    final Commit fromB = fx.honest(1, b, 1);
    final AereD454PendingCommits pending = new AereD454PendingCommits();
    int heldFromB = 0;
    // B emits 1,000 commits for one round before the proposal, each with a valid wire seal and other COMMIT-2 bytes (half validly
    // re-signed, half canonical garbage)
    for (int i = 0; i < 1000; i++) {
      final Optional<FalconSeal> seal =
          i % 2 == 0
              ? Optional.of(fx.falconSeal(1, 1, commit2Of(b, 1)))
              : Optional.of(new FalconSeal(1, Bytes.repeat((byte) (i & 0x7f), 600 + (i % 40))));
      if (pending.hold(Commit.decode(commitAtHe(fromB, seal, List.of(), 1)))) {
        heldFromB++;
      }
    }
    assertThat(heldFromB).isEqualTo(AereD454PendingCommits.MAX_PER_CLASS);
    final Commit fromA = fx.honest(0, b, 1);
    assertThat(pending.hold(Commit.decode(commitAtHe(fromA, fromA.getFalconSeal(), List.of(), 0)))).isTrue();
    assertThat(pending.size()).isEqualTo(AereD454PendingCommits.MAX_PER_CLASS + 1);
  }

  @Test
  public void theRawStoreKeysOneClaimOnceWhateverItsSealBytes() {
    final TBlock b = block(H, 1);
    final Commit fromB = fx.honest(1, b, 1);
    final Set<Hash> claimKeys = new HashSet<>();
    final Set<Hash> rawKeys = new HashSet<>();
    // 1,000 validly re-signed variants of ONE claim of B: the wire seal re-signed each time (Falcon-512 is randomized), and the
    // COMMIT-2 re-signed over its own message
    final Bytes32 commit2 = commit2Of(b, 1);
    for (int i = 0; i < 1000; i++) {
      final Bytes wire = commitAtHe(fromB, Optional.of(fx.falconSeal(1, 1, commit2)), List.of(), 1);
      final Commit c = Commit.decode(wire);
      final QbftMessage m = () -> new RawMessage(COMMIT, wire);
      claimKeys.add(AereDecidedConsensus.sealedClaimKey(c.getAuthor(), c, m));
      rawKeys.add(AereDecidedConsensus.unsignedKey(c.getAuthor(), m));
    }
    assertThat(claimKeys).hasSize(1);
    // the key of the frame without its envelope (E04, below H_e) keeps the COMMIT-2 bytes: one key per variant
    assertThat(rawKeys).hasSize(1000);
    // distinct claims are distinct keys
    final Commit otherClaim = fx.honest(1, block(H, 7), 1);
    final Bytes w2 = commitAtHe(otherClaim, otherClaim.getFalconSeal(), List.of(), 1);
    final Commit c2 = Commit.decode(w2);
    assertThat(claimKeys).doesNotContain(AereDecidedConsensus.sealedClaimKey(c2.getAuthor(), c2, () -> new RawMessage(COMMIT, w2)));
  }

  // ------------------------------------------------------------------------------------------ the other three types at H_e

  @Test
  public void aPrepareAtHeCarriesTheZeroSlotAndIsAuthoredByPrepareOne() {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(H, 1);
    final Hash digest = block(H, 1).getHash();
    final Bytes32 msg = new PreparePayload(r, digest, Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    final Bytes payload = new PreparePayload(r, digest, Optional.of(fx.falconSeal(2, 2, msg))).encoded();
    final Prepare p = Prepare.decode(signedData(payload, AereWireSeal.ZERO_SLOT));
    assertThat(p.getAuthor()).isEqualTo(fx.address(2));
    // a Prepare is the signed data itself (its slot is not wrapped), and its slot is written back as read
    assertThat(AereWireSeal.wrapped(PREPARE)).isFalse();
    assertThat(AereWireSeal.slotOf(PREPARE, p.encode())).isEqualTo(AereWireSeal.ZERO_SLOT);
    refused(() -> Prepare.decode(signedData(payload, Bytes.repeat((byte) 1, 65))), AereWireSeal.CODE_SLOT, "is not 65 zero bytes");
    final Bytes garbage = new PreparePayload(r, digest, Optional.of(new FalconSeal(2, Bytes.repeat((byte) 5, 600)))).encoded();
    refused(() -> Prepare.decode(signedData(garbage, AereWireSeal.ZERO_SLOT)), AereWireSeal.CODE_SEAL, "PREPARE-1");
    final Bytes noSeal = new PreparePayload(r, digest, Optional.empty()).encoded();
    refused(() -> Prepare.decode(signedData(noSeal, AereWireSeal.ZERO_SLOT)), AereWireSeal.CODE_GRAMMAR, "carries no Falcon-512 seal");
  }

  @Test
  public void aRoundChangeAtHeIsSealedOnTheWholeMessage() {
    final EBlock prepared = new EBlock(H, Bytes.of(1, 2, 3));
    final Bytes payload = roundChangePayload(3, 2, Optional.of(new PreparedRoundMetadata(prepared.getHash(), 1)));
    final Bytes honest = wireSealed(ROUND_CHANGE, roundChangeOuter(payload, Optional.of(prepared), Bytes.EMPTY, List.of()), 3);
    final RoundChange rc = RoundChange.decode(honest, CODEC);
    assertThat(rc.getAuthor()).isEqualTo(fx.address(3));
    // a copy with another prepared block keeps A's wire seal: refused at entry (the wire seal covers the whole message)
    final Bytes altered = AereWireSeal.withSlot(
        ROUND_CHANGE,
        roundChangeOuter(payload, Optional.of(new EBlock(H, Bytes.of(9, 9))), Bytes.EMPTY, List.of()),
        AereWireSeal.slotOf(ROUND_CHANGE, honest));
    refused(() -> RoundChange.decode(altered, CODEC), AereWireSeal.CODE_WIRE, "round change");
  }

  @Test
  public void theGrammarOfAnOuterRoundChangeAtHe() {
    final EBlock prepared = new EBlock(H, Bytes.of(1, 2, 3));
    final Bytes withMeta = roundChangePayload(3, 2, Optional.of(new PreparedRoundMetadata(prepared.getHash(), 1)));
    final Bytes noMeta = roundChangePayload(3, 2, Optional.empty());
    // the BAL slot is 0x80
    refused(() -> RoundChange.decode(wireSealed(ROUND_CHANGE, roundChangeOuter(withMeta, Optional.of(prepared), Bytes.fromHexString("0xc0"), List.of()), 3), CODEC),
        AereWireSeal.CODE_GRAMMAR, "BAL slot");
    // metadata without a block, and a block without metadata
    refused(() -> RoundChange.decode(wireSealed(ROUND_CHANGE, roundChangeOuter(withMeta, Optional.empty(), Bytes.EMPTY, List.of()), 3), CODEC),
        AereWireSeal.CODE_GRAMMAR, "names prepared metadata and carries no block");
    refused(() -> RoundChange.decode(wireSealed(ROUND_CHANGE, roundChangeOuter(noMeta, Optional.of(prepared), Bytes.EMPTY, List.of()), 3), CODEC),
        AereWireSeal.CODE_GRAMMAR, "names no prepared metadata");
    // a prepared block of another height
    final EBlock far = new EBlock(H + 1, Bytes.of(1, 2, 3));
    final Bytes farMeta = roundChangePayload(3, 2, Optional.of(new PreparedRoundMetadata(far.getHash(), 1)));
    refused(() -> RoundChange.decode(wireSealed(ROUND_CHANGE, roundChangeOuter(farMeta, Optional.of(far), Bytes.EMPTY, List.of()), 3), CODEC),
        AereWireSeal.CODE_HEIGHT, "prepared block numbered");
    // a round change without metadata, honest, decodes
    assertThat(RoundChange.decode(wireSealed(ROUND_CHANGE, roundChangeOuter(noMeta, Optional.empty(), Bytes.EMPTY, List.of()), 3), CODEC).getAuthor())
        .isEqualTo(fx.address(3));
  }

  @Test
  public void aProposalAtHeAndItsNestedSlots() {
    final EBlock blk = new EBlock(H, Bytes.of(4, 4));
    // round 0, no lists: decodes, authored by the wire seal and PROPOSAL-1 of row 0
    final Bytes p0 = proposalPayload(0, 0, blk);
    final Bytes ok = wireSealed(PROPOSAL, proposalOuter(p0, List.of()), 0);
    assertThat(Proposal.decode(ok, CODEC).getAuthor()).isEqualTo(fx.address(0));
    // a copy with another nested list under the same wire seal: refused at entry
    final Bytes rc = roundChangePayload(1, 1, Optional.empty());
    final Bytes p1 = proposalPayload(0, 1, blk);
    final Bytes honest1 = wireSealed(PROPOSAL, proposalOuter(p1, List.of(signedData(rc, AereWireSeal.ZERO_SLOT))), 0);
    assertThat(Proposal.decode(honest1, CODEC).getRoundChanges().get(0).getAuthor()).isEqualTo(fx.address(1));
    final Bytes swapped = AereWireSeal.withSlot(PROPOSAL, proposalOuter(p1, List.of()), AereWireSeal.slotOf(PROPOSAL, honest1));
    refused(() -> Proposal.decode(swapped, CODEC), AereWireSeal.CODE_WIRE, "proposal");
    // a nested round change whose slot is not 65 zero bytes (the old nesting): refused before any verification
    final Bytes oldNesting = wireSealed(PROPOSAL, proposalOuter(p1, List.of(signedData(rc, Bytes.repeat((byte) 1, 65)))), 0);
    refused(() -> Proposal.decode(oldNesting, CODEC), AereWireSeal.CODE_SLOT, "round change in a proposal");
    // a block of another number than the payload height
    final Bytes farBlock = proposalPayload(0, 0, new EBlock(H + 1, Bytes.of(4, 4)));
    refused(() -> Proposal.decode(wireSealed(PROPOSAL, proposalOuter(farBlock, List.of()), 0), CODEC), AereWireSeal.CODE_HEIGHT, "block numbered");
  }

  @Test
  public void theGrammarOfAProposalAtHe() {
    final EBlock blk = new EBlock(H, Bytes.of(4, 4));
    final Bytes p0 = proposalPayload(0, 0, blk);
    final Bytes rc = roundChangePayload(1, 1, Optional.empty());
    // a round-0 proposal carries no lists
    refused(() -> Proposal.decode(wireSealed(PROPOSAL, proposalOuter(p0, List.of(signedData(rc, AereWireSeal.ZERO_SLOT))), 0), CODEC),
        AereWireSeal.CODE_GRAMMAR, "round-0 proposal");
    // the BAL slot of the payload is 0x80, and the proposer's seal is there (5 elements)
    final List<Bytes> items = items(p0);
    final Bytes balList = listOf(items.get(0), items.get(1), items.get(2), Bytes.fromHexString("0xc0"), items.get(4));
    refused(() -> Proposal.decode(wireSealed(PROPOSAL, proposalOuter(balList, List.of()), 0), CODEC), AereWireSeal.CODE_GRAMMAR, "BAL slot");
    final Bytes four = listOf(items.get(0), items.get(1), items.get(2), items.get(3));
    refused(() -> Proposal.decode(wireSealed(PROPOSAL, proposalOuter(four, List.of()), 0), CODEC), AereWireSeal.CODE_GRAMMAR, "carries no Falcon-512 seal");
    // a nested round change of another height
    final Bytes p1 = proposalPayload(0, 1, blk);
    final ConsensusRoundIdentifier far = new ConsensusRoundIdentifier(H + 1, 1);
    final Bytes32 m = new RoundChangePayload(far, Optional.empty(), Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    final Bytes farRc = new RoundChangePayload(far, Optional.empty(), Optional.of(fx.falconSeal(1, 1, m))).encoded();
    refused(() -> Proposal.decode(wireSealed(PROPOSAL, proposalOuter(p1, List.of(signedData(farRc, AereWireSeal.ZERO_SLOT))), 0), CODEC),
        AereWireSeal.CODE_HEIGHT, "is of height");
  }

  @Test
  public void belowHeEveryDecodingIsTodaysWithHeUnsetToo() {
    final Commit at = fx.honest(0, block(H, 1), 1);
    AerePqEcdsaFree.uninstall();
    final Commit c = Commit.decode(at.encode());
    assertThat(c.getSignedPayload().aereStageE()).isFalse();
    assertThat(c.getAuthor()).isEqualTo(fx.address(0));
    assertThat(c.encode()).isEqualTo(at.encode());
  }

  // ------------------------------------------------------------------------------------------ the emitter of the proofs

  private TBlock block(final long n, final int salt) {
    return new TBlock(n, Hash.ZERO, Bytes.of(salt), 0);
  }

  /** COMMIT-2 of block {@code b} at round {@code r}, as the production validator computes the target's post-quantum message. */
  private Bytes32 commit2Of(final TBlock b, final int r) {
    return Bytes32.wrap(
        AereVoteCounts.Target.of(fx.blockInterface, b.atRound(r), new ConsensusRoundIdentifier(b.number(), r))
            .pqSealMessage()
            .orElseThrow()
            .getBytes());
  }

  private static CommitPayload commitPayload(
      final Commit c, final SECPSignature seal, final Optional<FalconSeal> falcon, final List<SchemeSeal> extras) {
    return new CommitPayload(c.getRoundIdentifier(), c.getDigest(), seal, falcon, extras);
  }

  private Bytes commitAtHe(final Commit c, final Optional<FalconSeal> falcon, final List<SchemeSeal> extras, final int wireSigner) {
    final Bytes payload = commitPayload(c, CommitPayload.ZERO_COMMIT_SEAL, falcon, extras).encoded();
    return wireSealed(COMMIT, signedData(payload, Bytes.EMPTY), wireSigner);
  }

  /** The emitter's two steps (10.7): E of the message with an empty slot, WIRE-1, the Falcon-512 seal of {@code signer} in the slot. */
  private Bytes wireSealed(final int code, final Bytes outerEmptySlot, final int signer) {
    final Bytes e = AereWireSeal.e(code, outerEmptySlot);
    final Bytes32 w = AereWireSeal.wire1(AereD412Fixture.CHAIN, code, e);
    return AereWireSeal.withSlot(code, outerEmptySlot, fx.falconSeal(signer, signer, w).getSignature());
  }

  private Bytes roundChangePayload(final int signer, final int round, final Optional<PreparedRoundMetadata> meta) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(H, round);
    final Bytes32 msg = new RoundChangePayload(r, meta, Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return new RoundChangePayload(r, meta, Optional.of(fx.falconSeal(signer, signer, msg))).encoded();
  }

  private Bytes proposalPayload(final int signer, final int round, final EBlock blk) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(H, round);
    final Bytes32 msg =
        new ProposalPayload(r, blk, CODEC, Optional.empty(), Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return new ProposalPayload(r, blk, CODEC, Optional.empty(), Optional.of(fx.falconSeal(signer, signer, msg))).encoded();
  }

  private static Bytes signedData(final Bytes payload, final Bytes slot) {
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(payload);
    o.writeBytes(slot);
    o.endList();
    return o.encoded();
  }

  private static Bytes roundChangeOuter(
      final Bytes payload, final Optional<EBlock> blk, final Bytes balSlot, final List<Bytes> prepares) {
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(signedData(payload, Bytes.EMPTY));
    if (blk.isPresent()) {
      CODEC.writeTo(blk.get(), o);
    } else {
      o.writeEmptyList();
    }
    if (balSlot.isEmpty()) {
      o.writeBytes(Bytes.EMPTY);
    } else {
      o.writeRaw(balSlot);
    }
    o.startList();
    for (final Bytes p : prepares) {
      o.writeRaw(p);
    }
    o.endList();
    o.endList();
    return o.encoded();
  }

  private static Bytes proposalOuter(final Bytes payload, final List<Bytes> roundChanges) {
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(signedData(payload, Bytes.EMPTY));
    o.startList();
    o.startList();
    for (final Bytes rc : roundChanges) {
      o.writeRaw(rc);
    }
    o.endList();
    o.startList();
    o.endList();
    o.endList();
    o.endList();
    return o.encoded();
  }

  private static Bytes appended(final Bytes list, final Bytes item) {
    final RLPInput in = RLP.input(list);
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    in.enterList();
    o.startList();
    final List<Bytes> items = new ArrayList<>();
    while (!in.isEndOfCurrentList()) {
      items.add(in.readAsRlp().raw());
    }
    for (final Bytes i : items) {
      o.writeRaw(i);
    }
    o.writeRaw(item);
    o.endList();
    return o.encoded();
  }

  private static List<Bytes> items(final Bytes list) {
    final RLPInput in = RLP.input(list);
    in.enterList();
    final List<Bytes> out = new ArrayList<>();
    while (!in.isEndOfCurrentList()) {
      out.add(in.readAsRlp().raw());
    }
    return out;
  }

  private static Bytes listOf(final Bytes... items) {
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    for (final Bytes i : items) {
      o.writeRaw(i);
    }
    o.endList();
    return o.encoded();
  }

  private static Throwable catchRefusal(final ThrowingCallable c) {
    try {
      c.call();
    } catch (final Throwable t) {
      return t;
    }
    throw new AssertionError("expected a refusal, the message decoded");
  }

  private static void refused(final ThrowingCallable c, final String code, final String fragment) {
    assertThatThrownBy(c).isInstanceOf(AereWireSeal.Refused.class).hasMessageContaining(code).hasMessageContaining(fragment);
  }

  /** A block of a height and a content, hashed on both, for the proofs that carry one. */
  private static final class EBlock implements QbftBlock {
    private final long number;
    private final Bytes content;
    private final Hash hash;

    EBlock(final long number, final Bytes content) {
      this.number = number;
      this.content = content;
      this.hash = Hash.hash(Bytes.concatenate(Bytes.ofUnsignedLong(number), content));
    }

    @Override
    public QbftBlockHeader getHeader() {
      final EBlock self = this;
      return new QbftBlockHeader() {
        @Override
        public long getNumber() {
          return self.number;
        }

        @Override
        public long getTimestamp() {
          return 0L;
        }

        @Override
        public Address getCoinbase() {
          return Address.ZERO;
        }

        @Override
        public Hash getHash() {
          return self.hash;
        }

        @SuppressWarnings("MissingOverride")
        public Hash getParentHash() {
          return Hash.ZERO;
        }
      };
    }

    @Override
    public boolean isEmpty() {
      return true;
    }

    @Override
    public Hash getHash() {
      return hash;
    }
  }

  /** The codec of {@link EBlock}: [number, content]. */
  private static final class ECodec implements QbftBlockCodec {
    @Override
    public QbftBlock readFrom(final RLPInput in) {
      in.enterList();
      final long n = in.readLongScalar();
      final Bytes c = in.readBytes();
      in.leaveList();
      return new EBlock(n, c);
    }

    @Override
    public void writeTo(final QbftBlock block, final RLPOutput out) {
      final EBlock e = (EBlock) block;
      out.startList();
      out.writeLongScalar(e.number);
      out.writeBytes(e.content);
      out.endList();
    }
  }
}
