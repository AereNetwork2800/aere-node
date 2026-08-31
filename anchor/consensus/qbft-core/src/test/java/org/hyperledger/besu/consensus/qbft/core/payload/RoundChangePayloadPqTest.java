/*
 * Copyright contributors to Besu.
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
package org.hyperledger.besu.consensus.qbft.core.payload;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPException;

import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

/**
 * The wire can carry a post-quantum seal on a ROUND-CHANGE, and NOTHING emits one yet (AERE PQ,
 * 2026-08-31, the last hot-path message).
 *
 * <p>The test that matters most is the first one: a round-change without a seal encodes EXACTLY as
 * upstream does, compared against a hand-built expected form instead of against a run of the code
 * under test.
 *
 * <p>The strictness tests close the malleability door the payload's javadoc names: an
 * authenticated payload whose decoder silently ignored trailing elements would let two different
 * byte strings authenticate to the same author.
 */
public class RoundChangePayloadPqTest {

  private static final ConsensusRoundIdentifier ROUND_ID = new ConsensusRoundIdentifier(7, 3);
  private static final Hash PREPARED_HASH = Hash.hash(Bytes.of(1, 2, 3));

  /** The old bare form: RLP[ sequence, round, [] ]. Built by hand. */
  private static Bytes oldBareForm() {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(ROUND_ID.getSequenceNumber());
    out.writeIntScalar(ROUND_ID.getRoundNumber());
    out.startList();
    out.endList();
    out.endList();
    return out.encoded();
  }

  @Test
  public void aRoundChangeWithoutASealEncodesEXACTLYAsBefore() {
    final RoundChangePayload p = new RoundChangePayload(ROUND_ID, Optional.empty());
    assertThat(p.encoded()).isEqualTo(oldBareForm());
    // and the signature hash, which is precisely what binds the author to the message
    assertThat(p.hashForSignature())
        .isEqualTo(
            new RoundChangePayload(ROUND_ID, Optional.empty(), Optional.empty()).hashForSignature());
  }

  @Test
  public void aRoundChangeWithPreparedMetadataAndNoSealReadsBackIdentical() {
    final RoundChangePayload p =
        new RoundChangePayload(
            ROUND_ID, Optional.of(new PreparedRoundMetadata(PREPARED_HASH, 1)));
    final Bytes encoded = p.encoded();
    final RoundChangePayload read =
        RoundChangePayload.readFrom(new BytesValueRLPInput(encoded, false));
    assertThat(read.getFalconSeal()).isEmpty();
    assertThat(read.getPreparedRoundMetadata()).isPresent();
    assertThat(read.getPreparedRoundMetadata().get().getPreparedRound()).isEqualTo(1);
    assertThat(read.getPreparedRoundMetadata().get().getPreparedBlockHash())
        .isEqualTo(PREPARED_HASH);
    assertThat(read.encoded()).isEqualTo(encoded);
  }

  @Test
  public void aRoundChangeWithASealReadsBackIdentical() {
    final FalconSeal seal = new FalconSeal(4, Bytes.fromHexString("0xdeadbeef"));
    final RoundChangePayload p =
        new RoundChangePayload(ROUND_ID, Optional.empty(), Optional.of(seal));
    final Bytes encoded = p.encoded();

    // it is longer than the old form, and CONTAINS it as a prefix of the content
    assertThat(encoded.size()).isGreaterThan(oldBareForm().size());

    final RoundChangePayload read =
        RoundChangePayload.readFrom(new BytesValueRLPInput(encoded, false));
    assertThat(read.getFalconSeal()).isPresent();
    assertThat(read.getFalconSeal().get().getValidatorIndex()).isEqualTo(4);
    assertThat(read.getFalconSeal().get().getSignature())
        .isEqualTo(Bytes.fromHexString("0xdeadbeef"));
    assertThat(read.encoded()).isEqualTo(encoded);
  }

  @Test
  public void aSealedRoundChangeWithPreparedMetadataReadsBackIdentical() {
    final FalconSeal seal = new FalconSeal(2, Bytes.fromHexString("0xfeedface"));
    final RoundChangePayload p =
        new RoundChangePayload(
            ROUND_ID, Optional.of(new PreparedRoundMetadata(PREPARED_HASH, 2)), Optional.of(seal));
    final Bytes encoded = p.encoded();
    final RoundChangePayload read =
        RoundChangePayload.readFrom(new BytesValueRLPInput(encoded, false));
    assertThat(read.getFalconSeal()).isPresent();
    assertThat(read.getPreparedRoundMetadata()).isPresent();
    assertThat(read.encoded()).isEqualTo(encoded);
  }

  @Test
  public void theGoldenBytesMatchTheSecondClient() {
    // The SAME two hex strings are asserted by the second client (AereQbftPrepareSealWireProofTests,
    // AurRcFaraSigiliu / AurRcCuSigiliu) for the same sequence/round/seal. If either implementation
    // moves, one of the two tests goes red - the cross-implementation link. A round trip through our
    // own encoder would only prove that we agree with ourselves.
    assertThat(new RoundChangePayload(ROUND_ID, Optional.empty()).encoded().toUnprefixedHexString())
        .isEqualTo("c30703c0");
    assertThat(
            new RoundChangePayload(
                    ROUND_ID,
                    Optional.empty(),
                    Optional.of(new FalconSeal(4, Bytes.fromHexString("0xdeadbeef"))))
                .encoded()
                .toUnprefixedHexString())
        .isEqualTo("ca0703c0c60484deadbeef");
  }

  @Test
  public void aSealChangesTheSignatureHash() {
    // If it did not change it, the author's ECDSA signature would not cover the seal, and anyone
    // could paste a foreign index onto an otherwise valid round-change.
    final RoundChangePayload without = new RoundChangePayload(ROUND_ID, Optional.empty());
    final RoundChangePayload with =
        new RoundChangePayload(
            ROUND_ID,
            Optional.empty(),
            Optional.of(new FalconSeal(4, Bytes.fromHexString("0xdeadbeef"))));
    assertThat(with.hashForSignature()).isNotEqualTo(without.hashForSignature());
  }

  @Test
  public void anElementAfterTheSealIsRefused() {
    // A decoder that ignored it would re-encode without it: two different byte strings would
    // authenticate to the same author. It is refused.
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(ROUND_ID.getSequenceNumber());
    out.writeIntScalar(ROUND_ID.getRoundNumber());
    out.startList();
    out.endList();
    out.startList();
    out.writeIntScalar(4);
    out.writeBytes(Bytes.fromHexString("0xdeadbeef"));
    out.endList();
    out.writeIntScalar(1); // the trailing element nothing accounts for
    out.endList();

    assertThatThrownBy(
            () -> RoundChangePayload.readFrom(new BytesValueRLPInput(out.encoded(), false)))
        .isInstanceOf(RLPException.class);
  }

  @Test
  public void aFourthElementThatIsNotASealIsRefused() {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(ROUND_ID.getSequenceNumber());
    out.writeIntScalar(ROUND_ID.getRoundNumber());
    out.startList();
    out.endList();
    out.writeBytes(Bytes.fromHexString("0x01")); // not a [index, signature] list
    out.endList();

    assertThatThrownBy(
            () -> RoundChangePayload.readFrom(new BytesValueRLPInput(out.encoded(), false)))
        .isInstanceOf(RLPException.class);
  }

  // ---- domain separation: the security part of the design --------------------------------------

  private static final Bytes32 DIGEST =
      Bytes32.fromHexString("0x000000000000000000000000000000000000000000000000000000000000002a");

  @Test
  public void theRoundChangeMessageIsNoneOfItsThreeSiblings() {
    // If any two were the same, a seal given HONESTLY in one role could be replayed in the other:
    // "move on" counted as a vote, an offer, or the other way around.
    final Bytes32 rc = PqAnchor.roundChangeMessage(2800L, 100L, 3);
    assertThat(rc).isNotEqualTo(PqAnchor.prepareMessage(2800L, 100L, 3, DIGEST));
    assertThat(rc).isNotEqualTo(PqAnchor.proposalMessage(2800L, 100L, 3, DIGEST));
    assertThat(rc).isNotEqualTo(PqAnchor.commitMessage(2800L, 100L, DIGEST));
  }

  @Test
  public void theRoundChangeMessageDependsOnTargetRoundChainAndHeight() {
    final Bytes32 base = PqAnchor.roundChangeMessage(2800L, 100L, 3);
    assertThat(PqAnchor.roundChangeMessage(2800L, 100L, 4)).isNotEqualTo(base);
    assertThat(PqAnchor.roundChangeMessage(2801L, 100L, 3)).isNotEqualTo(base);
    assertThat(PqAnchor.roundChangeMessage(2800L, 101L, 3)).isNotEqualTo(base);
  }

  @Test
  public void aBareAndAPreparedRoundChangeMessageDiffer() {
    // The metadata is in the preimage: "move on" and "move on and re-propose THIS block" are two
    // different assertions, and their seals must not be interchangeable.
    final Bytes32 bare = PqAnchor.roundChangeMessage(2800L, 100L, 3);
    final Bytes32 prepared = PqAnchor.roundChangeMessage(2800L, 100L, 3, 1, DIGEST);
    assertThat(prepared).isNotEqualTo(bare);
    assertThat(PqAnchor.roundChangeMessage(2800L, 100L, 3, 2, DIGEST)).isNotEqualTo(prepared);
  }

  @Test
  public void theRoundChangeMessageRefusesImpossibleInputs() {
    assertThatThrownBy(() -> PqAnchor.roundChangeMessage(2800L, -1L, 3))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqAnchor.roundChangeMessage(2800L, 100L, -1))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqAnchor.roundChangeMessage(2800L, 100L, 3, -1, DIGEST))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () -> PqAnchor.roundChangeMessage(2800L, 100L, 3, 1, Bytes.fromHexString("0x00")))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
