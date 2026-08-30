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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPException;

import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * The wire can carry a post-quantum seal on a PROPOSAL, and NOTHING emits one yet (AERE PQ,
 * 2026-08-30, the hot-path step after PREPARE).
 *
 * <p>The test that matters most is the first one: a proposal without a seal encodes EXACTLY as
 * upstream does. The block codec is mocked and contributes zero bytes on both sides of the round
 * trip, which is what lets the surrounding list structure be compared against a hand-built
 * expected form instead of against a run of the code under test.
 *
 * <p>The strictness tests close the malleability door this file's javadoc names: an authenticated
 * payload whose decoder silently ignored trailing elements would let two different byte strings
 * authenticate to the same proposer.
 */
@ExtendWith(MockitoExtension.class)
public class ProposalPayloadPqTest {

  private static final ConsensusRoundIdentifier ROUND_ID = new ConsensusRoundIdentifier(7, 3);

  @Mock private QbftBlockCodec blockEncoder;
  @Mock private QbftBlock block;

  @BeforeEach
  void wireCodec() {
    // The mock codec writes nothing and reads nothing: the block contributes zero elements on both
    // sides, so the tests compare the STRUCTURE around it, which is what this file changed.
    lenient().when(blockEncoder.readFrom(any())).thenReturn(block);
  }

  /** The old form with the mocked block: RLP[ sequence, round, null-BAL ]. Built by hand. */
  private static Bytes oldForm() {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(ROUND_ID.getSequenceNumber());
    out.writeIntScalar(ROUND_ID.getRoundNumber());
    out.writeNull();
    out.endList();
    return out.encoded();
  }

  @Test
  public void aProposalWithoutASealEncodesEXACTLYAsBefore() {
    final ProposalPayload p = new ProposalPayload(ROUND_ID, block, blockEncoder, Optional.empty());
    assertThat(p.encoded()).isEqualTo(oldForm());
    // and the signature hash, which is precisely what binds the proposer to the message
    assertThat(p.hashForSignature())
        .isEqualTo(
            new ProposalPayload(ROUND_ID, block, blockEncoder, Optional.empty(), Optional.empty())
                .hashForSignature());
  }

  @Test
  public void aProposalWithoutASealReadsBackIdentical() {
    final Bytes encoded = new ProposalPayload(ROUND_ID, block, blockEncoder, Optional.empty()).encoded();
    final ProposalPayload read =
        ProposalPayload.readFrom(new BytesValueRLPInput(encoded, false), blockEncoder);
    assertThat(read.getFalconSeal()).isEmpty();
    assertThat(read.getRoundIdentifier()).isEqualTo(ROUND_ID);
    assertThat(read.encoded()).isEqualTo(encoded);
  }

  @Test
  public void aProposalWithASealReadsBackIdentical() {
    final FalconSeal seal = new FalconSeal(4, Bytes.fromHexString("0xdeadbeef"));
    final ProposalPayload p =
        new ProposalPayload(ROUND_ID, block, blockEncoder, Optional.empty(), Optional.of(seal));
    final Bytes encoded = p.encoded();

    // it is longer than the old form, and CONTAINS it as a prefix of the content
    assertThat(encoded.size()).isGreaterThan(oldForm().size());

    final ProposalPayload read =
        ProposalPayload.readFrom(new BytesValueRLPInput(encoded, false), blockEncoder);
    assertThat(read.getFalconSeal()).isPresent();
    assertThat(read.getFalconSeal().get().getValidatorIndex()).isEqualTo(4);
    assertThat(read.getFalconSeal().get().getSignature())
        .isEqualTo(Bytes.fromHexString("0xdeadbeef"));
    assertThat(read.encoded()).isEqualTo(encoded);
  }

  @Test
  public void aSealChangesTheSignatureHash() {
    // If it did not change it, the proposer's ECDSA signature would not cover the seal, and anyone
    // could paste a foreign index onto an otherwise valid proposal.
    final ProposalPayload without = new ProposalPayload(ROUND_ID, block, blockEncoder, Optional.empty());
    final ProposalPayload with =
        new ProposalPayload(
            ROUND_ID,
            block,
            blockEncoder,
            Optional.empty(),
            Optional.of(new FalconSeal(4, Bytes.fromHexString("0xdeadbeef"))));
    assertThat(with.hashForSignature()).isNotEqualTo(without.hashForSignature());
  }

  @Test
  public void anElementAfterTheSealIsRefused() {
    // A decoder that ignored it would re-encode without it: two different byte strings would
    // authenticate to the same proposer. It is refused.
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(ROUND_ID.getSequenceNumber());
    out.writeIntScalar(ROUND_ID.getRoundNumber());
    out.writeNull();
    out.startList();
    out.writeIntScalar(4);
    out.writeBytes(Bytes.fromHexString("0xdeadbeef"));
    out.endList();
    out.writeIntScalar(1); // the trailing element nothing accounts for
    out.endList();

    assertThatThrownBy(
            () -> ProposalPayload.readFrom(new BytesValueRLPInput(out.encoded(), false), blockEncoder))
        .isInstanceOf(RLPException.class);
  }

  @Test
  public void aFifthElementThatIsNotASealIsRefused() {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(ROUND_ID.getSequenceNumber());
    out.writeIntScalar(ROUND_ID.getRoundNumber());
    out.writeNull();
    out.writeBytes(Bytes.fromHexString("0x01")); // not a [index, signature] list
    out.endList();

    assertThatThrownBy(
            () -> ProposalPayload.readFrom(new BytesValueRLPInput(out.encoded(), false), blockEncoder))
        .isInstanceOf(RLPException.class);
  }

  // ---- domain separation: the security part of the design --------------------------------------

  private static final Bytes32 DIGEST =
      Bytes32.fromHexString("0x000000000000000000000000000000000000000000000000000000000000002a");

  @Test
  public void theProposalMessageIsNeitherThePrepareNorTheCommitMessage() {
    // If any two were the same, a seal given HONESTLY in one role could be replayed in the other:
    // an offer counted as a vote, or a vote replayed as an offer.
    final Bytes32 proposal = PqAnchor.proposalMessage(2800L, 100L, 3, DIGEST);
    assertThat(proposal).isNotEqualTo(PqAnchor.prepareMessage(2800L, 100L, 3, DIGEST));
    assertThat(proposal).isNotEqualTo(PqAnchor.commitMessage(2800L, 100L, DIGEST));
  }

  @Test
  public void theProposalMessageDependsOnROUNDChainAndHeight() {
    final Bytes32 base = PqAnchor.proposalMessage(2800L, 100L, 3, DIGEST);
    assertThat(PqAnchor.proposalMessage(2800L, 100L, 4, DIGEST)).isNotEqualTo(base);
    assertThat(PqAnchor.proposalMessage(2801L, 100L, 3, DIGEST)).isNotEqualTo(base);
    assertThat(PqAnchor.proposalMessage(2800L, 101L, 3, DIGEST)).isNotEqualTo(base);
  }

  @Test
  public void theProposalMessageRefusesImpossibleInputs() {
    assertThatThrownBy(() -> PqAnchor.proposalMessage(2800L, -1L, 3, DIGEST))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqAnchor.proposalMessage(2800L, 100L, -1, DIGEST))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqAnchor.proposalMessage(2800L, 100L, 3, Bytes.fromHexString("0x00")))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
