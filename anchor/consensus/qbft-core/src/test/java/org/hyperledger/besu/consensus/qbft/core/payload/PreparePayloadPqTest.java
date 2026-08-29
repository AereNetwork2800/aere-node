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
 * STEP 1 of PREPARE-SI-ROUNDCHANGE-SUB-PQ-PROIECTARE-2026-08-28: the wire can carry a
 * post-quantum seal on a PREPARE, and NOTHING emits one yet.
 *
 * <p>The test that matters most is the first one: a PREPARE without a seal encodes EXACTLY as it
 * did before this change. Without it the new binary cannot be rolled onto a live fleet, because the
 * neighbours would compute a different signature hash and reject every PREPARE. The golden vector
 * is built from the canonical encoding of the OLD form, not from a run of the new code.
 */
public class PreparePayloadPqTest {

  private static final ConsensusRoundIdentifier ROUND = new ConsensusRoundIdentifier(7, 3);
  private static final Hash DIGEST =
      Hash.wrap(
          Bytes32.fromHexString(
              "0x000000000000000000000000000000000000000000000000000000000000002a"));

  /**
   * THE GOLDEN VECTOR of the old form: RLP[ sequence, round, digest(32) ]. Built here from its
   * elements, not copied from a run, so that what it is made of stays visible.
   *
   * <p>The first version of this test wrapped sequence and round in a LIST, and it failed. The
   * source (QbftPayload.writeConsensusRound) writes them as two FLAT scalars. The test was the
   * wrong one, not the code - and that is worth saying, because a golden vector written from
   * intuition instead of from the source would have either refused good code or, worse, been
   * "fixed" by moving the code to match it.
   */
  private static Bytes goldenOldForm() {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(7L);
    out.writeIntScalar(3);
    out.writeBytes(DIGEST.getBytes());
    out.endList();
    return out.encoded();
  }

  @Test
  public void aPrepareWithoutASealEncodesEXACTLYAsBefore() {
    final PreparePayload p = new PreparePayload(ROUND, DIGEST);
    assertThat(p.encoded()).isEqualTo(goldenOldForm());
    // and the signature hash, which is precisely what binds the author to the message
    assertThat(p.hashForSignature())
        .isEqualTo(new PreparePayload(ROUND, DIGEST, Optional.empty()).hashForSignature());
  }

  @Test
  public void aPrepareWithoutASealReadsBackIdentical() {
    final Bytes encoded = new PreparePayload(ROUND, DIGEST).encoded();
    final PreparePayload decoded = PreparePayload.readFrom(new BytesValueRLPInput(encoded, false));
    assertThat(decoded.getFalconSeal()).isEmpty();
    assertThat(decoded.getDigest()).isEqualTo(DIGEST);
    assertThat(decoded.getRoundIdentifier()).isEqualTo(ROUND);
    assertThat(decoded.encoded()).isEqualTo(encoded);
  }

  @Test
  public void aPrepareWithASealReadsBackIdentical() {
    final FalconSeal seal = new FalconSeal(4, Bytes.fromHexString("0xdeadbeef"));
    final PreparePayload p = new PreparePayload(ROUND, DIGEST, Optional.of(seal));
    final Bytes encoded = p.encoded();

    // it is longer than the old form, and CONTAINS it as a prefix of the content
    assertThat(encoded.size()).isGreaterThan(goldenOldForm().size());

    final PreparePayload decoded = PreparePayload.readFrom(new BytesValueRLPInput(encoded, false));
    assertThat(decoded.getFalconSeal()).isPresent();
    assertThat(decoded.getFalconSeal().get().getValidatorIndex()).isEqualTo(4);
    assertThat(decoded.getFalconSeal().get().getSignature()).isEqualTo(Bytes.fromHexString("0xdeadbeef"));
    assertThat(decoded).isEqualTo(p);
    assertThat(decoded.encoded()).isEqualTo(encoded);
  }

  @Test
  public void aSealChangesTheSignatureHash() {
    // If it did not change it, the author's ECDSA signature would not cover the seal, and anyone
    // could paste a foreign index onto an otherwise valid PREPARE.
    final PreparePayload without = new PreparePayload(ROUND, DIGEST);
    final PreparePayload with =
        new PreparePayload(ROUND, DIGEST, Optional.of(new FalconSeal(4, Bytes.fromHexString("0xdeadbeef"))));
    assertThat(with.hashForSignature()).isNotEqualTo(without.hashForSignature());
  }

  @Test
  public void aNONCANONICALEncodingIsRefused() {
    // A third element that is not a seal: the decoder could ignore it, and then two different byte
    // strings would authenticate to the same validator. It is refused.
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(7L);
    out.writeIntScalar(3);
    out.writeBytes(DIGEST.getBytes());
    out.startList();
    out.writeIntScalar(4);
    out.writeBytes(Bytes.fromHexString("0xdeadbeef"));
    out.writeBytes(Bytes.fromHexString("0xff")); // element in plus INAUNTRUL sigiliului
    out.endList();
    out.endList();

    assertThatThrownBy(() -> PreparePayload.readFrom(new BytesValueRLPInput(out.encoded(), false)))
        .isInstanceOf(RLPException.class);
  }

  // ---- domain separation: the security part of the design -------------------------------------

  @Test
  public void thePREPAREMessageIsNotTheCOMMITMessage() {
    // If it were the same, a PREPARE seal given HONESTLY could be pasted onto a forged COMMIT and
    // the enforcement there would accept it. That is exactly the attack this separation closes.
    final Bytes32 prep = PqAnchor.prepareMessage(2800L, 100L, 3, DIGEST.getBytes());
    final Bytes32 comm = PqAnchor.commitMessage(2800L, 100L, DIGEST.getBytes());
    assertThat(prep).isNotEqualTo(comm);
  }

  @Test
  public void thePREPAREMessageDependsOnTheROUND() {
    // Two PREPAREs for the same block in different rounds are two different assertions. Without the
    // round in the preimage, a seal from a failed round would justify another one.
    final Bytes32 r3 = PqAnchor.prepareMessage(2800L, 100L, 3, DIGEST.getBytes());
    final Bytes32 r4 = PqAnchor.prepareMessage(2800L, 100L, 4, DIGEST.getBytes());
    assertThat(r3).isNotEqualTo(r4);
  }

  @Test
  public void thePREPAREMessageDependsOnCHAINAndHEIGHT() {
    final Bytes32 baza = PqAnchor.prepareMessage(2800L, 100L, 3, DIGEST.getBytes());
    assertThat(PqAnchor.prepareMessage(2801L, 100L, 3, DIGEST.getBytes())).isNotEqualTo(baza);
    assertThat(PqAnchor.prepareMessage(2800L, 101L, 3, DIGEST.getBytes())).isNotEqualTo(baza);
  }

  @Test
  public void thePREPAREMessageRefusesImpossibleInputs() {
    assertThatThrownBy(() -> PqAnchor.prepareMessage(2800L, -1L, 3, DIGEST.getBytes()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqAnchor.prepareMessage(2800L, 100L, -1, DIGEST.getBytes()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqAnchor.prepareMessage(2800L, 100L, 3, Bytes.fromHexString("0x00")))
        .isInstanceOf(IllegalArgumentException.class);
  }

  // ===============================================================================================
  // THE BRIDGE TO CLIENT 2, added 2026-08-29 (finding D-282).
  //
  // The two strings below are written LITERALLY in client 2's test as well
  // (AereQbftPrepareSealWireProofTests), for the same values. This is not a round trip: each
  // implementation encodes the payload on its own and compares it with THE SAME string. If either
  // one moves, one of the two tests fails - and that is exactly the question that matters, because
  // a client-2 decoder strict at three elements would have rejected every PREPARE of a fleet with
  // emission armed, exactly as its decoder strict at four rejected every commit at an anchor
  // height.
  //
  // And so that this is not two implementations being wrong in the same way, the bytes were checked
  // with a THIRD RLP encoder as well, written separately in python, with no connection to either
  // project: both strings matched exactly.
  //
  // The structure, so it can be read by eye:
  //   e3 | 07 | 03 | a0 <32 digest bytes>                        = old form, three elements
  //   ea | 07 | 03 | a0 <32 digest bytes> | c6 04 84 deadbeef    = with a seal, four elements
  // ===============================================================================================

  private static final String AUR_FARA_SIGILIU =
      "0xe30703a0000000000000000000000000000000000000000000000000000000000000002a";
  private static final String AUR_CU_SIGILIU =
      "0xea0703a0000000000000000000000000000000000000000000000000000000000000002ac60484deadbeef";

  @Test
  public void theWireBytesAreTHESAMEAsInClient2sTest() {
    assertThat(new PreparePayload(ROUND, DIGEST).encoded())
        .isEqualTo(Bytes.fromHexString(AUR_FARA_SIGILIU));

    final PreparePayload with =
        new PreparePayload(
            ROUND, DIGEST, Optional.of(new FalconSeal(4, Bytes.fromHexString("0xdeadbeef"))));
    assertThat(with.encoded()).isEqualTo(Bytes.fromHexString(AUR_CU_SIGILIU));
  }
}
