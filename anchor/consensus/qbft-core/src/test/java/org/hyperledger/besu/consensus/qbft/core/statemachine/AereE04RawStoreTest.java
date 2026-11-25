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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), E04 (2026-11-04): the rule-D raw store of AIP-22 10.6 entry 13, repairs (a), (b) and (d), and the separation
 * at H_e (note dated 2026-11-02, F1), at heights from H_fin with rule D armed (below H_fin the envelope and round variants of a
 * Commit have another author and the proof could not express the attack). The store is driven through {@link
 * AereDecidedConsensus#observe}, the controller's call; the raw frame is the message's own encoding, or, for the byte bounds, a
 * frame of a chosen size beside the decoded message (the store reads the class and the signed part from the decoded message and
 * the size from the frame).
 */
public class AereE04RawStoreTest {

  private static final long D = 99L;
  private static final long N = D + 1;
  private static final int ROUND = 1;
  private static final Hash P = Hash.hash(Bytes.of(9));

  @BeforeEach
  @AfterEach
  public void clean() {
    AereD412Fixture.uninstallAll();
    AerePqEcdsaFree.uninstall();
  }

  private static AereDecidedConsensus store(final AereD412Fixture fx) {
    final AereDecidedConsensus.Chain chain = mock(AereDecidedConsensus.Chain.class);
    when(chain.active(anyLong())).thenReturn(true);
    when(chain.provable(anyLong())).thenReturn(true);
    when(chain.decided()).thenReturn(new AereDecidedHead.Decided(D, P));
    when(chain.canonicalHeadNumber()).thenReturn(D);
    when(chain.validatorsAtHead()).thenReturn(fx.addresses(0, 1, 2, 3));
    when(chain.validatorsAfter(any())).thenReturn(Optional.of(fx.addresses(0, 1, 2, 3)));
    return new AereDecidedConsensus(chain, fx.blockInterface, fx.armed(), fx::generation, fx::sizeOf, r -> {}, 4);
  }

  private static AereD412Fixture finality() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    return fx;
  }

  private static QbftMessage wire(final int code, final Bytes data) {
    final RawMessage m = new RawMessage(code, data);
    return () -> m;
  }

  private static QbftMessage frame(final Commit c) {
    return wire(QbftV1.COMMIT, c.encode());
  }

  private static QbftMessage sized(final int salt, final int size) {
    final byte[] b = new byte[size];
    b[0] = (byte) 0xff;
    b[1] = (byte) salt;
    b[2] = (byte) (salt >>> 8);
    return wire(QbftV1.COMMIT, Bytes.wrap(b));
  }

  // ------------------------------------------------------------------------------------------ (a)

  /** 20 copies of A's public commit seal, other rounds and garbage seals, in node 3's envelope: they fill A's FOREIGN places only. */
  @Test
  public void copiesOfACommitFillOnlyItsForeignPlaces() {
    final AereD412Fixture fx = finality();
    final AereDecidedConsensus st = store(fx);
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    final Commit ofA = fx.honest(0, b, ROUND);
    for (int i = 0; i < 20; i++) {
      final Commit copy = fx.copyOf(ofA, 3, ROUND + 1 + i, Optional.of(new FalconSeal(0, Bytes.repeat((byte) (0x31 + i), 600))));
      st.observe(copy, frame(copy));
    }
    assertThat(st.rawHeld(N, fx.address(0), AereEnvelopeClass.FOREIGN)).isEqualTo(AereDecidedConsensus.MAX_RAW_PER_AUTHOR_HEIGHT);
    st.observe(ofA, frame(ofA));
    assertThat(st.rawHeld(N, fx.address(0), AereEnvelopeClass.SELF)).as("A's honest commit is kept").isEqualTo(1);
  }

  // ------------------------------------------------------------------------------------------ (b)

  /** 1,000 validly re-signed envelopes of ONE commit of A occupy exactly one place. */
  @Test
  public void reSignedEnvelopesOfOneClaimTakeOnePlace() {
    final AereD412Fixture fx = finality();
    final AereDecidedConsensus st = store(fx);
    final Commit ofA = fx.honest(0, new TBlock(N, P, Bytes.of(0x0c), 0), ROUND);
    st.observe(ofA, frame(ofA));
    final CommitPayload payload = ofA.getSignedPayload().getPayload();
    for (int i = 0; i < 1000; i++) {
      final NodeKey k = NodeKeyUtils.generate();
      final Commit copy =
          new Commit(SignedData.create(payload, k.sign(Bytes32.wrap(payload.hashForSignature().getBytes()))));
      st.observe(copy, frame(copy));
    }
    assertThat(st.rawHeld(N, fx.address(0), -1)).as("one claim, one place").isEqualTo(1);
  }

  // ------------------------------------------------------------------------------------------ (d)

  /** Variants of one envelope-signed payload go to their own place, at most two per payload, bounded in bytes per author. */
  @Test
  public void variantsOfASignedPayloadAreBoundedInCountAndBytes() {
    final AereD412Fixture fx = finality();
    final AereDecidedConsensus st = store(fx);
    final Address a = fx.address(0);
    final int big = 640 * 1024;
    int variants = 0;
    for (int r = 0; r < 4; r++) {
      final org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange rc =
          fx.nodes.getMessageFactory(0).createRoundChange(new org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier(N, ROUND + r), Optional.empty(),
              Optional.of(fx.falconSeal(0, 0, org.hyperledger.besu.consensus.common.bft.PqAnchor.roundChangeMessage(AereD412Fixture.CHAIN, N, ROUND + r))));
      st.observe(rc, wire(QbftV1.ROUND_CHANGE, rc.encode()));
      for (int v = 0; v < 3; v++) {
        st.observe(rc, sized(1000 * r + v, big));
      }
      variants = st.rawVariants(N);
    }
    assertThat(st.rawHeld(N, a, AereEnvelopeClass.SELF)).as("A's four round changes are kept in A's places").isEqualTo(4);
    assertThat(variants)
        .as("two per payload, and no more than the author's variant bytes hold (6 x 640 KiB <= 4 MiB < 7 x 640 KiB)")
        .isEqualTo((int) (AereDecidedConsensus.MAX_RAW_VARIANT_BYTES_PER_AUTHOR / big));
  }

  // ------------------------------------------------------------------------------------------ F1

  /** A's bytes below H_e are full of forged SELF frames; A's honest commit of H_e is kept on its own side. */
  @Test
  public void heHasItsOwnBytesForgeriesBelowItDoNotTakeThem() {
    final AereD412Fixture fx = finality();
    final AereDecidedConsensus st = store(fx);
    AerePqEcdsaFree.install(N + 1);
    final Commit below = fx.honest(0, new TBlock(N, P, Bytes.of(0x0d), 0), ROUND);
    for (int i = 0; i < 16; i++) {
      st.observe(below, sized(i, 256 * 1024));
    }
    assertThat(st.rawHeld(N, fx.address(0), AereEnvelopeClass.SELF)).as("precondition: 16 forged SELF frames below H_e").isEqualTo(16);
    // E07 (2026-11-08): from H_e a commit has an author only once its wire seal verified at decoding (AIP-22 10.4 (b)); today's
    // form has none there, so the commit of H_e is the one the decoder admits (AereD412Fixture.stageE)
    final Commit atHe = fx.stageE(0, new TBlock(N + 1, P, Bytes.of(0x0e), 0), ROUND);
    st.observe(atHe, frame(atHe));
    assertThat(st.rawHeld(N + 1, fx.address(0), AereEnvelopeClass.SELF)).as("A's commit of H_e").isEqualTo(1);
  }

  /**
   * The 48 MiB total across heights, MEASURED per side (the note of 2026-11-02 writes it NEMASURAT). Below H_e an adversary who
   * forges ECDSA makes SELF frames in EVERY author's name, the honest ones included: here all four validators' SELF bytes below
   * H_e are filled to {@code MAX_RAW_BYTES_PER_AUTHOR}. Measured: what they hold is N x 4 MiB (16 MiB here; 40 MiB at N = 10), under
   * the 48 MiB pool, so the pool total is not the channel at N <= 12; the per-author bytes are (trace cs-s-aq-impartit), and with
   * the sides separate the honest commits of H_e are all kept.
   */
  @Test
  public void theSelfPoolBelowHeDoesNotReachTheHonestCommitsOfHe() {
    final AereD412Fixture fx = finality();
    final AereDecidedConsensus st = store(fx);
    AerePqEcdsaFree.install(N + 3);
    int salt = 0;
    for (int author = 0; author < 4; author++) {
      final Commit forged = fx.honest(author, new TBlock(N, P, Bytes.of(0x10 + author), 0), ROUND);
      for (int i = 0; i < 16; i++) {
        st.observe(forged, sized(salt++, 256 * 1024));
      }
    }
    final long below = st.rawBytesHeld();
    assertThat(below)
        .as("measured: four authors hold N x 4 MiB below H_e, under the 48 MiB pool")
        .isEqualTo(4L * AereDecidedConsensus.MAX_RAW_BYTES_PER_AUTHOR)
        .isLessThan(AereDecidedConsensus.MAX_RAW_BYTES);
    for (int v = 0; v < 4; v++) {
      // E07 (2026-11-08): from H_e a commit has an author only once its wire seal verified at decoding (AIP-22 10.4 (b)); today's
      // form has none there, so the commit of H_e is the one the decoder admits (AereD412Fixture.stageE)
      final Commit honest = fx.stageE(v, new TBlock(N + 3, P, Bytes.of(0x20 + v), 0), ROUND);
      st.observe(honest, frame(honest));
      assertThat(st.rawHeld(N + 3, fx.address(v), AereEnvelopeClass.SELF)).as("honest commit of %s at H_e", v).isEqualTo(1);
    }
  }
}
