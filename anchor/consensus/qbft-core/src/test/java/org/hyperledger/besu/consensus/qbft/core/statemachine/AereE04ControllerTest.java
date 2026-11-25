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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;

import java.util.ArrayList;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), E04 (2026-11-04): the controller's gate, AIP-22 10.6 entries 15 (rounds), 10 (the duplicate tracker written
 * only after admission) and 9 (the future buffer as the controller drives it), proofs 10.11 (3) "rounds in the Besu-derived client"
 * and 10.11 (11) (a), (b), (c) and "a refusal by a quota" below H_e. Every message is a real signed QBFT message; the height manager
 * is a mock that counts what reaches a RoundState.
 */
public class AereE04ControllerTest {

  private static final long HEAD = 3L;
  private static final long CURRENT = 4L;

  private final NodeKey key = NodeKeyUtils.generate();
  private final Address signer = Util.publicKeyToAddress(key.getPublicKey());
  private final QbftBlockCodec codec = mock(QbftBlockCodec.class);
  private final MessageFactory factory = new MessageFactory(key, codec);
  private final List<Address> validators = new ArrayList<>();

  private QbftBlockchain blockchain;
  private QbftFinalState finalState;
  private BaseQbftBlockHeightManager heightManager;
  private QbftGossiper gossiper;

  @BeforeEach
  @AfterEach
  public void clean() {
    AerePqEcdsaFree.uninstall();
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
    AereDecidedHook.reset();
  }

  private QbftController controller(final MessageTracker tracker, final AereFutureMessageBuffer buffer) {
    blockchain = mock(QbftBlockchain.class);
    finalState = mock(QbftFinalState.class);
    heightManager = mock(BaseQbftBlockHeightManager.class);
    gossiper = mock(QbftGossiper.class);
    final QbftBlockHeader head = mock(QbftBlockHeader.class);
    final QbftBlockHeightManagerFactory factoryOfManagers = mock(QbftBlockHeightManagerFactory.class);
    when(blockchain.getChainHeadHeader()).thenReturn(head);
    when(blockchain.getChainHeadBlockNumber()).thenReturn(HEAD);
    when(head.getNumber()).thenReturn(HEAD);
    when(head.getHash()).thenReturn(Hash.ZERO);
    when(factoryOfManagers.create(any())).thenReturn(heightManager);
    when(heightManager.getChainHeight()).thenReturn(CURRENT);
    when(heightManager.getParentBlockHeader()).thenReturn(head);
    when(finalState.getValidators()).thenAnswer(inv -> List.copyOf(validators));
    when(finalState.isLocalNodeValidator()).thenReturn(true);
    final QbftController c =
        new QbftController(blockchain, finalState, factoryOfManagers, gossiper, tracker, buffer, codec);
    c.start();
    return c;
  }

  private static AereFutureMessageBuffer buffer(final long limit) {
    return new AereFutureMessageBuffer(10, limit, HEAD, (h, m) -> {});
  }

  private static QbftReceivedMessageEvent event(final QbftMessage m) {
    final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
    when(e.getMessage()).thenReturn(m);
    return e;
  }

  private static QbftMessage wire(final int code, final Bytes data) {
    final RawMessage m = new RawMessage(code, data);
    return () -> m;
  }

  private QbftMessage prepare(final long h, final int r, final int salt) {
    final Prepare p = factory.createPrepare(new ConsensusRoundIdentifier(h, r), Hash.hash(Bytes.ofUnsignedInt(salt)));
    return wire(QbftV1.PREPARE, p.encode());
  }

  private QbftMessage commit(final long h, final int r, final int salt) {
    final Hash d = Hash.hash(Bytes.ofUnsignedInt(salt));
    final Commit c = factory.createCommit(new ConsensusRoundIdentifier(h, r), d, key.sign(Bytes32.wrap(d.getBytes())));
    return wire(QbftV1.COMMIT, c.encode());
  }

  /** A frame the peek can read (height, round) but the decoder refuses (a 10-byte signature). */
  private static QbftMessage undecodable(final long h, final int r, final int salt) {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.startList();
    out.writeLongScalar(h);
    out.writeIntScalar(r);
    out.writeBytes(Hash.hash(Bytes.ofUnsignedInt(salt)).getBytes());
    out.endList();
    out.writeBytes(Bytes.repeat((byte) 7, 10));
    out.endList();
    return wire(QbftV1.PREPARE, out.encoded());
  }

  private static void send(final QbftController c, final QbftMessage m) {
    try {
      c.handleMessageEvent(event(m));
    } catch (final RuntimeException e) {
      // the decoder refuses an undecodable frame by throwing, as upstream; the vector only needs it to have been judged
    }
  }

  // ------------------------------------------------------------------------------------------ entry 15

  /** B sends a Prepare and a Commit for 10,000 rounds at the current height: only rounds 0 to 1,024 reach a RoundState. */
  @Test
  public void tenThousandRoundsStayUnderTheBound() {
    validators.add(signer);
    final QbftController c = controller(new MessageTracker(100), buffer(1000));
    for (int r = 0; r < 10_000; r++) {
      c.handleMessageEvent(event(prepare(CURRENT, r, r)));
      c.handleMessageEvent(event(commit(CURRENT, r, r)));
    }
    final int kept = AereRoundGate.MAX_ROUND + 1;
    verify(heightManager, times(kept)).handlePreparePayload(any());
    verify(heightManager, times(kept)).handleCommitPayload(any());
    verify(gossiper, times(2 * kept)).send(any(), anyBoolean());
    assertThat(c.aereRoundRefused()).isEqualTo(2L * (10_000 - kept));
  }

  // ------------------------------------------------------------------------------------------ 10.11 (11) (b)

  /** A Prepare of a past height outside every window is dropped before decoding: the decoder never sees it. */
  @Test
  public void aPastHeightFrameCostsNoDecoding() {
    validators.add(signer);
    final QbftController c = controller(new MessageTracker(100), buffer(1000));
    assertThatCode(() -> c.handleMessageEvent(event(undecodable(HEAD - 2, 0, 1)))).doesNotThrowAnyException();
    assertThat(c.aerePastDropped()).isEqualTo(1L);
  }

  // ------------------------------------------------------------------------------------------ 10.11 (11) (a)

  /** 100 garbage frames do not flush the key of an admitted message: its replay costs nothing and reaches nothing. */
  @Test
  public void garbageFramesDoNotFlushAnAdmittedKey() {
    validators.add(signer);
    final QbftController c = controller(new MessageTracker(100), buffer(1000));
    final QbftMessage honest = prepare(CURRENT, 0, 1);
    c.handleMessageEvent(event(honest));
    for (int i = 0; i < 100; i++) {
      send(c, undecodable(CURRENT, 0, 1000 + i));
    }
    c.handleMessageEvent(event(honest));
    verify(heightManager, times(1)).handlePreparePayload(any());
    verify(gossiper, times(1)).send(any(), anyBoolean());
  }

  // ------------------------------------------------------------------------------------------ 10.11 (11) (c)

  /** A refusal that depends on state (the author not yet in the set) is remembered nowhere: the same bytes count later. */
  @Test
  public void aStateRefusalIsNotRememberedOnTheBytes() {
    final QbftController c = controller(new MessageTracker(100), buffer(1000));
    final QbftMessage m = prepare(CURRENT, 0, 2);
    c.handleMessageEvent(event(m));
    verify(heightManager, times(0)).handlePreparePayload(any());
    validators.add(signer);
    c.handleMessageEvent(event(m));
    verify(heightManager, times(1)).handlePreparePayload(any());
  }

  // ------------------------------------------------------------------------------------------ 10.11 (11), quota, below H_e

  /** A frame the buffer refuses by a quota keeps its key unwritten: the same bytes are held once the total frees. */
  @Test
  public void aQuotaRefusalLeavesTheKeyUnwritten() {
    validators.add(signer);
    final AereFutureMessageBuffer buf = buffer(2);
    final QbftController c = controller(new MessageTracker(100), buf);
    c.handleMessageEvent(event(prepare(CURRENT + 1, 0, 3)));
    c.handleMessageEvent(event(prepare(CURRENT + 1, 1, 4)));
    final QbftMessage farthest = prepare(CURRENT + 2, 0, 5);
    c.handleMessageEvent(event(farthest));
    assertThat(buf.refusedByQuota()).as("precondition: refused by the total").isEqualTo(1L);
    assertThat(c.aereQuotaRefused()).isEqualTo(1L);
    assertThat(buf.retrieveMessagesForHeight(CURRENT + 1)).hasSize(2);
    c.handleMessageEvent(event(farthest));
    assertThat(buf.held(signer, AereEnvelopeClass.SELF)).as("the copy after the total freed is held").isEqualTo(1);
  }
}
