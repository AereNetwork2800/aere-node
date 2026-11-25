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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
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
 * AERE stage E (b), package E07 (written 2026-11-08; AIP-22 10.3, 10.5): the controller with stage E armed, on real wire-sealed
 * commits (the real Falcon-512 keys and v3 identity of {@link AereD412Fixture}, H_fin 20, H_e 40, the height in progress 41, the
 * height manager a mock that counts what reaches a RoundState). (1) a commit refused because its wire seal does not verify UNDER THE
 * KEYS OF THE MOMENT is a refusal of state: its bytes are not remembered with the byte refusals, so the same bytes count once the
 * keys verify them (10.3, "Only a refusal that depends only on the bytes ... may enter the separate set"); (2) from H_e the
 * controller hands the gossiper the author it verified (the gossiper decodes nothing again), below H_e the path of today.
 */
public class AereE07ControllerTest {

  private static final long H_E = 40L;
  private static final long HEAD = 40L;
  private static final long CURRENT = 41L;

  private AereD412Fixture fx;
  private final List<Address> validators = new ArrayList<>();
  private BaseQbftBlockHeightManager heightManager;
  private QbftGossiper gossiper;

  @BeforeEach
  public void setUp() {
    AereDecidedHook.reset();
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    AerePqEcdsaFree.install(H_E);
  }

  @AfterEach
  public void tearDown() {
    AerePqEcdsaFree.uninstall();
    AereD412Fixture.uninstallAll();
    AereDecidedHook.reset();
  }

  @Test
  public void aWireSealRefusedByTheKeysOfTheMomentIsNotRememberedOnTheBytes() {
    final QbftController c = controller();
    final QbftMessage m = wire(QbftV1.COMMIT, commitAtHe(0));
    // the keys of the moment do not verify it (a verifier that refuses everything): refused at decoding, as a refusal of state
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, (h, i, msg, sig) -> false);
    // E11 (2026-11-11; AIP-22 10.8, "Refusals are counted per named reason"): from H_e the refusal is counted under its named
    // reason and logged once per interval, not thrown to the processor's loop (E07 threw it: an ERROR with a stack per message)
    assertThat(handle(c, m)).isZero();
    assertThat(thrown).isZero();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.WIRE)).isEqualTo(1L);
    verify(heightManager, never()).handleCommitPayload(any());
    // the same bytes once the keys verify them, and the state of the moment moved (E04 R1-1 drops a copy of a frame refused in the
    // SAME state, judged by the heads, the rooms and the identity of the set: here the set's identity moves): admitted and counted
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, AereE07ControllerTest::verifies);
    validators.add(Address.fromHexString("0x00000000000000000000000000000000000000ee"));
    handle(c, m);
    verify(heightManager, times(1)).handleCommitPayload(any());
  }

  @Test
  public void fromHeTheGossiperReceivesTheVerifiedAuthorAndBelowItTheTodaysPath() {
    final QbftController c = controller();
    final QbftMessage atHe = wire(QbftV1.COMMIT, commitAtHe(1));
    handle(c, atHe);
    verify(gossiper, times(1)).send(atHe, false, fx.address(1));
    verify(gossiper, never()).send(any(), anyBoolean());
    // H_e above the height in progress: the commit of today's form, the path of today
    AerePqEcdsaFree.install(CURRENT + 10);
    final QbftMessage today = wire(QbftV1.COMMIT, fx.honest(2, new TBlock(CURRENT, Hash.ZERO, Bytes.of(2), 0), 1).encode());
    handle(c, today);
    verify(gossiper, times(1)).send(today, false);
  }

  private static boolean verifies(final long h, final int i, final Bytes msg, final Bytes sig) {
    return AerePqIdentity.v3KeyAt(h, i, "falcon-512")
        .map(k -> SealSchemes.FALCON_512.verifyRaw(k, msg.toArrayUnsafe(), sig.toArrayUnsafe()))
        .orElse(false);
  }

  /** The wire-sealed commit of node {@code a} for a block at the height in progress, round 1 (the emitter's two steps, 10.7). */
  private Bytes commitAtHe(final int a) {
    final Commit today = fx.honest(a, new TBlock(CURRENT, Hash.ZERO, Bytes.of(a), 0), 1);
    final Bytes payload =
        new CommitPayload(today.getRoundIdentifier(), today.getDigest(), CommitPayload.ZERO_COMMIT_SEAL, today.getFalconSeal(), java.util.List.of())
            .encoded();
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(payload);
    o.writeBytes(Bytes.EMPTY);
    o.endList();
    final Bytes empty = o.encoded();
    final Bytes32 w = AereWireSeal.wire1(AereD412Fixture.CHAIN, QbftV1.COMMIT, AereWireSeal.e(QbftV1.COMMIT, empty));
    return AereWireSeal.withSlot(QbftV1.COMMIT, empty, fx.falconSeal(a, a, w).getSignature());
  }

  private QbftController controller() {
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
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
    validators.clear();
    validators.addAll(fx.addresses(0, 1, 2, 3));
    when(finalState.getValidators()).thenAnswer(inv -> List.copyOf(validators));
    when(finalState.isLocalNodeValidator()).thenReturn(true);
    final QbftController c =
        new QbftController(
            blockchain,
            finalState,
            factoryOfManagers,
            gossiper,
            new MessageTracker(100),
            new AereFutureMessageBuffer(10, 1000, HEAD, (h, msg) -> {}),
            mock(QbftBlockCodec.class));
    c.start();
    return c;
  }

  /** Hands the frame to the controller; a frame the decoder refuses is thrown to the processor's loop, as in production. */
  private int handle(final QbftController c, final QbftMessage m) {
    final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
    when(e.getMessage()).thenReturn(m);
    try {
      c.handleMessageEvent(e);
      return 0;
    } catch (final RuntimeException refused) {
      thrown++;
      return 1;
    }
  }

  private int thrown;

  private static QbftMessage wire(final int code, final Bytes data) {
    final RawMessage m = new RawMessage(code, data);
    return () -> m;
  }
}
