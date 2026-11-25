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
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereE11Messages.EBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), package E11 (written 2026-11-11; AIP-22 draft 33, 10.8 steps 1, 3 and 5, "The relay window", proof 10.11 (9)),
 * the windows of the rule-D collector seen by the Besu-derived controller from H_e, through a hook that stands for the collector:
 * (b) a carrier above the buffer window that the collector wants is verified on its outer seals only, its nested seals not at all,
 * handed to the collector and NOT relayed; (c) a RoundChange of the echo window, from a member the chain says decided that height
 * though it is no longer in the set, is admitted by the EXACT set of that height (not the union of step 3), answered by the echo and
 * NOT relayed. N = 4 rows, H_e = 40, chain head 40, height in progress 41.
 */
public class AereE11WindowsTest {

  private static final long H_E = 40L;
  private static final long HEAD = 40L;
  private static final long H = 41L;

  private AereD412Fixture fx;
  private AereE11Messages msgs;
  private final AtomicLong verifications = new AtomicLong();
  private QbftGossiper gossiper;
  private Hook hook;

  /** The collector's windows: (b) above the buffer, (c) the echo window behind the head; the deciding set of the echo heights. */
  private final class Hook extends AereDecidedHook {
    private final List<BftMessage<?>> observed = new ArrayList<>();
    private final List<BftMessage<?>> echoed = new ArrayList<>();

    @Override
    public void observe(final BftMessage<?> message, final QbftMessage raw) {
      observed.add(message);
    }

    @Override
    public boolean wantsFutureHeight(final int code, final long height) {
      return height > H + 10 && height <= H + 20;
    }

    @Override
    public boolean wantsPastHeight(final int code, final long height) {
      return code == QbftV1.ROUND_CHANGE && height >= HEAD - 5;
    }

    @Override
    public Collection<Address> gateAdmissionSet() {
      return fx.addresses(0, 1, 2);
    }

    @Override
    public Optional<Collection<Address>> gateDecidingSet(final long n) {
      return n <= HEAD ? Optional.of(fx.addresses(0, 1, 2, 3)) : Optional.empty();
    }

    @Override
    public void echoIfRoundChange(final BftMessage<?> message) {
      if (message instanceof RoundChange) {
        echoed.add(message);
      }
    }
  }

  @BeforeEach
  public void setUp() {
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    msgs = new AereE11Messages(fx);
    AerePqEcdsaFree.install(H_E);
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, this::counted);
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> false);
    hook = new Hook();
    AereDecidedHook.install(hook);
    verifications.set(0L);
  }

  @AfterEach
  public void tearDown() {
    AerePqEcdsaFree.uninstall();
    PqCommitEnforcement.useGrammarExtrasForTesting(null);
    AereD412Fixture.uninstallAll();
    AereDecidedHook.reset();
  }

  @Test
  public void aCarrierOfTheCollectorAboveTheBufferWindowCostsItsOuterSealsOnlyAndIsNotRelayed() {
    final QbftController c = controller();
    final long h = H + 15;
    final EBlock b = AereE11Messages.block(h, 7);
    // a prepared round change with three nested prepares: the outer seals (2) are verified, the nested ones are not
    final long n = arrive(c, wire(QbftV1.ROUND_CHANGE, msgs.roundChange(2, h, 2, Optional.of(b), msgs.prepares(h, 1, b.getHash(), 0, 1, 2))));
    assertThat(n).isEqualTo(2L);
    assertThat(hook.observed).hasSize(1);
    assertThat(hook.observed.get(0).getAuthor()).isEqualTo(fx.address(2));
    // the nested prepares of a carrier no engine judges yet keep no author (10.8 step 5)
    assertThat(((RoundChange) hook.observed.get(0)).getPrepares())
        .allSatisfy(p -> assertThat(p.getAuthor()).isEqualTo(AerePqFinality.NO_AUTHOR));
    verify(gossiper, never()).send(any(), anyBoolean(), any());
    verify(gossiper, never()).send(any(), anyBoolean());
  }

  @Test
  public void aRoundChangeOfTheEchoWindowIsJudgedByTheSetThatDecidedItsHeightAndIsNotRelayed() {
    final QbftController c = controller();
    // the echo window at H_e or above: the chain head itself (a RoundChange of a height already decided)
    final long n = HEAD;
    // row 3 decided height n and is no longer in the set of the height in progress (rows 0-2): the exact set of n admits it
    final long cost = arrive(c, wire(QbftV1.ROUND_CHANGE, msgs.roundChange(3, n, 1, Optional.empty(), List.of())));
    assertThat(cost).isEqualTo(2L);
    assertThat(hook.echoed).hasSize(1);
    assertThat(hook.echoed.get(0).getAuthor()).isEqualTo(fx.address(3));
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.ROW)).isZero();
    verify(gossiper, never()).send(any(), anyBoolean(), any());
    verify(gossiper, never()).send(any(), anyBoolean());
  }

  @Test
  public void aCarrierAboveEveryWindowOfTheCollectorCostsNothing() {
    final QbftController c = controller();
    final long h = H + 25;
    final long n = arrive(c, wire(QbftV1.PROPOSAL, msgs.proposal(0, h, 0, AereE11Messages.block(h, 3), List.of(), List.of())));
    assertThat(n).isZero();
    assertThat(hook.observed).isEmpty();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.WINDOW)).isEqualTo(1L);
  }

  private QbftController controller() {
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
    final BaseQbftBlockHeightManager hm = mock(BaseQbftBlockHeightManager.class);
    gossiper = mock(QbftGossiper.class);
    final QbftBlockHeader head = mock(QbftBlockHeader.class);
    when(head.getNumber()).thenReturn(HEAD);
    when(head.getHash()).thenReturn(Hash.ZERO);
    final QbftBlockHeightManagerFactory factoryOfManagers = mock(QbftBlockHeightManagerFactory.class);
    when(blockchain.getChainHeadHeader()).thenReturn(head);
    when(blockchain.getChainHeadBlockNumber()).thenReturn(HEAD);
    when(factoryOfManagers.create(any())).thenReturn(hm);
    when(hm.getChainHeight()).thenReturn(H);
    when(hm.getParentBlockHeader()).thenReturn(head);
    when(finalState.getValidators()).thenReturn(fx.addresses(0, 1, 2));
    when(finalState.isLocalNodeValidator()).thenReturn(true);
    final QbftController c =
        new QbftController(
            blockchain,
            finalState,
            factoryOfManagers,
            gossiper,
            new MessageTracker(100),
            new AereFutureMessageBuffer(10, 1000, HEAD, (h, msg) -> {}),
            AereE11Messages.CODEC);
    c.start();
    return c;
  }

  private long arrive(final QbftController c, final QbftMessage m) {
    final long before = verifications.get();
    final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
    when(e.getMessage()).thenReturn(m);
    c.handleMessageEvent(e);
    return verifications.get() - before;
  }

  private boolean counted(final long h, final int i, final Bytes msg, final Bytes sig) {
    verifications.incrementAndGet();
    return AerePqIdentity.v3KeyAt(h, i, "falcon-512")
        .map(k -> SealSchemes.FALCON_512.verifyRaw(k, msg.toArrayUnsafe(), sig.toArrayUnsafe()))
        .orElse(false);
  }

  private static QbftMessage wire(final int code, final Bytes data) {
    final RawMessage m = new RawMessage(code, data);
    return () -> m;
  }
}
