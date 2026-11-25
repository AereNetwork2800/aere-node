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
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereE11Messages.EBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftNewChainHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), review of E11 (written 2026-11-12; AIP-22 draft 33, 10.8 and proofs 10.11 (4), (9), (10)): the MIC findings of the
 * independent review of 2026-11-11, each with the probe that fixes its behaviour. On the receive path of the Besu-derived controller,
 * N = 4 rows, H_e = 40, chain head 40, height in progress 41, every Falcon-512 verification counted at the verifier of AerePqFinality:
 *
 * <ul>
 *   <li>finding 2: a Proposal or a Prepare of the chain head (D under rule D) enters no window of 10.8 step 1 and is dropped before any
 *       verification; a Commit (the salvage of D-227) and a RoundChange (the echo) of the head are still judged;
 *   <li>finding 5: an author verified at decoding and outside the set of the height in progress is counted as NOT_IN_SET;
 *   <li>finding 6: the gate asks the REAL rule-D collector (AereDecidedConsensus) the same windows its observe keeps: (D, D + W] and the
 *       LIVE heights, also when D has fallen more than W behind the canonical head; its admission set and the deciding set;
 *   <li>finding 8: from H_e a future message of an author that is neither in the set, nor named joining, nor in the collector's
 *       admission set is refused by its row (step 3) and NOT held in the outsiders' place of D-606 (the behaviour the draft's step 3
 *       gives; fixed here so a change of it is seen);
 *   <li>finding 9 (a): a RoundChange whose carried block its metadata does not name is refused on its bytes BEFORE its outer seals;
 *   <li>findings 4, 7 and 9 (b), the memo: an uninstall takes the installed verifier and the memo with it; a
 *       garbage signature is never written (the key is not set before the verification); the memo's lock is not held while the
 *       verifier runs, and two verifications of the same bytes at once each write only after their own verification.
 * </ul>
 */
public class AereE11ReviewTest {

  private static final long H_E = 40L;
  private static final long HEAD = 40L;
  private static final long H = 41L;
  private static final int W = 4;

  private AereD412Fixture fx;
  private AereE11Messages msgs;
  private final AtomicLong verifications = new AtomicLong();
  private QbftGossiper gossiper;
  private BaseQbftBlockHeightManager hm41;
  private BaseQbftBlockHeightManager hm42;
  private final AtomicLong headNumber = new AtomicLong(HEAD);

  @BeforeEach
  public void setUp() {
    AereDecidedHook.reset();
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    msgs = new AereE11Messages(fx);
    AerePqEcdsaFree.install(H_E);
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, this::counted);
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> false);
    verifications.set(0L);
    headNumber.set(HEAD);
  }

  @AfterEach
  public void tearDown() {
    AerePqFinality.installMemo(null);
    AerePqEcdsaFree.uninstall();
    PqCommitEnforcement.useGrammarExtrasForTesting(null);
    AereD412Fixture.uninstallAll();
    AereDecidedHook.reset();
  }

  // ------------------------------------------------------------------------------------- finding 2: the chain head, D

  @Test
  public void aPrepareOfTheChainHeadIsDroppedBeforeAnyVerification() {
    final QbftController c = controller(fx.addresses(0, 1, 2, 3));
    final long n =
        arrive(c, wire(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, HEAD, 0, AereE11Messages.block(HEAD, 1).getHash()))));
    assertThat(n).isZero();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.WINDOW)).isEqualTo(1L);
    verify(gossiper, never()).send(any(), anyBoolean(), any());
  }

  @Test
  public void aProposalOfTheChainHeadIsDroppedBeforeAnyVerification() {
    final QbftController c = controller(fx.addresses(0, 1, 2, 3));
    final long n =
        arrive(c, wire(QbftV1.PROPOSAL, msgs.proposal(0, HEAD, 0, AereE11Messages.block(HEAD, 3), List.of(), List.of())));
    assertThat(n).isZero();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.WINDOW)).isEqualTo(1L);
    verify(gossiper, never()).send(any(), anyBoolean(), any());
  }

  @Test
  public void aCommitOfTheChainHeadIsStillJudgedForTheSalvageWindow() {
    final QbftController c = controller(fx.addresses(0, 1, 2, 3));
    final long n = arrive(c, wire(QbftV1.COMMIT, msgs.commit(1, HEAD, 0, AereE11Messages.block(HEAD, 1).getHash())));
    // the wire seal, as for any Commit of a window (d)
    assertThat(n).isEqualTo(1L);
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.WINDOW)).isZero();
  }

  @Test
  public void aRoundChangeOfTheChainHeadIsStillJudgedForTheEchoWindow() {
    final QbftController c = controller(fx.addresses(0, 1, 2, 3));
    final long n = arrive(c, wire(QbftV1.ROUND_CHANGE, msgs.roundChange(3, HEAD, 1, Optional.empty(), List.of())));
    assertThat(n).isEqualTo(2L);
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.WINDOW)).isZero();
  }

  // ------------------------------------------------------------------------------------- finding 9 (a): the bytes before the seals

  @Test
  public void aRoundChangeWhoseBlockItsMetadataDoesNotNameIsRefusedBeforeItsSeals() {
    final QbftController c = controller(fx.addresses(0, 1, 2, 3));
    final EBlock b = AereE11Messages.block(H, 7);
    // a carried block and prepared metadata naming ANOTHER block (the lists empty, so step 4 has nothing to refuse). Not "no
    // metadata": from H_e the form refuses a carried block without metadata (GRAMMAR) before this step, so that fixture could not
    // express the case (red before and after the repair for the form's reason; 2026-11-12)
    final PreparedRoundMetadata other = new PreparedRoundMetadata(AereE11Messages.block(H, 8).getHash(), 0);
    final Bytes rc =
        msgs.wireSealed(
            QbftV1.ROUND_CHANGE,
            AereE11Messages.roundChangeOuter(msgs.roundChangePayload(3, H, 1, Optional.of(other)), Optional.of(b), List.of()),
            3);
    final long n = arrive(c, wire(QbftV1.ROUND_CHANGE, rc));
    assertThat(n).isZero();
    assertThat(c.aerePreparedRefused()).isEqualTo(1L);
    verify(hm41, never()).handleRoundChangePayload(any());
    verify(gossiper, never()).send(any(), anyBoolean(), any());
  }

  // ------------------------------------------------------------------------------------- finding 5: NOT_IN_SET

  @Test
  public void anAuthorVerifiedOutsideTheSetOfTheHeightInProgressIsCountedAsNotInSet() {
    // row 3 is in the collector's admission set (step 3 admits it) and not in the set of the height in progress
    AereDecidedHook.install(
        new AereDecidedHook() {
          @Override
          public Collection<Address> gateAdmissionSet() {
            return fx.addresses(0, 1, 2, 3);
          }
        });
    final QbftController c = controller(fx.addresses(0, 1, 2));
    final long n =
        arrive(c, wire(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(3, H, 0, AereE11Messages.block(H, 1).getHash()))));
    // its own seal verified (a verified author), then refused by the membership and counted under its reason
    assertThat(n).isEqualTo(1L);
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.NOT_IN_SET)).isEqualTo(1L);
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.ROW)).isZero();
    verify(hm41, never()).handlePreparePayload(any());
  }

  @Test
  public void aMemberOfTheSetIsNeverCountedAsNotInSet() {
    final QbftController c = controller(fx.addresses(0, 1, 2, 3));
    arrive(c, wire(QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(3, H, 0, AereE11Messages.block(H, 1).getHash()))));
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.NOT_IN_SET)).isZero();
    verify(hm41).handlePreparePayload(any());
  }

  // ------------------------------------------------------------------------------------- finding 8: the outsiders' place from H_e

  @Test
  public void aFutureMessageOfAnOutsiderIsRefusedByItsRowAndNotHeld() {
    final QbftController c = controller(fx.addresses(0, 1, 2));
    final long n =
        arrive(c, wire(QbftV1.PROPOSAL, msgs.proposal(3, H + 1, 0, AereE11Messages.block(H + 1, 3), List.of(), List.of())));
    assertThat(n).isZero();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.ROW)).isEqualTo(1L);
    startNextHeight(c);
    verify(hm42, never()).handleProposalPayload(any());
  }

  // ------------------------------------------------------------------------------------- finding 6: the real collector

  @Test
  public void theGateAsksTheCollectorExactlyTheWindowsItsObserveKeeps() {
    final AereDecidedConsensus collector = collector(HEAD, HEAD);
    for (long n = HEAD - 5; n <= HEAD + 12; n++) {
      // (D, D + W], and the LIVE heights [cap - 2, cap + 1] around the canonical head (here D itself)
      final boolean expected = n > HEAD && (n <= HEAD + W || (n >= HEAD - 2 && n <= HEAD + 1));
      assertThat(collector.wantsFutureHeight(QbftV1.PROPOSAL, n)).as("height %s", n).isEqualTo(expected);
    }
  }

  @Test
  public void aHeightTheChainCannotProveIsNotWanted() {
    final AereDecidedConsensus.Chain chain = chain(HEAD, HEAD);
    when(chain.provable(anyLong())).thenAnswer(inv -> ((Long) inv.getArgument(0)).longValue() != HEAD + 2);
    final AereDecidedConsensus collector = new AereDecidedConsensus(chain, fx.blockInterface, fx.armed(), fx::generation, fx::sizeOf, r -> {}, W);
    assertThat(collector.wantsFutureHeight(QbftV1.PROPOSAL, HEAD + 1)).isTrue();
    assertThat(collector.wantsFutureHeight(QbftV1.PROPOSAL, HEAD + 2)).isFalse();
  }

  @Test
  public void aDecidedHeadFallenMoreThanTheWindowBehindComesBackOnTheLiveHeights() {
    final long cap = HEAD + 20;
    final AereDecidedConsensus collector = collector(HEAD, cap);
    for (long n = HEAD + 1; n <= cap + 3; n++) {
      final boolean expected = n <= HEAD + W || (n >= cap - 2 && n <= cap + 1);
      assertThat(collector.wantsFutureHeight(QbftV1.ROUND_CHANGE, n)).as("height %s", n).isEqualTo(expected);
    }
  }

  @Test
  public void theGateAdmissionAndDecidingSetsAreTheCollectorsOwn() {
    final AereDecidedConsensus collector = collector(HEAD, HEAD);
    // the set at the head with the set after the decided head (rows 0-2 and 1-3)
    assertThat(collector.gateAdmissionSet()).containsExactlyInAnyOrderElementsOf(fx.addresses(0, 1, 2, 3));
    assertThat(collector.gateDecidingSet(HEAD - 1)).contains(fx.addresses(1, 2, 3));
  }

  @Test
  public void throughTheRealCollectorTheControllerJudgesALiveHeightBeyondTheBufferAndDropsTheHeightsBetween() {
    // D = the head = 40, the canonical head 20 above it: the buffer ends at 51, (D, D + W] at 44, the LIVE heights are 58-61
    final long cap = HEAD + 20;
    AereDecidedHook.install(collector(HEAD, cap));
    final QbftController c = controller(fx.addresses(0, 1, 2, 3));
    final long live = arrive(c, wire(QbftV1.ROUND_CHANGE, msgs.roundChange(2, cap, 1, Optional.empty(), List.of())));
    assertThat(live).isEqualTo(2L);
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.WINDOW)).isZero();
    final long between = arrive(c, wire(QbftV1.ROUND_CHANGE, msgs.roundChange(2, cap - 5, 1, Optional.empty(), List.of())));
    assertThat(between).isZero();
    assertThat(c.aereE11RefusedCount(AereRelayGate.Reason.WINDOW)).isEqualTo(1L);
  }

  // ------------------------------------------------------------------------------------- findings 4, 7, 9 (b): the memo

  @Test
  public void aGarbageSignatureSentTwiceIsVerifiedTwiceAndNeverWritten() {
    final AereVerificationMemo memo = new AereVerificationMemo();
    final Bytes32 m = prepareMessage(H);
    final Bytes garbage = Bytes.repeat((byte) 5, 600);
    final AtomicInteger calls = new AtomicInteger();
    final AerePqFinality.SealVerifier no =
        (h, i, msg, s) -> {
          calls.incrementAndGet();
          return false;
        };
    assertThat(memo.verify(H, 0, m, garbage, no)).isFalse();
    assertThat(memo.verify(H, 0, m, garbage, no)).isFalse();
    assertThat(calls.get()).isEqualTo(2);
    assertThat(memo.size()).isZero();
  }

  @Test
  public void anHonestSignatureIsWrittenOnlyAfterItsVerificationAndThenServed() {
    final AereVerificationMemo memo = new AereVerificationMemo();
    final Bytes32 m = prepareMessage(H);
    final Bytes sig = fx.falconSeal(0, 0, m).getSignature();
    final AtomicInteger sizeDuringVerification = new AtomicInteger(-1);
    final AtomicInteger calls = new AtomicInteger();
    final AerePqFinality.SealVerifier yes =
        (h, i, msg, s) -> {
          calls.incrementAndGet();
          sizeDuringVerification.set(memo.size());
          return true;
        };
    assertThat(memo.verify(H, 0, m, sig, yes)).isTrue();
    assertThat(sizeDuringVerification.get()).isZero();
    assertThat(memo.verify(H, 0, m, sig, yes)).isTrue();
    assertThat(calls.get()).isEqualTo(1);
    assertThat(memo.hits()).isEqualTo(1L);
  }

  @Test
  public void theLockOfTheMemoIsNotHeldWhileItsVerifierRuns() throws Exception {
    final AereVerificationMemo memo = new AereVerificationMemo();
    final Bytes32 m = prepareMessage(H);
    final Bytes sig = fx.falconSeal(0, 0, m).getSignature();
    final CountDownLatch inFirst = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    final AtomicReference<Boolean> first = new AtomicReference<>();
    final AtomicReference<Boolean> second = new AtomicReference<>();
    final AtomicInteger sizeWhileFirstRuns = new AtomicInteger(-1);
    final AtomicInteger secondCalls = new AtomicInteger();
    final Thread t1 =
        new Thread(
            () ->
                first.set(
                    memo.verify(
                        H,
                        0,
                        m,
                        sig,
                        (h, i, msg, s) -> {
                          inFirst.countDown();
                          try {
                            return release.await(10, TimeUnit.SECONDS);
                          } catch (final InterruptedException e) {
                            Thread.currentThread().interrupt();
                            return false;
                          }
                        })));
    t1.start();
    try {
      assertThat(inFirst.await(10, TimeUnit.SECONDS)).isTrue();
      // a second verification of the SAME bytes while the first one's verifier runs (the BFT thread and the collector's executor)
      final Thread t2 =
          new Thread(
              () -> {
                sizeWhileFirstRuns.set(memo.size());
                second.set(
                    memo.verify(
                        H,
                        0,
                        m,
                        sig,
                        (h, i, msg, s) -> {
                          secondCalls.incrementAndGet();
                          return true;
                        }));
              });
      t2.start();
      t2.join(3000);
      assertThat(t2.isAlive()).as("the second verification waited for the lock the first one held while verifying").isFalse();
      // nothing was written before a verification said yes, and the second one verified itself (the first had written nothing)
      assertThat(sizeWhileFirstRuns.get()).isZero();
      assertThat(secondCalls.get()).isEqualTo(1);
      assertThat(second.get()).isTrue();
    } finally {
      release.countDown();
      t1.join(10_000);
    }
    assertThat(first.get()).isTrue();
    assertThat(memo.size()).isEqualTo(1);
  }

  @Test
  public void anInstallMemoAfterAnUninstallDoesNotBringBackTheVerifierInstalledBefore() {
    // the controller builder's order with H_fin unset: installFromSystemProperties (an uninstall), then installMemo
    final AtomicInteger calls = new AtomicInteger();
    AerePqFinality.install(
        AereD412Fixture.H_FIN,
        AereD412Fixture.CHAIN,
        (h, i, msg, s) -> {
          calls.incrementAndGet();
          return true;
        });
    AerePqFinality.uninstall();
    AerePqFinality.installMemo(new AereVerificationMemo());
    assertThat(AerePqFinality.authorFromSeal(preparePayload(H), H)).isEqualTo(AerePqFinality.NO_AUTHOR);
    assertThat(calls.get()).isZero();
  }

  @Test
  public void anUninstallTakesTheMemoWithIt() {
    final AereVerificationMemo before = new AereVerificationMemo();
    AerePqFinality.installMemo(before);
    AerePqFinality.uninstall();
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, this::counted);
    final long consulted = before.hits() + before.misses();
    assertThat(AerePqFinality.authorFromSeal(preparePayload(H), H)).isEqualTo(fx.address(0));
    assertThat(before.hits() + before.misses()).isEqualTo(consulted);
  }

  // ------------------------------------------------------------------------------------- helpers

  private AereDecidedConsensus.Chain chain(final long d, final long canonicalHead) {
    final AereDecidedConsensus.Chain chain = mock(AereDecidedConsensus.Chain.class);
    when(chain.active(anyLong())).thenReturn(true);
    when(chain.provable(anyLong())).thenReturn(true);
    when(chain.decided()).thenReturn(new AereDecidedHead.Decided(d, Hash.hash(Bytes.of(9))));
    when(chain.canonicalHeadNumber()).thenReturn(canonicalHead);
    when(chain.validatorsAtHead()).thenReturn(fx.addresses(0, 1, 2));
    when(chain.validatorsAfter(any())).thenReturn(Optional.of(fx.addresses(1, 2, 3)));
    when(chain.validatorsDeciding(anyLong())).thenReturn(Optional.of(fx.addresses(1, 2, 3)));
    return chain;
  }

  private AereDecidedConsensus collector(final long d, final long canonicalHead) {
    return new AereDecidedConsensus(chain(d, canonicalHead), fx.blockInterface, fx.armed(), fx::generation, fx::sizeOf, r -> {}, W);
  }

  private Bytes32 prepareMessage(final long h) {
    return new PreparePayload(new ConsensusRoundIdentifier(h, 0), AereE11Messages.block(h, 1).getHash(), Optional.empty())
        .pqSealMessage(AereD412Fixture.CHAIN)
        .orElseThrow();
  }

  /** A prepare payload of row 0, its PREPARE-1 seal valid. */
  private PreparePayload preparePayload(final long h) {
    return new PreparePayload(
        new ConsensusRoundIdentifier(h, 0),
        AereE11Messages.block(h, 1).getHash(),
        Optional.of(fx.falconSeal(0, 0, prepareMessage(h))));
  }

  private QbftController controller(final List<Address> set) {
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
    hm41 = mock(BaseQbftBlockHeightManager.class);
    hm42 = mock(BaseQbftBlockHeightManager.class);
    gossiper = mock(QbftGossiper.class);
    final QbftBlockHeader head = header(HEAD, Hash.ZERO);
    final QbftBlockHeightManagerFactory factoryOfManagers = mock(QbftBlockHeightManagerFactory.class);
    when(blockchain.getChainHeadHeader()).thenReturn(head);
    when(blockchain.getChainHeadBlockNumber()).thenAnswer(inv -> headNumber.get());
    when(factoryOfManagers.create(any())).thenReturn(hm41, hm42);
    when(hm41.getChainHeight()).thenReturn(H);
    when(hm41.getParentBlockHeader()).thenReturn(head);
    when(hm42.getChainHeight()).thenReturn(H + 1);
    when(finalState.getValidators()).thenReturn(set);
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
    try {
      c.handleMessageEvent(e);
    } catch (final RuntimeException refused) {
      // counted all the same
    }
    return verifications.get() - before;
  }

  private void startNextHeight(final QbftController c) {
    headNumber.set(H);
    c.handleNewBlockEvent(new QbftNewChainHead(header(H, Hash.hash(Bytes.of(4, 1)))));
  }

  private boolean counted(final long h, final int i, final Bytes msg, final Bytes sig) {
    verifications.incrementAndGet();
    return AerePqIdentity.v3KeyAt(h, i, "falcon-512")
        .map(k -> SealSchemes.FALCON_512.verifyRaw(k, msg.toArrayUnsafe(), sig.toArrayUnsafe()))
        .orElse(false);
  }

  private static QbftBlockHeader header(final long n, final Hash hash) {
    final QbftBlockHeader h = mock(QbftBlockHeader.class);
    when(h.getNumber()).thenReturn(n);
    when(h.getHash()).thenReturn(hash);
    return h;
  }

  private static QbftMessage wire(final int code, final Bytes data) {
    final RawMessage m = new RawMessage(code, data);
    return () -> m;
  }
}
