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
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.statemachine.FutureMessageBuffer;
import org.hyperledger.besu.consensus.qbft.core.QbftMessageFixture;
import org.hyperledger.besu.consensus.qbft.core.QbftReceivedMessageEventFixture;
import org.hyperledger.besu.consensus.qbft.core.messagedata.CommitMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;

import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import com.google.common.collect.ImmutableList;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * AERE 1(b), D-470, pasul 5 (2026-10-02): the D-227 salvage of LATE Commits in {@link QbftController} on the round-bound
 * form (project 3.1 F; the probe the step-4 review left for step 5). Above H_r - 1 the late Commit of round 0 whose digest is
 * the head's on-chain hash goes straight under (n, hash, 0); a late Commit of a round r &gt; 0 names the head's digest AT r,
 * which the controller cannot rebuild, so it is held aside (pending) under that digest and NEVER lands under round 0 (a seal
 * over M_r filed under round 0 would be a seal of another round in that round's record). Below H_r the salvage of before,
 * call by call (L1). The same five refusals as PqLateSealSalvageTest guard the new branch (non-validator, older height).
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
public class AereLateSalvageRoundTest {

  private static final long CHAIN = 220_895L;
  private static final long HEAD = 3L;
  private static final Hash HEAD_HASH = Hash.hash(Bytes.fromHexString("0xaa"));
  private static final Hash DIGEST_AT_TWO = Hash.hash(Bytes.fromHexString("0xa2"));

  @Mock private QbftBlockchain blockChain;
  @Mock private QbftFinalState qbftFinalState;
  @Mock private QbftBlockHeightManagerFactory blockHeightManagerFactory;
  @Mock private QbftBlockHeader chainHeadBlockHeader;
  @Mock private BaseQbftBlockHeightManager blockHeightManager;
  @Mock private Commit commit;
  @Mock private CommitMessageData commitMessageData;
  @Mock private MessageTracker messageTracker;
  @Mock private FutureMessageBuffer<QbftMessage> futureMessageBuffer;
  @Mock private QbftGossiper qbftGossiper;
  @Mock private QbftBlockCodec blockEncoder;

  private final Address validator = Address.fromHexString("0x1");
  private final Address nonValidator = Address.fromHexString("0x2");
  private final FalconSeal seal = new FalconSeal(4, Bytes.fromHexString("0x29aabbcc"));

  private QbftController qbftController;

  /** H_r = 4: the head at 3 = H_r - 1 is round-bound. */
  private static PqAnchorConfig withHr() {
    return new PqAnchorConfig(CHAIN, 1L, Map.of(1L, 0), OptionalInt.empty(), false)
        .withAnchorV2Block(2L)
        .withCommitRoundBlock(4L);
  }

  private static PqAnchorConfig withoutHr() {
    return new PqAnchorConfig(CHAIN, 1L, Map.of(1L, 0), OptionalInt.empty(), false).withAnchorV2Block(2L);
  }

  @BeforeEach
  public void setup() {
    PqSealCache.instance().clear();
    when(blockChain.getChainHeadHeader()).thenReturn(chainHeadBlockHeader);
    when(blockChain.getChainHeadBlockNumber()).thenReturn(HEAD);
    when(blockHeightManagerFactory.create(any())).thenReturn(blockHeightManager);
    when(qbftFinalState.getValidators()).thenReturn(ImmutableList.of(validator));
    when(chainHeadBlockHeader.getNumber()).thenReturn(HEAD);
    when(chainHeadBlockHeader.getHash()).thenReturn(HEAD_HASH);
    when(blockHeightManager.getParentBlockHeader()).thenReturn(chainHeadBlockHeader);
    when(blockHeightManager.getChainHeight()).thenReturn(HEAD + 1);
    when(qbftFinalState.isLocalNodeValidator()).thenReturn(true);
    when(messageTracker.hasSeenMessage(any(MessageData.class))).thenReturn(false);
    qbftController =
        new QbftController(
            blockChain,
            qbftFinalState,
            blockHeightManagerFactory,
            qbftGossiper,
            messageTracker,
            futureMessageBuffer,
            blockEncoder);
    qbftController.start();
  }

  @AfterEach
  public void cleanup() {
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
  }

  private void deliverCommit(final long height, final int round, final Hash digest, final Address author) {
    when(commit.getAuthor()).thenReturn(author);
    when(commit.getRoundIdentifier()).thenReturn(new ConsensusRoundIdentifier(height, round));
    when(commit.getDigest()).thenReturn(digest);
    when(commit.getFalconSeal()).thenReturn(Optional.of(seal));
    when(commitMessageData.getCode()).thenReturn(QbftV1.COMMIT);
    when(commitMessageData.decode()).thenReturn(commit);
    qbftController.handleMessageEvent(new QbftReceivedMessageEventFixture(new QbftMessageFixture(commitMessageData)));
  }

  @Test
  public void fromHrMinusOneALateCommitOfRoundZeroGoesUnderRoundZero() {
    PqAnchorProducer.useConfigForTesting(withHr());
    deliverCommit(HEAD, 0, HEAD_HASH, validator);
    assertThat(PqSealCache.instance().sealsFor(HEAD, HEAD_HASH, 0))
        .as("control: round 0 names the on-chain hash, so the salvage files it under (n, hash, 0)")
        .containsExactly(seal);
    assertThat(PqSealCache.instance().pendingCount()).isZero();
  }

  @Test
  public void fromHrMinusOneALateCommitOfRoundTwoIsHeldAsideAndNeverFiledUnderRoundZero() {
    PqAnchorProducer.useConfigForTesting(withHr());
    deliverCommit(HEAD, 2, DIGEST_AT_TWO, validator);
    assertThat(PqSealCache.instance().sealsFor(HEAD, HEAD_HASH, 0))
        .as("AERE-R1B-SALVARE: a late round-2 seal (over M_2) is never filed under round 0")
        .isEmpty();
    assertThat(PqSealCache.instance().sealsFor(HEAD, HEAD_HASH, 2))
        .as("nor under round 2 directly: its digest is the head's digest AT 2, which the controller cannot check")
        .isEmpty();
    // AERE E04 (2026-11-04; AIP-22 10.6 entry 13, the D-227 pending store): the seal of this fixture (0x29aabbcc) does not verify
    // at round 2 over the head block, and from E04 a late seal of round > 0 is verified at its round BEFORE it may take a pending
    // place (a copy relabelled with another round, or one carrying garbage seal bytes, took A's place before). Until this date this
    // line asserted that the unverified seal is held aside (1). The positive half (a seal that verifies is held aside) is not
    // proved in this class, which has no registry: NEMASURAT here, written in the E04 report.
    assertThat(PqSealCache.instance().pendingCount())
        .as("an unverifiable late seal takes no pending place")
        .isZero();
  }

  @Test
  public void fromHrMinusOneALateRoundTwoCommitNamingTheOnchainHashIsNotFiledUnderRoundZeroEither() {
    PqAnchorProducer.useConfigForTesting(withHr());
    deliverCommit(HEAD, 2, HEAD_HASH, validator);
    assertThat(PqSealCache.instance().sealsFor(HEAD, HEAD_HASH, 0))
        .as("AERE-R1B-SALVARE: round 2 claiming the round-0 digest still does not reach round 0")
        .isEmpty();
    // AERE E04 (2026-11-04, D-227 pending store): the fixture's seal does not verify at round 2, so it is not held aside either
    // (until this date: 1)
    assertThat(PqSealCache.instance().pendingCount()).isZero();
  }

  @Test
  public void fromHrMinusOneTheRefusalsOfBeforeStillHold() {
    PqAnchorProducer.useConfigForTesting(withHr());
    deliverCommit(HEAD, 2, DIGEST_AT_TWO, nonValidator);
    deliverCommit(HEAD - 1, 2, DIGEST_AT_TWO, validator);
    deliverCommit(HEAD, 0, DIGEST_AT_TWO, validator);
    assertThat(PqSealCache.instance().entryCount())
        .as("a non-validator, an older height, a round-0 commit over another digest: nothing filed")
        .isZero();
    assertThat(PqSealCache.instance().pendingCount()).as("and nothing held aside").isZero();
  }

  @Test
  public void belowHrTheSalvageIsTheOneOfBeforeTheRoundIgnored() {
    PqAnchorProducer.useConfigForTesting(withoutHr());
    deliverCommit(HEAD, 2, HEAD_HASH, validator);
    assertThat(PqSealCache.instance().sealsFor(HEAD, HEAD_HASH, 0))
        .as("L1: below H_r a late commit over the head's hash is kept, whatever its round, as before")
        .containsExactly(seal);
    assertThat(PqSealCache.instance().pendingCount()).isZero();
    PqSealCache.instance().clear();
    deliverCommit(HEAD, 2, DIGEST_AT_TWO, validator);
    assertThat(PqSealCache.instance().entryCount()).as("L1: over another digest, nothing").isZero();
    assertThat(PqSealCache.instance().pendingCount()).isZero();
  }
}
