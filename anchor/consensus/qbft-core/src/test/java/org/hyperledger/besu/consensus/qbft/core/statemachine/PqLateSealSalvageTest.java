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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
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

import java.util.List;
import java.util.Optional;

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
 * AERE D-227 (2026-08-14): a Commit that arrives AFTER its block was imported is discarded by the
 * height gate in {@link QbftController#consumeMessage}, and before this patch its Falcon seal died
 * with it. Measured on chain 2800: the block imports on the quorum-th Commit, the slowest
 * validators' Commits consistently arrive after that moment, and their seals appeared in 3% and
 * 14% of other proposers' certificates while appearing in 100% of their own.
 *
 * <p>Every claim here has its pair: the one case that salvages, and the five refusals around it.
 * The refusals are not decoration - each one guards a real path (an older seal nobody can ask for
 * again, a fork sibling's seal, a non-validator author, a seal-less commit, and the message itself
 * staying dead).
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
public class PqLateSealSalvageTest {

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

  private static final long HEAD = 3L;
  private static final Hash HEAD_HASH = Hash.hash(Bytes.fromHexString("0xaa"));
  private static final Hash OTHER_HASH = Hash.hash(Bytes.fromHexString("0xbb"));
  private final Address validator = Address.fromHexString("0x1");
  private final Address nonValidator = Address.fromHexString("0x2");
  private final FalconSeal seal = new FalconSeal(4, Bytes.fromHexString("0x29aabbcc"));

  private QbftController qbftController;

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
    // The cache is a singleton: a seal left behind would leak into unrelated tests and buy them
    // an unearned green.
    PqSealCache.instance().clear();
  }

  private void deliverCommit(
      final long height, final Hash digest, final Address author, final Optional<FalconSeal> fs) {
    when(commit.getAuthor()).thenReturn(author);
    when(commit.getRoundIdentifier()).thenReturn(new ConsensusRoundIdentifier(height, 0));
    when(commit.getDigest()).thenReturn(digest);
    when(commit.getFalconSeal()).thenReturn(fs);
    when(commitMessageData.getCode()).thenReturn(QbftV1.COMMIT);
    when(commitMessageData.decode()).thenReturn(commit);
    qbftController.handleMessageEvent(
        new QbftReceivedMessageEventFixture(new QbftMessageFixture(commitMessageData)));
  }

  private List<FalconSeal> cached() {
    return PqSealCache.instance().sealsFor(HEAD, HEAD_HASH, 0);
  }

  @Test
  public void lateCommitSealForImportedHeadIsSalvaged() {
    deliverCommit(HEAD, HEAD_HASH, validator, Optional.of(seal));
    assertThat(cached()).containsExactly(seal);
  }

  @Test
  public void salvagedMessageStillDies() {
    // The pair of the test above, on the same delivery: only the seal survives. Resurrecting the
    // message would reopen the very height gate the upstream code closed on purpose.
    deliverCommit(HEAD, HEAD_HASH, validator, Optional.of(seal));
    verify(blockHeightManager, never()).handleCommitPayload(any());
  }

  @Test
  public void sealOlderThanHeadIsNotSalvaged() {
    // The proposer of block HEAD+1 carries a certificate over HEAD. A seal for HEAD-1 can never
    // be asked for again; keeping it would only grow the cache.
    deliverCommit(HEAD - 1, HEAD_HASH, validator, Optional.of(seal));
    assertThat(cached()).isEmpty();
    assertThat(PqSealCache.instance().entryCount()).isZero();
  }

  @Test
  public void sealOverDifferentBlockAtHeadHeightIsNotSalvaged() {
    // A losing round or a fork sibling: same height, different digest. Its seal is over a block
    // hash the fleet did not import, so carrying it would fail verification anyway - refusing it
    // here keeps the cache honest instead of relying on the later check.
    deliverCommit(HEAD, OTHER_HASH, validator, Optional.of(seal));
    assertThat(cached()).isEmpty();
  }

  @Test
  public void sealFromNonValidatorIsNotSalvaged() {
    // Without this refusal any peer could write into the cache of every node it is connected to.
    deliverCommit(HEAD, HEAD_HASH, nonValidator, Optional.of(seal));
    assertThat(cached()).isEmpty();
  }

  @Test
  public void commitWithoutSealChangesNothing() {
    deliverCommit(HEAD, HEAD_HASH, validator, Optional.empty());
    assertThat(cached()).isEmpty();
    assertThat(PqSealCache.instance().entryCount()).isZero();
  }

  @Test
  public void currentHeightCommitIsUntouchedByTheSalvagePath() {
    // CONTROL: a commit for the CURRENT height (head+1) must take the normal path - handled,
    // not salvaged. If this fails, the patch moved the gate instead of adding a side-exit.
    deliverCommit(HEAD + 1, HEAD_HASH, validator, Optional.of(seal));
    verify(blockHeightManager).handleCommitPayload(commit);
    assertThat(cached()).isEmpty();
  }
}
