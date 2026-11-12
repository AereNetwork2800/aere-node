/*
 * Copyright ConsenSys AG.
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
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0008-aere-pq-aip22.patch.
 */
package org.hyperledger.besu.ethereum.eth.sync.state;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockDataGenerator;
import org.hyperledger.besu.ethereum.core.BlockDataGenerator.BlockOptions;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;
import org.hyperledger.besu.ethereum.core.Synchronizer;
import org.hyperledger.besu.ethereum.core.Synchronizer.InSyncListener;
import org.hyperledger.besu.ethereum.core.TransactionReceipt;
import org.hyperledger.besu.ethereum.eth.manager.ChainHeadEstimate;
import org.hyperledger.besu.ethereum.eth.manager.ChainState;
import org.hyperledger.besu.ethereum.eth.manager.EthPeer;
import org.hyperledger.besu.ethereum.eth.manager.EthPeers;
import org.hyperledger.besu.ethereum.eth.manager.EthProtocolManager;
import org.hyperledger.besu.ethereum.eth.manager.EthProtocolManagerTestBuilder;
import org.hyperledger.besu.ethereum.eth.manager.EthProtocolManagerTestUtil;
import org.hyperledger.besu.ethereum.eth.manager.RespondingEthPeer;
import org.hyperledger.besu.ethereum.eth.sync.common.checkpoint.Checkpoint;
import org.hyperledger.besu.ethereum.eth.sync.common.checkpoint.ImmutableCheckpoint;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.messages.DisconnectMessage.DisconnectReason;
import org.hyperledger.besu.ethereum.worldstate.WorldStateArchive;
import org.hyperledger.besu.plugin.data.SyncStatus;
import org.hyperledger.besu.plugin.services.BesuEvents.InitialSyncCompletionListener;
import org.hyperledger.besu.plugin.services.BesuEvents.SyncStatusListener;
import org.hyperledger.besu.plugin.services.BesuEvents.TTDReachedListener;

import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
public class SyncStateTest {

  private static final Difficulty standardDifficultyPerBlock = Difficulty.ONE;
  private static final long OUR_CHAIN_HEAD_NUMBER = 3;
  private static final Difficulty OUR_CHAIN_DIFFICULTY =
      standardDifficultyPerBlock.multiply(OUR_CHAIN_HEAD_NUMBER);
  private static final long TARGET_CHAIN_DELTA = 20;
  private static final long TARGET_CHAIN_HEIGHT = OUR_CHAIN_HEAD_NUMBER + TARGET_CHAIN_DELTA;
  private static final Difficulty TARGET_DIFFICULTY =
      standardDifficultyPerBlock.multiply(TARGET_CHAIN_HEIGHT);

  private final InSyncListener inSyncListener = mock(InSyncListener.class);
  private final InSyncListener inSyncListenerExact = mock(InSyncListener.class);
  private final SyncStatusListener syncStatusListener = mock(SyncStatusListener.class);

  private final BlockDataGenerator gen = new BlockDataGenerator(1);
  private final Block genesisBlock =
      gen.genesisBlock(new BlockOptions().setDifficulty(Difficulty.ZERO));
  private final MutableBlockchain blockchain =
      InMemoryKeyValueStorageProvider.createInMemoryBlockchain(genesisBlock);

  @Captor ArgumentCaptor<Optional<SyncStatus>> syncStatusCaptor;

  private EthProtocolManager ethProtocolManager;
  private EthPeers ethPeers;
  private RespondingEthPeer syncTargetPeer;
  private RespondingEthPeer otherPeer;
  private SyncState syncState;

  @BeforeEach
  public void setUp() {
    ethProtocolManager =
        EthProtocolManagerTestBuilder.builder()
            .setBlockchain(blockchain)
            .setWorldStateArchive(mock(WorldStateArchive.class))
            .build();
    ethPeers = spy(ethProtocolManager.ethContext().getEthPeers());
    syncTargetPeer = createPeer(TARGET_CHAIN_HEIGHT);
    otherPeer = createPeer(0);

    advanceLocalChain(OUR_CHAIN_HEAD_NUMBER);

    syncState = new SyncState(blockchain, ethPeers);
    syncState.subscribeInSync(inSyncListener);
    syncState.subscribeInSync(inSyncListenerExact, 0);
    syncState.subscribeSyncStatus(syncStatusListener);
  }

  @Test
  public void isInSync_noPeers() {
    otherPeer.disconnect(DisconnectReason.REQUESTED);
    syncTargetPeer.disconnect(DisconnectReason.REQUESTED);
    syncState.clearSyncTarget();
    assertThat(syncState.isInSync()).isTrue();
  }

  @Test
  public void isInSync_singlePeerWithWorseChainBetterHeight() {
    updateChainState(
        otherPeer.getEthPeer(), TARGET_CHAIN_HEIGHT, OUR_CHAIN_DIFFICULTY.subtract(1L));
    final EthPeer peer = mockWorseChain(otherPeer.getEthPeer());
    doReturn(Optional.of(peer)).when(ethPeers).bestPeerWithHeightEstimate();

    assertThat(syncState.syncTarget()).isEmpty(); // Sanity check
    assertThat(syncState.isInSync()).isTrue();
    assertThat(syncState.isInSync(0)).isTrue();
  }

  @Test
  public void isInSync_singlePeerWithWorseChainWorseHeight() {
    updateChainState(
        otherPeer.getEthPeer(), OUR_CHAIN_HEAD_NUMBER - 1L, OUR_CHAIN_DIFFICULTY.subtract(1L));
    final EthPeer peer = mockWorseChain(otherPeer.getEthPeer());
    doReturn(Optional.of(peer)).when(ethPeers).bestPeerWithHeightEstimate();

    assertThat(syncState.syncTarget()).isEmpty(); // Sanity check
    assertThat(syncState.isInSync()).isTrue();
    assertThat(syncState.isInSync(0)).isTrue();
  }

  @Test
  public void isInSync_singlePeerWithBetterChainWorseHeight() {
    updateChainState(otherPeer.getEthPeer(), OUR_CHAIN_HEAD_NUMBER - 1L, TARGET_DIFFICULTY);
    final EthPeer peer = mockBetterChain(otherPeer.getEthPeer());
    doReturn(Optional.of(peer)).when(ethPeers).bestPeerWithHeightEstimate();

    assertThat(syncState.syncTarget()).isEmpty(); // Sanity check
    assertThat(syncState.isInSync()).isTrue();
    assertThat(syncState.isInSync(0)).isTrue();
  }

  @Test
  public void isInSync_singlePeerWithBetterChainBetterHeight() {
    updateChainState(otherPeer.getEthPeer(), TARGET_CHAIN_HEIGHT, TARGET_DIFFICULTY);
    final EthPeer peer = mockBetterChain(otherPeer.getEthPeer());
    doReturn(Optional.of(peer)).when(ethPeers).bestPeerWithHeightEstimate();

    assertThat(syncState.syncTarget()).isEmpty(); // Sanity check
    assertThat(syncState.isInSync()).isFalse();
    assertThat(syncState.isInSync(TARGET_CHAIN_DELTA - 1)).isFalse();
    assertThat(syncState.isInSync(TARGET_CHAIN_DELTA)).isTrue();
    assertThat(syncState.isInSync(TARGET_CHAIN_DELTA + 1)).isTrue();
  }

  @Test
  public void isInSync_syncTargetWithBetterHeight() {
    otherPeer.disconnect(DisconnectReason.REQUESTED);
    setupOutOfSyncState();

    assertThat(syncState.syncTarget()).isPresent(); // Sanity check
    assertThat(syncState.isInSync()).isFalse();
    assertThat(syncState.isInSync(TARGET_CHAIN_DELTA - 1)).isFalse();
    assertThat(syncState.isInSync(TARGET_CHAIN_DELTA)).isTrue();
    assertThat(syncState.isInSync(TARGET_CHAIN_DELTA + 1)).isTrue();
  }

  @Test
  public void isInSync_syncTargetWithWorseHeight() {
    otherPeer.disconnect(DisconnectReason.REQUESTED);
    final long heightDifference = 20L;
    advanceLocalChain(TARGET_CHAIN_HEIGHT + heightDifference);
    setupOutOfSyncState();

    assertThat(syncState.syncTarget()).isPresent(); // Sanity check
    assertThat(syncState.isInSync()).isTrue();
    assertThat(syncState.isInSync(0)).isTrue();
  }

  @Test
  public void isInSync_outOfSyncWithTargetAndOutOfSyncWithBestPeer() {
    setupOutOfSyncState();
    updateChainState(otherPeer.getEthPeer(), TARGET_CHAIN_HEIGHT, TARGET_DIFFICULTY);
    doReturn(Optional.of(otherPeer.getEthPeer())).when(ethPeers).bestPeerWithHeightEstimate();

    assertThat(syncState.isInSync()).isFalse();
    assertThat(syncState.isInSync(0)).isFalse();
    assertThat(syncState.isInSync(TARGET_CHAIN_DELTA - 1)).isFalse();
    assertThat(syncState.isInSync(TARGET_CHAIN_DELTA)).isTrue();
    assertThat(syncState.isInSync(TARGET_CHAIN_DELTA + 1)).isTrue();
  }

  @Test
  public void isInSync_inSyncWithTargetOutOfSyncWithBestPeer() {
    setupOutOfSyncState();
    advanceLocalChain(TARGET_CHAIN_HEIGHT);
    final long heightDifference = 20L;
    updateChainState(
        otherPeer.getEthPeer(),
        TARGET_CHAIN_HEIGHT + heightDifference,
        TARGET_DIFFICULTY.add(heightDifference));
    doReturn(Optional.of(otherPeer.getEthPeer())).when(ethPeers).bestPeerWithHeightEstimate();

    assertThat(syncState.isInSync()).isFalse();
    assertThat(syncState.isInSync(0)).isFalse();
    assertThat(syncState.isInSync(heightDifference - 1)).isFalse();
    assertThat(syncState.isInSync(heightDifference)).isTrue();
    assertThat(syncState.isInSync(heightDifference + 1)).isTrue();
  }

  @Test
  public void isInSync_inSyncWithTargetInSyncWithBestPeer() {
    setupOutOfSyncState();
    advanceLocalChain(TARGET_CHAIN_HEIGHT);
    updateChainState(otherPeer.getEthPeer(), TARGET_CHAIN_HEIGHT, TARGET_DIFFICULTY);
    doReturn(Optional.of(otherPeer.getEthPeer())).when(ethPeers).bestPeerWithHeightEstimate();

    assertThat(syncState.isInSync()).isTrue();
    assertThat(syncState.isInSync(0)).isTrue();
  }

  @Test
  public void shouldSwitchToInSyncWhenNoBetterPeersAreAvailable() {
    setupOutOfSyncState();

    otherPeer.disconnect(DisconnectReason.REQUESTED);
    syncTargetPeer.disconnect(DisconnectReason.REQUESTED);
    syncState.clearSyncTarget();

    verify(inSyncListener).onInSyncStatusChange(true);
    verify(inSyncListenerExact).onInSyncStatusChange(true);
    verifyNoMoreInteractions(inSyncListener);
    verifyNoMoreInteractions(inSyncListenerExact);
  }

  @Test
  public void shouldBecomeInSyncWhenOurBlockchainCatchesUp() {
    setupOutOfSyncState();

    // Update to just within the default sync threshold
    advanceLocalChain(TARGET_CHAIN_HEIGHT - Synchronizer.DEFAULT_IN_SYNC_TOLERANCE);
    // We should register as in-sync with default tolerance, out-of-sync with exact tolerance
    assertThat(syncState.isInSync()).isTrue();
    assertThat(syncState.isInSync(0)).isFalse();
    verify(inSyncListener).onInSyncStatusChange(true);
    verify(inSyncListenerExact, never()).onInSyncStatusChange(true);

    // Advance one more block
    advanceLocalChain(TARGET_CHAIN_HEIGHT - Synchronizer.DEFAULT_IN_SYNC_TOLERANCE + 1);
    // We should register as in-sync with default tolerance, out-of-sync with exact tolerance
    assertThat(syncState.isInSync()).isTrue();
    assertThat(syncState.isInSync(0)).isFalse();
    verifyNoMoreInteractions(inSyncListener);
    verify(inSyncListenerExact, never()).onInSyncStatusChange(true);

    // Catch all the way up
    advanceLocalChain(TARGET_CHAIN_HEIGHT);
    // We should register as in-sync
    assertThat(syncState.isInSync()).isTrue();
    assertThat(syncState.isInSync(0)).isTrue();
    verifyNoMoreInteractions(inSyncListener);
    verify(inSyncListenerExact).onInSyncStatusChange(true);
  }

  @Test
  public void addInSyncListener_whileOutOfSync() {
    setupOutOfSyncState();

    // Add listener
    InSyncListener newListener = mock(InSyncListener.class);
    syncState.subscribeInSync(newListener);
    verify(newListener, never()).onInSyncStatusChange(false);
    verify(newListener, never()).onInSyncStatusChange(true);

    // Catch all the way up
    advanceLocalChain(TARGET_CHAIN_HEIGHT);

    // Fall out of sync
    updateChainState(
        syncTargetPeer.getEthPeer(),
        TARGET_CHAIN_HEIGHT + Synchronizer.DEFAULT_IN_SYNC_TOLERANCE + 1L,
        TARGET_DIFFICULTY.add(10L));

    final ArgumentCaptor<Boolean> inSyncEventCaptor = ArgumentCaptor.forClass(Boolean.class);
    verify(newListener, times(3)).onInSyncStatusChange(inSyncEventCaptor.capture());

    final List<Boolean> syncChanges = inSyncEventCaptor.getAllValues();
    assertThat(syncChanges.get(0)).isEqualTo(false);
    assertThat(syncChanges.get(1)).isEqualTo(true);
    assertThat(syncChanges.get(2)).isEqualTo(false);
  }

  @Test
  public void addInSyncListener_whileInSync() {
    setupOutOfSyncState();
    // Catch all the way up
    advanceLocalChain(TARGET_CHAIN_HEIGHT);

    // Add listener
    InSyncListener newListener = mock(InSyncListener.class);
    syncState.subscribeInSync(newListener);
    verify(newListener, never()).onInSyncStatusChange(false);
    verify(newListener, never()).onInSyncStatusChange(true);
    // Fall out of sync
    updateChainState(
        syncTargetPeer.getEthPeer(),
        TARGET_CHAIN_HEIGHT + Synchronizer.DEFAULT_IN_SYNC_TOLERANCE + 1L,
        TARGET_DIFFICULTY.add(10L));
    verify(newListener).onInSyncStatusChange(false);
    verify(newListener, never()).onInSyncStatusChange(true);

    // Catch up
    advanceLocalChain(TARGET_CHAIN_HEIGHT + 1L);
    verify(newListener).onInSyncStatusChange(false);
    verify(newListener).onInSyncStatusChange(true);
  }

  @Test
  public void removeInSyncListener_doesntReceiveSubsequentEvents() {
    final long syncTolerance = Synchronizer.DEFAULT_IN_SYNC_TOLERANCE + 1L;
    setupOutOfSyncState();

    // Add listener
    InSyncListener newListener = mock(InSyncListener.class);
    final long subscriberId = syncState.subscribeInSync(newListener, syncTolerance);
    verify(newListener, never()).onInSyncStatusChange(anyBoolean());

    // Remove listener
    syncState.unsubscribeInSync(subscriberId);

    // Catch all the way up
    advanceLocalChain(TARGET_CHAIN_HEIGHT);

    // We should not register the in-sync event
    verify(newListener, never()).onInSyncStatusChange(anyBoolean());

    // Fall out of sync
    updateChainState(
        syncTargetPeer.getEthPeer(),
        TARGET_CHAIN_HEIGHT + syncTolerance + 1L,
        TARGET_DIFFICULTY.add(10L));

    // We should not register the sync event
    verify(newListener, never()).onInSyncStatusChange(anyBoolean());

    // Other listeners should keep running
    verify(inSyncListenerExact, times(2)).onInSyncStatusChange(false);
    verify(inSyncListenerExact).onInSyncStatusChange(true);
  }

  @Test
  public void removeInSyncListener_addAdditionalListenerBeforeRemoving() {
    final long syncTolerance = Synchronizer.DEFAULT_IN_SYNC_TOLERANCE + 1L;
    setupOutOfSyncState();

    // Add listener
    InSyncListener listenerToRemove = mock(InSyncListener.class);
    InSyncListener otherListener = mock(InSyncListener.class);
    final long subscriberId = syncState.subscribeInSync(listenerToRemove, syncTolerance);
    syncState.subscribeInSync(otherListener, syncTolerance);

    // Remove listener
    syncState.unsubscribeInSync(subscriberId);

    // Catch all the way up
    advanceLocalChain(TARGET_CHAIN_HEIGHT);

    // We should not register the in-sync event
    verify(listenerToRemove, never()).onInSyncStatusChange(anyBoolean());

    // Fall out of sync
    updateChainState(
        syncTargetPeer.getEthPeer(),
        TARGET_CHAIN_HEIGHT + syncTolerance + 1L,
        TARGET_DIFFICULTY.add(10L));

    // We should not register the in-sync event
    verify(listenerToRemove, never()).onInSyncStatusChange(anyBoolean());

    final ArgumentCaptor<Boolean> inSyncEventCaptor = ArgumentCaptor.forClass(Boolean.class);
    verify(otherListener, times(3)).onInSyncStatusChange(inSyncEventCaptor.capture());

    final List<Boolean> syncChanges = inSyncEventCaptor.getAllValues();
    assertThat(syncChanges.get(0)).isEqualTo(false);
    assertThat(syncChanges.get(1)).isEqualTo(true);
    assertThat(syncChanges.get(2)).isEqualTo(false);

    // Other listeners should keep running
    verify(inSyncListenerExact).onInSyncStatusChange(true);
    verify(inSyncListenerExact, times(2)).onInSyncStatusChange(false);
  }

  @Test
  public void removeInSyncListener_addAdditionalListenerAfterRemoving() {
    final long syncTolerance = Synchronizer.DEFAULT_IN_SYNC_TOLERANCE + 1L;
    setupOutOfSyncState();

    // Add listener
    InSyncListener listenerToRemove = mock(InSyncListener.class);
    InSyncListener otherListener = mock(InSyncListener.class);
    final long subscriberId = syncState.subscribeInSync(listenerToRemove, syncTolerance);

    // Remove listener
    syncState.unsubscribeInSync(subscriberId);

    // Add new listener
    syncState.subscribeInSync(otherListener, syncTolerance);

    // Catch all the way up
    advanceLocalChain(TARGET_CHAIN_HEIGHT);

    // We should not register the sync event
    verify(listenerToRemove, never()).onInSyncStatusChange(anyBoolean());

    // Fall out of sync
    updateChainState(
        syncTargetPeer.getEthPeer(),
        TARGET_CHAIN_HEIGHT + syncTolerance + 1L,
        TARGET_DIFFICULTY.add(10L));

    // We should not register the sync event
    verify(listenerToRemove, never()).onInSyncStatusChange(anyBoolean());

    final ArgumentCaptor<Boolean> inSyncEventCaptor = ArgumentCaptor.forClass(Boolean.class);
    verify(otherListener, times(3)).onInSyncStatusChange(inSyncEventCaptor.capture());

    final List<Boolean> syncChanges = inSyncEventCaptor.getAllValues();
    assertThat(syncChanges.get(0)).isEqualTo(false);
    assertThat(syncChanges.get(1)).isEqualTo(true);
    assertThat(syncChanges.get(2)).isEqualTo(false);

    // Other listeners should keep running
    verify(inSyncListenerExact, times(2)).onInSyncStatusChange(false);
    verify(inSyncListenerExact).onInSyncStatusChange(true);
  }

  @Test
  public void syncStatusListener_receivesEventWhenSyncTargetSet() {
    syncState.setSyncTarget(syncTargetPeer.getEthPeer(), blockchain.getBlockHeader(3L).get());

    verify(syncStatusListener).onSyncStatusChanged(syncStatusCaptor.capture());

    assertThat(syncStatusCaptor.getAllValues()).hasSize(1);
    final Optional<SyncStatus> syncStatus = syncStatusCaptor.getValue();

    assertThat(syncStatus).isPresent();
    assertThat(syncStatus.get().getStartingBlock()).isEqualTo(3L);
    assertThat(syncStatus.get().getCurrentBlock()).isEqualTo(OUR_CHAIN_HEAD_NUMBER);
    assertThat(syncStatus.get().getHighestBlock()).isEqualTo(TARGET_CHAIN_HEIGHT);
  }

  @Test
  public void syncStatusListener_receivesEventWhenSyncTargetCleared() {
    syncState.setSyncTarget(syncTargetPeer.getEthPeer(), blockchain.getBlockHeader(3L).get());
    syncState.clearSyncTarget();

    verify(syncStatusListener, times(2)).onSyncStatusChanged(syncStatusCaptor.capture());

    List<Optional<SyncStatus>> events = syncStatusCaptor.getAllValues();
    assertThat(events).hasSize(2);

    // Check first value
    final Optional<SyncStatus> syncingEvent = events.get(0);
    assertThat(syncingEvent).isPresent();
    assertThat(syncingEvent.get().getStartingBlock()).isEqualTo(3L);
    assertThat(syncingEvent.get().getCurrentBlock()).isEqualTo(OUR_CHAIN_HEAD_NUMBER);
    assertThat(syncingEvent.get().getHighestBlock()).isEqualTo(TARGET_CHAIN_HEIGHT);

    // Check second value
    final Optional<SyncStatus> clearedEvent = events.get(1);
    assertThat(clearedEvent).isEmpty();
  }

  @Test
  public void syncStatusListener_ignoreNoopChangesToSyncTarget() {
    syncState.clearSyncTarget();
    syncState.setSyncTarget(syncTargetPeer.getEthPeer(), blockchain.getBlockHeader(3L).get());
    syncState.setSyncTarget(syncTargetPeer.getEthPeer(), blockchain.getBlockHeader(3L).get());
    syncState.clearSyncTarget();
    syncState.clearSyncTarget();

    verify(syncStatusListener, times(2)).onSyncStatusChanged(syncStatusCaptor.capture());

    List<Optional<SyncStatus>> events = syncStatusCaptor.getAllValues();
    assertThat(events).hasSize(2);

    // Check first value
    final Optional<SyncStatus> syncingEvent = events.get(0);
    assertThat(syncingEvent).isPresent();
    assertThat(syncingEvent.get().getStartingBlock()).isEqualTo(3L);
    assertThat(syncingEvent.get().getCurrentBlock()).isEqualTo(OUR_CHAIN_HEAD_NUMBER);
    assertThat(syncingEvent.get().getHighestBlock()).isEqualTo(TARGET_CHAIN_HEIGHT);

    // Check second value
    final Optional<SyncStatus> clearedEvent = events.get(1);
    assertThat(clearedEvent).isEmpty();
  }

  private RespondingEthPeer createPeer(final long blockHeight) {
    return EthProtocolManagerTestUtil.createPeer(ethProtocolManager, blockHeight);
  }

  private EthPeer mockWorseChain(final EthPeer peer) {
    return mockChainIsBetterThan(peer, false);
  }

  private EthPeer mockBetterChain(final EthPeer peer) {
    return mockChainIsBetterThan(peer, true);
  }

  private EthPeer mockChainIsBetterThan(final EthPeer peer, final boolean isBetter) {
    final ChainState chainState = spy(peer.chainState());
    final ChainHeadEstimate chainStateSnapshot = spy(peer.chainStateSnapshot());
    lenient().doReturn(isBetter).when(chainState).chainIsBetterThan(any());
    lenient().doReturn(isBetter).when(chainStateSnapshot).chainIsBetterThan(any());
    final EthPeer mockedPeer = spy(peer);
    lenient().doReturn(chainStateSnapshot).when(chainState).getSnapshot();
    lenient().doReturn(chainStateSnapshot).when(mockedPeer).chainStateSnapshot();
    lenient().doReturn(chainState).when(mockedPeer).chainState();
    return mockedPeer;
  }

  private void setupOutOfSyncState() {
    syncState.setSyncTarget(syncTargetPeer.getEthPeer(), blockchain.getGenesisBlock().getHeader());
    verify(inSyncListener).onInSyncStatusChange(false);
    verify(inSyncListenerExact).onInSyncStatusChange(false);
  }

  @Test
  public void inSyncCheckDrivenByABlockImportDoesNotTakeTheSyncStateMonitor() {
    // AERE D-426: upstream hyperledger/besu#11041, ported (unnamed lambda parameter spelled out for Java 21)
    final List<Boolean> heldMonitorDuringCallback = new ArrayList<>();
    syncState.subscribeInSync(
        ignored -> heldMonitorDuringCallback.add(Thread.holdsLock(syncState)),
        Synchronizer.DEFAULT_IN_SYNC_TOLERANCE);

    // Fires the block-added observer and therefore calls checkInSync() on this thread.
    advanceLocalChain(blockchain.getChainHeadBlockNumber() + 1);

    assertThat(heldMonitorDuringCallback)
        .withFailMessage("a block import called checkInSync() while holding the sync state monitor")
        .isNotEmpty()
        .containsOnly(false);
  }

  /**
   * AERE D-426: the chain that froze validator 2 of testnet 28001 for 3 h 18 min on 2026-09-28. The chain downloader
   * sets a sync target (replaceSyncTarget holds this monitor) and publishes the sync status; the BFT mining
   * coordinator's listener stops the coordinator and waits for the BFT thread, which is importing a block, and the
   * block-added observer calls checkInSync(). With checkInSync() on the monitor the import cannot finish while the
   * listener waits, so each side waits for the other.
   */
  @Test
  public void syncStatusListenerWaitingOnABlockImportDoesNotDeadlockTheImport() throws Exception {
    final CountDownLatch inCallback = new CountDownLatch(1);
    final CountDownLatch blockAppended = new CountDownLatch(1);
    final AtomicBoolean importFinishedWhileListenerWaited = new AtomicBoolean();
    final AtomicReference<Throwable> importFailure = new AtomicReference<>();
    syncState.subscribeSyncStatus(
        ignored -> {
          if (inCallback.getCount() == 0) {
            return;
          }
          inCallback.countDown();
          try {
            // stands for BftMiningCoordinator.stop() -> BftProcessor.awaitStop()
            importFinishedWhileListenerWaited.set(blockAppended.await(5, TimeUnit.SECONDS));
          } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
          }
        });

    final long headBefore = blockchain.getChainHeadBlockNumber();
    final Thread importer =
        new Thread(
            () -> {
              try {
                if (!inCallback.await(5, TimeUnit.SECONDS)) {
                  return;
                }
                // stands for QbftRound.importSealedBlock on the BFT thread
                advanceLocalChain(headBefore + 1);
                blockAppended.countDown();
              } catch (final Throwable t) {
                importFailure.set(t);
              }
            },
            "aere-d426-importer");
    importer.start();

    // publishes on this thread, as PipelineChainDownloader.startDownloadForSyncTarget does
    syncState.setSyncTarget(syncTargetPeer.getEthPeer(), blockchain.getGenesisBlock().getHeader());
    importer.join(TimeUnit.SECONDS.toMillis(30));

    assertThat(importer.isAlive()).withFailMessage("the importer thread never finished").isFalse();
    assertThat(importFailure.get()).withFailMessage("the import itself failed: %s", importFailure.get()).isNull();
    assertThat(inCallback.getCount()).withFailMessage("the sync status was never published").isZero();
    assertThat(blockchain.getChainHeadBlockNumber()).isEqualTo(headBefore + 1);
    assertThat(importFinishedWhileListenerWaited)
        .withFailMessage(
            "a block import could not finish while a sync-status listener waited for it: "
                + "checkInSync() is taking the monitor that replaceSyncTarget() holds (D-426)")
        .isTrue();
  }

  /**
   * AERE D-604: no SyncState lock (its monitor, inSyncLock, an InSyncTracker monitor) may be held
   * while an in-sync or a sync-status listener runs, on any of the paths that notify them: a new
   * sync target, a block import, a cleared target. A listener that takes another lock while one of
   * them is held closes a cycle with any thread that holds that lock and then calls checkInSync().
   */
  @Test
  public void syncStateListenersRunWithNoSyncStateLockHeld() {
    final Object inSyncLock = readField(syncState, "inSyncLock");
    final Map<?, ?> trackers = (Map<?, ?>) readField(syncState, "inSyncTrackers");
    final AtomicReference<String> path = new AtomicReference<>("none");
    final List<String> inSyncCalls = new CopyOnWriteArrayList<>();
    final List<String> syncStatusCalls = new CopyOnWriteArrayList<>();
    final List<String> held = new CopyOnWriteArrayList<>();
    syncState.subscribeInSync(
        ignored -> {
          inSyncCalls.add(path.get());
          held.addAll(syncStateLocksHeld("in-sync listener on " + path.get(), inSyncLock, trackers));
        });
    syncState.subscribeSyncStatus(
        ignored -> {
          syncStatusCalls.add(path.get());
          held.addAll(
              syncStateLocksHeld("sync-status listener on " + path.get(), inSyncLock, trackers));
        });

    path.set("a new sync target");
    syncState.setSyncTarget(syncTargetPeer.getEthPeer(), blockchain.getGenesisBlock().getHeader());
    path.set("a block import");
    advanceLocalChain(TARGET_CHAIN_HEIGHT);
    path.set("a cleared target");
    syncState.clearSyncTarget();

    // control of the method: every path was taken, so an empty list below is a measurement
    assertThat(inSyncCalls).contains("a new sync target", "a block import");
    assertThat(syncStatusCalls).contains("a new sync target", "a cleared target");
    assertThat(held)
        .withFailMessage("D-604: a sync state listener ran holding a SyncState lock: %s", held)
        .isEmpty();
  }

  /**
   * AERE D-604: the cycle left by D-426, measured on 2026-11-04. A sync target is set (thread A,
   * as PipelineChainDownloader does) and an in-sync listener takes the blockchain lock, as the
   * transaction pool's listener does (TransactionPool.setEnabled -> getChainHeadBlockHeader ->
   * getBlockHeaderSafe); meanwhile a block import (thread B) holds the blockchain lock and its
   * block-added observer calls checkInSync(). With the listener called under inSyncLock, each
   * thread waits for the other for good.
   */
  @Test
  public void inSyncListenerTakingTheChainLockDoesNotDeadlockABlockImport() throws Exception {
    final CountDownLatch listenerEntered = new CountDownLatch(1);
    final CountDownLatch importerHoldsChainLock = new CountDownLatch(1);
    final CountDownLatch listenerGotChainLock = new CountDownLatch(1);
    final AtomicReference<Throwable> failure = new AtomicReference<>();
    syncState.subscribeInSync(
        ignored -> {
          if (listenerEntered.getCount() == 0) {
            return;
          }
          listenerEntered.countDown();
          try {
            if (!importerHoldsChainLock.await(10, TimeUnit.SECONDS)) {
              failure.compareAndSet(null, new IllegalStateException("the importer never ran"));
              return;
            }
            // stands for TransactionPool.setEnabled -> getChainHeadBlockHeader -> getBlockHeaderSafe
            if (blockchain.getBlockHeaderSafe(blockchain.getChainHeadHash()).isPresent()) {
              listenerGotChainLock.countDown();
            }
          } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
          }
        });
    final long headBefore = blockchain.getChainHeadBlockNumber();
    final Thread syncTargetThread =
        new Thread(
            () -> {
              try {
                syncState.setSyncTarget(
                    syncTargetPeer.getEthPeer(), blockchain.getGenesisBlock().getHeader());
              } catch (final Throwable t) {
                failure.compareAndSet(null, t);
              }
            },
            "aere-d604-sync-target");
    final Thread importer =
        new Thread(
            () -> {
              try {
                if (!listenerEntered.await(10, TimeUnit.SECONDS)) {
                  failure.compareAndSet(
                      null, new IllegalStateException("the in-sync listener was never called"));
                  return;
                }
                // stands for DefaultBlockchain.appendBlock on an import thread: the chain lock is
                // held while the block-added observers run
                synchronized (blockchain) {
                  importerHoldsChainLock.countDown();
                  advanceLocalChain(headBefore + 1);
                }
              } catch (final Throwable t) {
                failure.compareAndSet(null, t);
              }
            },
            "aere-d604-importer");
    syncTargetThread.setDaemon(true);
    importer.setDaemon(true);
    importer.start();
    syncTargetThread.start();
    importer.join(TimeUnit.SECONDS.toMillis(20));
    syncTargetThread.join(TimeUnit.SECONDS.toMillis(5));

    final long[] deadlocked = ManagementFactory.getThreadMXBean().findMonitorDeadlockedThreads();
    final List<String> ours =
        deadlocked == null
            ? List.of()
            : Arrays.stream(ManagementFactory.getThreadMXBean().getThreadInfo(deadlocked))
                .filter(Objects::nonNull)
                .map(ThreadInfo::getThreadName)
                .filter(name -> name.startsWith("aere-d604-"))
                .toList();
    assertThat(ours)
        .withFailMessage(
            "D-604: deadlock between a block import and an in-sync listener that takes the chain"
                + " lock: %s",
            ours)
        .isEmpty();
    assertThat(importer.isAlive()).withFailMessage("the importer never finished").isFalse();
    assertThat(syncTargetThread.isAlive())
        .withFailMessage("setSyncTarget never returned")
        .isFalse();
    assertThat(failure.get()).withFailMessage("failure: %s", failure.get()).isNull();
    assertThat(listenerGotChainLock.getCount())
        .withFailMessage("the listener never got the chain lock")
        .isZero();
    assertThat(blockchain.getChainHeadBlockNumber()).isEqualTo(headBefore + 1);
  }

  /**
   * AERE D-604: a change decided while a listener is still running is queued and delivered after
   * it, in order, by the thread that is delivering; the thread that decided the change does not
   * wait for the running listener, and no change is lost (the listener ends on the current state).
   */
  @Test
  public void aChangeDecidedWhileAListenerRunsIsDeliveredAfterItInOrder() throws Exception {
    final List<Boolean> seen = new CopyOnWriteArrayList<>();
    final List<String> deliveredOn = new CopyOnWriteArrayList<>();
    final CountDownLatch firstCall = new CountDownLatch(1);
    final CountDownLatch catchUpDone = new CountDownLatch(1);
    final AtomicBoolean catchUpFinishedWhileListenerRan = new AtomicBoolean();
    final AtomicReference<Throwable> failure = new AtomicReference<>();
    syncState.subscribeInSync(
        inSync -> {
          seen.add(inSync);
          deliveredOn.add(Thread.currentThread().getName());
          if (firstCall.getCount() == 0) {
            return;
          }
          firstCall.countDown();
          try {
            catchUpFinishedWhileListenerRan.set(catchUpDone.await(5, TimeUnit.SECONDS));
          } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
          }
        });
    final Thread importer =
        new Thread(
            () -> {
              try {
                if (!firstCall.await(10, TimeUnit.SECONDS)) {
                  failure.compareAndSet(
                      null, new IllegalStateException("the in-sync listener was never called"));
                  return;
                }
                // brings the node in sync while the listener still runs for the earlier change
                advanceLocalChain(TARGET_CHAIN_HEIGHT);
                catchUpDone.countDown();
              } catch (final Throwable t) {
                failure.compareAndSet(null, t);
              }
            },
            "aere-d604-catch-up");
    importer.setDaemon(true);
    importer.start();

    syncState.setSyncTarget(syncTargetPeer.getEthPeer(), blockchain.getGenesisBlock().getHeader());
    importer.join(TimeUnit.SECONDS.toMillis(30));

    assertThat(importer.isAlive()).withFailMessage("the import never finished").isFalse();
    assertThat(failure.get()).withFailMessage("failure: %s", failure.get()).isNull();
    assertThat(catchUpFinishedWhileListenerRan)
        .withFailMessage(
            "D-604: the import that brought the node in sync waited for an in-sync listener that"
                + " was still running")
        .isTrue();
    assertThat(seen).withFailMessage("the listener saw %s", seen).containsExactly(false, true);
    assertThat(syncState.isInSync()).isTrue();
    assertThat(deliveredOn)
        .withFailMessage("delivered on %s", deliveredOn)
        .containsOnly(Thread.currentThread().getName());
  }

  private List<String> syncStateLocksHeld(
      final String where, final Object inSyncLock, final Map<?, ?> trackers) {
    final List<String> held = new ArrayList<>();
    if (Thread.holdsLock(syncState)) {
      held.add(where + ": the SyncState monitor");
    }
    if (Thread.holdsLock(inSyncLock)) {
      held.add(where + ": inSyncLock");
    }
    for (final Object tracker : trackers.values()) {
      if (Thread.holdsLock(tracker)) {
        held.add(where + ": an InSyncTracker monitor");
      }
    }
    return held;
  }

  private static Object readField(final Object owner, final String name) {
    try {
      final Field field = owner.getClass().getDeclaredField(name);
      field.setAccessible(true);
      return field.get(owner);
    } catch (final ReflectiveOperationException e) {
      throw new IllegalStateException("SyncState has no field " + name, e);
    }
  }

  /** A planted Error of a listener (AERE D-604 R1). */
  private static final class AereD604ListenerError extends Error {
    private static final long serialVersionUID = 1L;

    AereD604ListenerError() {
      super("D-604 R1 planted listener Error");
    }
  }

  /**
   * AERE D-604 R1: thread A delivers and its listener throws an Error while thread B's change (a
   * cleared target) waits in the queue for A; nothing changes afterwards. The cleared target must
   * still reach the listener, and the Error must still reach thread A.
   */
  @Test
  public void aereD604R1AnErrorInAListenerDoesNotStrandAnotherThreadsChange() throws Exception {
    final CountDownLatch drainerInListener = new CountDownLatch(1);
    final CountDownLatch otherQueued = new CountDownLatch(1);
    final List<String> seen = new CopyOnWriteArrayList<>();
    final AtomicBoolean thrown = new AtomicBoolean();
    syncState.subscribeSyncStatus(
        status -> {
          seen.add(status.isPresent() ? "target" : "empty");
          if (thrown.compareAndSet(false, true)) {
            drainerInListener.countDown();
            try {
              if (!otherQueued.await(3, TimeUnit.SECONDS)) {
                seen.add("waited-out");
              }
            } catch (final InterruptedException e) {
              Thread.currentThread().interrupt();
            }
            throw new AereD604ListenerError();
          }
        });
    final AtomicReference<Throwable> onA = new AtomicReference<>();
    final Thread a =
        new Thread(
            () -> {
              try {
                syncState.setSyncTarget(
                    syncTargetPeer.getEthPeer(), blockchain.getGenesisBlock().getHeader());
              } catch (final Throwable t) {
                onA.set(t);
              }
            },
            "aere-d604-r1-a");
    final Thread b =
        new Thread(
            () -> {
              syncState.clearSyncTarget();
              otherQueued.countDown();
            },
            "aere-d604-r1-b");
    a.setDaemon(true);
    b.setDaemon(true);
    a.start();
    assertThat(drainerInListener.await(10, TimeUnit.SECONDS)).isTrue();
    b.start();
    b.join(TimeUnit.SECONDS.toMillis(10));
    a.join(TimeUnit.SECONDS.toMillis(10));
    final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (!seen.contains("empty") && System.nanoTime() < deadline) {
      Thread.sleep(20);
    }
    // control of the method: the planted Error did reach thread A
    assertThat(onA.get()).isInstanceOf(AereD604ListenerError.class);
    assertThat(seen)
        .withFailMessage(
            "D-604 R1: the cleared target never reached the listener after another listener's Error:"
                + " %s",
            seen)
        .contains("empty");
  }

  /**
   * AERE D-604 R3: a sync progress is queued like a target status, so it cannot overtake an older
   * status still in the queue while a listener holds the delivering thread. Decided order: target,
   * empty, progress.
   */
  @Test
  public void aereD604R3ASyncProgressIsNotOvertakenByAnOlderTargetStatus() throws Exception {
    final List<String> seen = new CopyOnWriteArrayList<>();
    final CountDownLatch blockerIn = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    final AtomicBoolean first = new AtomicBoolean(true);
    syncState.subscribeInSync(
        inSync -> {
          if (first.compareAndSet(true, false)) {
            blockerIn.countDown();
            try {
              if (!release.await(3, TimeUnit.SECONDS)) {
                seen.add("blocker-waited-out");
              }
            } catch (final InterruptedException e) {
              Thread.currentThread().interrupt();
            }
          }
        });
    syncState.subscribeSyncStatus(
        status -> {
          if (status.isEmpty()) {
            seen.add("empty");
          } else if (status.get().getHighestBlock() == 999L) {
            seen.add("progress");
          } else {
            seen.add("target");
          }
        });
    final Thread d =
        new Thread(
            () ->
                syncState.setSyncTarget(
                    syncTargetPeer.getEthPeer(), blockchain.getGenesisBlock().getHeader()),
            "aere-d604-r3-d");
    d.setDaemon(true);
    d.start();
    assertThat(blockerIn.await(10, TimeUnit.SECONDS)).isTrue();
    syncState.clearSyncTarget();
    syncState.setSyncProgress(0L, 777L, 999L);
    release.countDown();
    d.join(TimeUnit.SECONDS.toMillis(10));
    final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (!seen.contains("progress") && System.nanoTime() < deadline) {
      Thread.sleep(20);
    }
    final List<String> statuses = seen.stream().filter(s -> !s.startsWith("blocker")).toList();
    assertThat(statuses)
        .withFailMessage(
            "D-604 R3: decided order target, empty, progress; a sync-status listener saw %s (all: %s)",
            statuses,
            seen)
        .containsExactly("target", "empty", "progress");
  }

  private void advanceLocalChain(final long newChainHeight) {
    while (blockchain.getChainHeadBlockNumber() < newChainHeight) {
      final BlockHeader parent = blockchain.getChainHeadHeader();
      final Block block =
          gen.block(
              BlockOptions.create()
                  .setDifficulty(standardDifficultyPerBlock)
                  .setParentHash(parent.getHash())
                  .setBlockNumber(parent.getNumber() + 1L)
                  .transactionCount(0));
      final List<TransactionReceipt> receipts = gen.receipts(block);
      blockchain.appendBlock(block, receipts);
    }
  }

  /**
   * Updates the chain state, such that the peer will end up with an estimated height of {@code
   * blockHeight} and an estimated total difficulty of {@code totalDifficulty}
   *
   * @param peer The peer whose chain should be updated
   * @param blockHeight The target estimated block height
   * @param totalDifficulty The total difficulty
   */
  private void updateChainState(
      final EthPeer peer, final long blockHeight, final Difficulty totalDifficulty) {
    // Chain state is updated based on the parent of the announced block
    // So, increment block number by 1 and set block difficulty to zero
    // in order to update to the values we want
    final BlockHeader header =
        new BlockHeaderTestFixture()
            .number(blockHeight + 1L)
            .difficulty(Difficulty.ZERO)
            .buildHeader();
    peer.chainState().updateForAnnouncedBlock(header, totalDifficulty);

    // Sanity check this logic still holds
    assertThat(peer.chainState().getEstimatedHeight()).isEqualTo(blockHeight);
    assertThat(peer.chainState().getEstimatedTotalDifficulty()).isEqualTo(totalDifficulty);
  }

  @Test
  public void shouldSubscribeAndUnsubscribeTTDReachedListener() {
    TTDReachedListener listener = mock(TTDReachedListener.class);

    long listenerId = syncState.subscribeTTDReached(listener);
    assertThat(listenerId).isGreaterThanOrEqualTo(0);

    boolean unsubscribed = syncState.unsubscribeTTDReached(listenerId);
    assertThat(unsubscribed).isTrue();

    // Unsubscribing again should return false
    boolean unsubscribedAgain = syncState.unsubscribeTTDReached(listenerId);
    assertThat(unsubscribedAgain).isFalse();
  }

  @Test
  public void shouldNotifyTTDReachedListeners() {
    TTDReachedListener listener = mock(TTDReachedListener.class);
    syncState.subscribeTTDReached(listener);

    syncState.setReachedTerminalDifficulty(true);

    verify(listener).onTTDReached(true);
  }

  @Test
  public void shouldNotifyMultipleTTDReachedListeners() {
    TTDReachedListener listener1 = mock(TTDReachedListener.class);
    TTDReachedListener listener2 = mock(TTDReachedListener.class);

    syncState.subscribeTTDReached(listener1);
    syncState.subscribeTTDReached(listener2);

    syncState.setReachedTerminalDifficulty(false);

    verify(listener1).onTTDReached(false);
    verify(listener2).onTTDReached(false);
  }

  @Test
  public void shouldSubscribeAndUnsubscribeCompletionListener() {
    InitialSyncCompletionListener listener = mock(InitialSyncCompletionListener.class);

    long listenerId = syncState.subscribeCompletionReached(listener);
    assertThat(listenerId).isGreaterThanOrEqualTo(0);

    boolean unsubscribed = syncState.unsubscribeInitialConditionReached(listenerId);
    assertThat(unsubscribed).isTrue();

    // Unsubscribing again should return false
    boolean unsubscribedAgain = syncState.unsubscribeInitialConditionReached(listenerId);
    assertThat(unsubscribedAgain).isFalse();
  }

  @Test
  public void shouldNotifyCompletionListenersWhenSyncCompleted() {
    SyncState syncStateWithInitialPhase =
        new SyncState(blockchain, ethPeers, true, Optional.empty());
    InitialSyncCompletionListener listener = mock(InitialSyncCompletionListener.class);

    syncStateWithInitialPhase.subscribeCompletionReached(listener);
    syncStateWithInitialPhase.markInitialSyncPhaseAsDone();

    verify(listener).onInitialSyncCompleted();
  }

  @Test
  public void shouldNotifyCompletionListenersOnRestart() {
    SyncState syncStateWithInitialPhase =
        new SyncState(blockchain, ethPeers, true, Optional.empty());
    InitialSyncCompletionListener listener = mock(InitialSyncCompletionListener.class);

    syncStateWithInitialPhase.subscribeCompletionReached(listener);
    syncStateWithInitialPhase.markInitialSyncRestart();

    verify(listener).onInitialSyncRestart();
  }

  @Test
  public void shouldHandleCheckpointConstruction() {
    Checkpoint checkpoint =
        ImmutableCheckpoint.builder()
            .blockNumber(100L)
            .blockHash(Hash.ZERO)
            .totalDifficulty(Difficulty.of(1000L))
            .build();
    SyncState syncStateWithCheckpoint =
        new SyncState(blockchain, ethPeers, false, Optional.of(checkpoint));

    assertThat(syncStateWithCheckpoint.getCheckpoint()).isPresent();
    assertThat(syncStateWithCheckpoint.getCheckpoint().get()).isEqualTo(checkpoint);
  }

  @Test
  public void shouldReturnEmptyCheckpointWhenNotSet() {
    assertThat(syncState.getCheckpoint()).isEmpty();
  }

  @Test
  public void shouldTrackInitialSyncPhaseState() {
    SyncState syncStateWithPhase = new SyncState(blockchain, ethPeers, true, Optional.empty());

    assertThat(syncStateWithPhase.isInitialSyncPhaseDone()).isFalse();

    syncStateWithPhase.markInitialSyncPhaseAsDone();
    assertThat(syncStateWithPhase.isInitialSyncPhaseDone()).isTrue();

    syncStateWithPhase.markInitialSyncRestart();
    assertThat(syncStateWithPhase.isInitialSyncPhaseDone()).isFalse();
  }

  @Test
  public void shouldTrackResyncNeeded() {
    assertThat(syncState.isResyncNeeded()).isFalse();

    syncState.markResyncNeeded();
    assertThat(syncState.isResyncNeeded()).isTrue();

    syncState.markInitialSyncPhaseAsDone();
    assertThat(syncState.isResyncNeeded()).isFalse();
  }

  @Test
  public void shouldTrackAccountToRepair() {
    assertThat(syncState.getAccountToRepair()).isEmpty();

    Address testAddress = Address.fromHexString("0x1234567890123456789012345678901234567890");
    syncState.markAccountToRepair(Optional.of(testAddress));

    assertThat(syncState.getAccountToRepair()).isPresent();
    assertThat(syncState.getAccountToRepair().get()).isEqualTo(testAddress);

    syncState.markAccountToRepair(Optional.empty());
    assertThat(syncState.getAccountToRepair()).isEmpty();
  }

  @Test
  public void shouldReturnFalseForTTDBeforeInitialSyncComplete() {
    SyncState syncStateWithPhase = new SyncState(blockchain, ethPeers, true, Optional.empty());

    syncStateWithPhase.setReachedTerminalDifficulty(true);

    assertThat(syncStateWithPhase.hasReachedTerminalDifficulty()).isPresent();
    assertThat(syncStateWithPhase.hasReachedTerminalDifficulty().get()).isFalse();
  }

  @Test
  public void shouldReturnTTDStatusAfterInitialSyncComplete() {
    SyncState syncStateWithPhase = new SyncState(blockchain, ethPeers, true, Optional.empty());

    syncStateWithPhase.setReachedTerminalDifficulty(true);
    syncStateWithPhase.markInitialSyncPhaseAsDone();

    assertThat(syncStateWithPhase.hasReachedTerminalDifficulty()).isPresent();
    assertThat(syncStateWithPhase.hasReachedTerminalDifficulty().get()).isTrue();
  }

  @Test
  public void shouldNotifyMultipleSyncProgressUpdates() {
    SyncStatusListener listener = mock(SyncStatusListener.class);
    syncState.subscribeSyncStatus(listener);

    syncState.setSyncProgress(0, 10, 100);
    syncState.setSyncProgress(0, 50, 100);
    syncState.setSyncProgress(0, 100, 100);

    verify(listener, times(3)).onSyncStatusChanged(syncStatusCaptor.capture());

    List<Optional<SyncStatus>> statuses = syncStatusCaptor.getAllValues();
    assertThat(statuses.get(0).get().getCurrentBlock()).isEqualTo(10);
    assertThat(statuses.get(1).get().getCurrentBlock()).isEqualTo(50);
    assertThat(statuses.get(2).get().getCurrentBlock()).isEqualTo(100);
  }

  @Test
  public void shouldReturnLocalChainHeight() {
    assertThat(syncState.getLocalChainHeight()).isEqualTo(OUR_CHAIN_HEAD_NUMBER);

    advanceLocalChain(OUR_CHAIN_HEAD_NUMBER + 10);
    assertThat(syncState.getLocalChainHeight()).isEqualTo(OUR_CHAIN_HEAD_NUMBER + 10);
  }

  @Test
  public void shouldReturnBestPeerChainHead() {
    updateChainState(syncTargetPeer.getEthPeer(), TARGET_CHAIN_HEIGHT, TARGET_DIFFICULTY);
    doReturn(Optional.of(syncTargetPeer.getEthPeer())).when(ethPeers).bestPeerWithHeightEstimate();

    Optional<ChainHeadEstimate> bestPeer = syncState.getBestPeerChainHead();

    assertThat(bestPeer).isPresent();
    assertThat(bestPeer.get().getEstimatedHeight()).isEqualTo(TARGET_CHAIN_HEIGHT);
  }

  @Test
  public void shouldReturnEmptyBestPeerChainHeadWhenNoPeers() {
    syncTargetPeer.disconnect(DisconnectReason.REQUESTED);
    otherPeer.disconnect(DisconnectReason.REQUESTED);

    Optional<ChainHeadEstimate> bestPeer = syncState.getBestPeerChainHead();

    assertThat(bestPeer).isEmpty();
  }
}
