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
 * found, as section 4(c) requires. The change itself is in patches/0011-aere-pq-decided-consensus-and-hardening.patch.
 */
package org.hyperledger.besu.consensus.common.bft.blockcreation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.internal.verification.VerificationModeFactory.times;

import org.hyperledger.besu.consensus.common.bft.BftEventQueue;
import org.hyperledger.besu.consensus.common.bft.BftExecutors;
import org.hyperledger.besu.consensus.common.bft.BftProcessor;
import org.hyperledger.besu.consensus.common.bft.events.NewChainHead;
import org.hyperledger.besu.consensus.common.bft.statemachine.BftEventHandler;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.chain.BlockAddedEvent;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.eth.sync.state.SyncState;
import org.hyperledger.besu.plugin.services.BesuEvents;

import java.util.Collections;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
public class BftMiningCoordinatorTest {
  @Mock private BftEventHandler controller;
  @Mock private BftExecutors bftExecutors;
  @Mock private BftProcessor bftProcessor;
  @Mock private BftBlockCreatorFactory<?> bftBlockCreatorFactory;
  @Mock private Blockchain blockChain;
  @Mock private Block block;
  @Mock private BlockBody blockBody;
  @Mock private BlockHeader blockHeader;
  @Mock private SyncState syncState;
  private final BftEventQueue eventQueue = new BftEventQueue(1000);
  private BftMiningCoordinator bftMiningCoordinator;

  @BeforeEach
  public void setup() {
    eventQueue.start();
    bftMiningCoordinator =
        new BftMiningCoordinator(
            bftExecutors, controller, bftProcessor, bftBlockCreatorFactory, blockChain, eventQueue);
    lenient().when(block.getBody()).thenReturn(blockBody);
    lenient().when(block.getHeader()).thenReturn(blockHeader);
    lenient().when(blockBody.getTransactions()).thenReturn(Collections.emptyList());
  }

  @Test
  public void startsMining() {
    bftMiningCoordinator.start();
  }

  @Test
  public void stopsMining() {
    // Shouldn't stop without first starting
    bftMiningCoordinator.stop();
    verify(bftProcessor, never()).stop();

    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();
    bftMiningCoordinator.stop();
    verify(bftProcessor).stop();
  }

  @Test
  public void stopsMiningWhenDisabledAfterStart() {
    // hyperledger/besu #10733: disable() then stop(), the shape the merge watcher uses upstream
    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();
    bftMiningCoordinator.disable();
    bftMiningCoordinator.stop();
    verify(bftProcessor).stop();
  }

  @Test
  public void stopsMiningWhenIdleAfterHavingBeenStarted() {
    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();
    // disable()/enable() only flip the tracked state, they never touch the processor/executors
    // themselves, so a previously started coordinator can be sitting in IDLE (not just PAUSED)
    // while its processor is genuinely still running (hyperledger/besu #10733).
    bftMiningCoordinator.disable();
    bftMiningCoordinator.enable();
    bftMiningCoordinator.stop();
    verify(bftProcessor).stop();
  }

  @Test
  @Timeout(30)
  public void startWaitsForAnInProgressStop() throws Exception {
    // AERE D-549: the 2026-10-22 race on testnet 28001. stop() (sync listener thread) is held inside
    // awaitStop(); start() from another thread must NOT run until that stop() has torn the executors
    // down, otherwise the teardown kills the executors the fresh start just launched.
    final CountDownLatch inAwaitStop = new CountDownLatch(1);
    final CountDownLatch releaseStop = new CountDownLatch(1);
    final CountDownLatch startReturned = new CountDownLatch(1);
    doAnswer(
            invocation -> {
              inAwaitStop.countDown();
              releaseStop.await();
              return null;
            })
        .when(bftProcessor)
        .awaitStop();
    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();

    final Thread stopper = daemon(bftMiningCoordinator::stop, "d549-stop");
    stopper.start();
    assertThat(inAwaitStop.await(5, TimeUnit.SECONDS)).isTrue();
    final Thread starter =
        daemon(
            () -> {
              bftMiningCoordinator.start();
              startReturned.countDown();
            },
            "d549-start");
    starter.start();
    try {
      assertThat(startReturned.await(2, TimeUnit.SECONDS))
          .as("start() must still be waiting for the in-progress stop()")
          .isFalse();
    } finally {
      releaseStop.countDown();
      stopper.join(5000);
      starter.join(5000);
    }
    assertThat(startReturned.getCount()).isZero();

    // the executors were stopped by the first cycle BEFORE being started again by the second
    final InOrder order = inOrder(bftExecutors);
    order.verify(bftExecutors).start();
    order.verify(bftExecutors).stop();
    order.verify(bftExecutors).start();
    assertThat(bftMiningCoordinator.isMining()).isTrue();
  }

  @Test
  @Timeout(30)
  public void enableDoesNotWaitForAnInProgressStop() throws Exception {
    // AERE D-549: stop() releases the lifecycle lock for its teardown, so an enable() or disable()
    // called meanwhile (possibly from the BFT event thread itself) returns, instead of waiting for a
    // stop() that is itself waiting for that thread to leave its loop.
    final CountDownLatch inAwaitStop = new CountDownLatch(1);
    final CountDownLatch releaseStop = new CountDownLatch(1);
    final CountDownLatch enableReturned = new CountDownLatch(1);
    doAnswer(
            invocation -> {
              inAwaitStop.countDown();
              releaseStop.await();
              return null;
            })
        .when(bftProcessor)
        .awaitStop();
    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();

    final Thread stopper = daemon(bftMiningCoordinator::stop, "d549-stop");
    stopper.start();
    assertThat(inAwaitStop.await(5, TimeUnit.SECONDS)).isTrue();
    final Thread enabler =
        daemon(
            () -> {
              bftMiningCoordinator.enable();
              enableReturned.countDown();
            },
            "d549-enable");
    enabler.start();
    try {
      assertThat(enableReturned.await(5, TimeUnit.SECONDS))
          .as("enable() must not wait for an in-progress stop()")
          .isTrue();
    } finally {
      releaseStop.countDown();
      stopper.join(5000);
      enabler.join(5000);
    }
  }

  @Test
  @Timeout(30)
  public void startFromTheEventThreadRunsOnTheLifecycleThread() throws Exception {
    // AERE D-549: a start() requested on the BFT event thread is executed on the lifecycle thread (it
    // could otherwise wait for an in-progress stop() that waits for this very thread).
    final Thread eventThread = Thread.currentThread();
    doAnswer(invocation -> Thread.currentThread() == eventThread)
        .when(bftProcessor)
        .isEventThread();
    final AtomicReference<Thread> startedOn = new AtomicReference<>();
    final CountDownLatch started = new CountDownLatch(1);
    doAnswer(
            invocation -> {
              startedOn.set(Thread.currentThread());
              started.countDown();
              return null;
            })
        .when(bftProcessor)
        .start();
    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();
    assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
    assertThat(startedOn.get())
        .as("a start() requested on the event thread runs on the lifecycle thread")
        .isNotSameAs(eventThread);
    assertThat(startedOn.get().getName()).startsWith("BftMiningCoordinator-lifecycle");
  }

  @Test
  @Timeout(30)
  public void stopFromTheEventThreadStopsAtOnceAndTearsDownOffIt() throws Exception {
    // AERE D-549 (hyperledger/besu #10733): a stop() requested on the BFT event thread does its
    // transition there, so the current event is the last one, and its teardown on another thread.
    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();
    final Thread eventThread = Thread.currentThread();
    doAnswer(invocation -> Thread.currentThread() == eventThread)
        .when(bftProcessor)
        .isEventThread();
    final AtomicReference<Thread> tornDownOn = new AtomicReference<>();
    final CountDownLatch tornDown = new CountDownLatch(1);
    doAnswer(
            invocation -> {
              tornDownOn.set(Thread.currentThread());
              tornDown.countDown();
              return null;
            })
        .when(bftExecutors)
        .stop();
    bftMiningCoordinator.stop();
    verify(bftProcessor).stop();
    assertThat(bftMiningCoordinator.isMining()).isFalse();
    assertThat(tornDown.await(5, TimeUnit.SECONDS)).isTrue();
    assertThat(tornDownOn.get())
        .as("the teardown of a stop() requested on the event thread runs off the event thread")
        .isNotSameAs(eventThread);
    assertThat(tornDownOn.get().getName()).startsWith("BftMiningCoordinator-stop");
  }

  @Test
  @Timeout(30)
  public void syncListenerRunsTheTransitionOffTheNotifyingThread() throws Exception {
    // AERE D-549: SyncState calls its listeners from the sync threads, inside its own monitor; the
    // transition runs on the lifecycle thread instead.
    final Thread notifier = Thread.currentThread();
    final AtomicReference<Thread> startedOn = new AtomicReference<>();
    final CountDownLatch started = new CountDownLatch(1);
    doAnswer(
            invocation -> {
              startedOn.set(Thread.currentThread());
              started.countDown();
              return null;
            })
        .when(bftProcessor)
        .start();
    lenient().when(syncState.syncTarget()).thenReturn(Optional.empty());
    lenient().when(syncState.isInitialSyncPhaseDone()).thenReturn(true);
    final BftMiningCoordinator withSync = withSyncState();
    withSync.subscribe();
    final ArgumentCaptor<BesuEvents.SyncStatusListener> listener =
        ArgumentCaptor.forClass(BesuEvents.SyncStatusListener.class);
    verify(syncState).subscribeSyncStatus(listener.capture());

    listener.getValue().onSyncStatusChanged(Optional.empty());

    assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
    assertThat(startedOn.get())
        .as("the sync listener runs the transition off the notifying thread")
        .isNotSameAs(notifier);
    assertThat(startedOn.get().getName()).startsWith("BftMiningCoordinator-lifecycle");
    assertThat(withSync.isMining()).isTrue();
  }

  @Test
  @Timeout(30)
  public void initialSyncListenerRunsOffTheNotifyingThread() throws Exception {
    // AERE D-549: the initial-sync-completed listener, same rule as the sync status listener
    final Thread notifier = Thread.currentThread();
    final AtomicReference<Thread> startedOn = new AtomicReference<>();
    final CountDownLatch started = new CountDownLatch(1);
    doAnswer(
            invocation -> {
              startedOn.set(Thread.currentThread());
              started.countDown();
              return null;
            })
        .when(bftProcessor)
        .start();
    final BftMiningCoordinator withSync = withSyncState();
    withSync.subscribe();
    final ArgumentCaptor<BesuEvents.InitialSyncCompletionListener> listener =
        ArgumentCaptor.forClass(BesuEvents.InitialSyncCompletionListener.class);
    verify(syncState).subscribeCompletionReached(listener.capture());

    listener.getValue().onInitialSyncCompleted();

    assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
    assertThat(startedOn.get())
        .as("the initial sync listener runs the transition off the notifying thread")
        .isNotSameAs(notifier);
    assertThat(startedOn.get().getName()).startsWith("BftMiningCoordinator-lifecycle");
  }

  @Test
  public void startFromIdleOnALiveLoopOnlyResumes() {
    // AERE D-549: disable() then enable() leaves this cycle's loop running; a start() from IDLE
    // must only resume the state. Re-running its body would install a second shutdown latch
    // nobody counts down and start the height manager twice (BaseBftController.start() refuses).
    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();
    bftMiningCoordinator.disable();
    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();
    assertThat(bftMiningCoordinator.isMining()).isTrue();
    verify(controller, times(1)).start();
    verify(bftProcessor, times(1)).start();
  }

  @Test
  public void aStartThatFailsHalfWayIsRolledBack() {
    // AERE D-549: a start() that fails half way (here the height manager refusing to start) leaves
    // a cleanly STOPPED coordinator, so the next start() works instead of finding a half-started one
    doThrow(new IllegalStateException("half way")).doNothing().when(controller).start();
    bftMiningCoordinator.enable();
    assertThatThrownBy(bftMiningCoordinator::start).hasMessage("half way");
    assertThat(bftMiningCoordinator.isMining())
        .as("a start() that failed half way leaves the coordinator stopped")
        .isFalse();
    verify(bftExecutors).stop();
    bftMiningCoordinator.start();
    assertThat(bftMiningCoordinator.isMining()).isTrue();
    verify(bftExecutors, times(2)).start();
  }

  @Test
  @Timeout(30)
  public void aFailedTeardownStillReleasesAWaitingStart() throws Exception {
    // AERE D-549: when the teardown throws, the stop-in-progress flag is still cleared (finally),
    // so a later start() does not wait forever
    doThrow(new IllegalStateException("teardown")).doNothing().when(controller).stop();
    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();
    assertThatThrownBy(bftMiningCoordinator::stop).hasMessage("teardown");
    final CountDownLatch startReturned = new CountDownLatch(1);
    final Thread starter =
        daemon(
            () -> {
              bftMiningCoordinator.start();
              startReturned.countDown();
            },
            "d549-start");
    starter.start();
    assertThat(startReturned.await(5, TimeUnit.SECONDS))
        .as("a start() after a failed teardown must not wait forever")
        .isTrue();
    starter.join(5000);
    assertThat(bftMiningCoordinator.isMining()).isTrue();
  }

  @Test
  public void nothingStartsAfterAwaitStop() throws Exception {
    // AERE D-549: awaitStop() is the node shutdown; a start() arriving afterwards (a request still
    // queued on the lifecycle thread, a plugin) must not restart consensus over closing storage
    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();
    bftMiningCoordinator.stop();
    bftMiningCoordinator.awaitStop();
    bftMiningCoordinator.start();
    assertThat(bftMiningCoordinator.isMining()).as("no start() after awaitStop()").isFalse();
    verify(bftProcessor, times(1)).start();
  }

  @Test
  public void aSyncNotificationAfterAwaitStopIsDropped() throws Exception {
    // AERE D-549: once closed, a sync listener firing during the shutdown is dropped without failing
    // the notifying thread (SyncState) and without starting anything
    final BftMiningCoordinator withSync = withSyncState();
    withSync.subscribe();
    final ArgumentCaptor<BesuEvents.SyncStatusListener> listener =
        ArgumentCaptor.forClass(BesuEvents.SyncStatusListener.class);
    verify(syncState).subscribeSyncStatus(listener.capture());
    withSync.awaitStop();

    listener.getValue().onSyncStatusChanged(Optional.empty());

    verify(bftProcessor, never()).start();
  }

  private BftMiningCoordinator withSyncState() {
    return new BftMiningCoordinator(
        bftExecutors,
        controller,
        bftProcessor,
        bftBlockCreatorFactory,
        blockChain,
        eventQueue,
        syncState);
  }

  private static Thread daemon(final Runnable task, final String name) {
    final Thread thread = new Thread(task, name);
    thread.setDaemon(true);
    return thread;
  }

  @Test
  public void restartsMiningAfterStop() {
    assertThat(bftMiningCoordinator.isMining()).isFalse();
    bftMiningCoordinator.stop();
    verify(bftProcessor, never()).stop();

    bftMiningCoordinator.enable();
    bftMiningCoordinator.start();
    assertThat(bftMiningCoordinator.isMining()).isTrue();

    bftMiningCoordinator.stop();
    assertThat(bftMiningCoordinator.isMining()).isFalse();
    verify(bftProcessor).stop();

    bftMiningCoordinator.start();
    assertThat(bftMiningCoordinator.isMining()).isTrue();

    // BFT processor should be started once for every time the mining
    // coordinator is restarted
    verify(bftProcessor, times(2)).start();
  }

  @Test
  public void getsMinTransactionGasPrice() {
    final Wei minGasPrice = Wei.of(10);
    when(bftBlockCreatorFactory.getMinTransactionGasPrice()).thenReturn(minGasPrice);
    assertThat(bftMiningCoordinator.getMinTransactionGasPrice()).isEqualTo(minGasPrice);
  }

  @Test
  public void addsNewChainHeadEventWhenNewCanonicalHeadBlockEventReceived() throws Exception {
    BlockAddedEvent headAdvancement =
        BlockAddedEvent.createForHeadAdvancement(
            block, Collections.emptyList(), Collections.emptyList());
    bftMiningCoordinator.onBlockAdded(headAdvancement);

    assertThat(eventQueue.size()).isEqualTo(1);
    final NewChainHead ibftEvent = (NewChainHead) eventQueue.poll(1, TimeUnit.SECONDS);
    assertThat(ibftEvent.getNewChainHeadHeader()).isEqualTo(blockHeader);
  }

  @Test
  public void doesntAddNewChainHeadEventWhenNotACanonicalHeadBlockEvent() {
    final BlockAddedEvent fork = BlockAddedEvent.createForFork(block);
    bftMiningCoordinator.onBlockAdded(fork);
    assertThat(eventQueue.isEmpty()).isTrue();
  }
}
