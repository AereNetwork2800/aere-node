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
package org.hyperledger.besu.consensus.common.bft.blockcreation;

import org.hyperledger.besu.consensus.common.bft.BftEventQueue;
import org.hyperledger.besu.consensus.common.bft.BftExecutors;
import org.hyperledger.besu.consensus.common.bft.BftProcessor;
import org.hyperledger.besu.consensus.common.bft.events.NewChainHead;
import org.hyperledger.besu.consensus.common.bft.statemachine.BftEventHandler;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.blockcreation.MiningCoordinator;
import org.hyperledger.besu.ethereum.chain.BlockAddedEvent;
import org.hyperledger.besu.ethereum.chain.BlockAddedObserver;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.eth.sync.state.SyncState;
import org.hyperledger.besu.plugin.services.BesuEvents;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicReference;

import com.google.common.util.concurrent.ThreadFactoryBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** The Bft mining coordinator. */
public class BftMiningCoordinator implements MiningCoordinator, BlockAddedObserver {

  private enum State {
    /** Idle state. */
    IDLE,
    /** Running state. */
    RUNNING,
    /** Stopped state. */
    STOPPED,
    /** Paused state. */
    PAUSED,
    /** Never enabled or started (AERE D-549, #10733). */
    UNINITIALIZED,
  }

  private static final Logger LOG = LoggerFactory.getLogger(BftMiningCoordinator.class);

  private final BftEventHandler eventHandler;
  private final BftProcessor bftProcessor;
  private final BftBlockCreatorFactory<?> blockCreatorFactory;

  /** The Blockchain. */
  protected final Blockchain blockchain;

  private final BftEventQueue eventQueue;
  private final BftExecutors bftExecutors;

  // Sentinel for "observeBlockAdded() has never been called", since 0 is a valid subscriber ID
  // that some other, unrelated observer could legitimately hold (AERE D-549, #10733).
  private static final long NOT_REGISTERED = -1;

  private volatile long blockAddedObserverId = NOT_REGISTERED;
  private final AtomicReference<State> state = new AtomicReference<>(State.UNINITIALIZED);

  // AERE D-549: lifecycle state guarded by the object monitor, the lifecycle lock shared by
  // start(), stop(), enable(), disable() and awaitStop().
  //   loopSubmitted  - this cycle's event loop was handed to the executor and not yet torn down:
  //                    only then does a stop() wait for it, and a start() from IDLE while the loop
  //                    is still alive (disable() then enable()) only resumes the state
  //   stopInProgress - a stop() has switched the state to STOPPED and its teardown (event loop
  //                    drained, executors down) is not complete; start() waits while it is set
  //   closed         - awaitStop() was called (node shutdown); nothing starts any more
  private boolean loopSubmitted;
  private boolean stopInProgress;
  private boolean closed;

  // AERE D-549: the one thread on which the sync listeners' transitions, and a start() requested
  // by the BFT event thread itself, are executed, in request order. A start() on the event thread
  // could wait for an in-progress stop() that is waiting for that very thread to leave its loop.
  // Daemon: it must never keep the node alive.
  private final ExecutorService lifecycleExecutor =
      Executors.newSingleThreadExecutor(
          new ThreadFactoryBuilder()
              .setNameFormat("BftMiningCoordinator-lifecycle-%d")
              .setDaemon(true)
              .build());

  private SyncState syncState;

  /**
   * Instantiates a new Bft mining coordinator.
   *
   * @param bftExecutors the bft executors
   * @param eventHandler the event handler
   * @param bftProcessor the bft processor
   * @param blockCreatorFactory the block creator factory
   * @param blockchain the blockchain
   * @param eventQueue the event queue
   */
  public BftMiningCoordinator(
      final BftExecutors bftExecutors,
      final BftEventHandler eventHandler,
      final BftProcessor bftProcessor,
      final BftBlockCreatorFactory<?> blockCreatorFactory,
      final Blockchain blockchain,
      final BftEventQueue eventQueue) {
    this.bftExecutors = bftExecutors;
    this.eventHandler = eventHandler;
    this.bftProcessor = bftProcessor;
    this.blockCreatorFactory = blockCreatorFactory;
    this.eventQueue = eventQueue;

    this.blockchain = blockchain;
  }

  /**
   * Instantiates a new Bft mining coordinator.
   *
   * @param bftExecutors the bft executors
   * @param eventHandler the event handler
   * @param bftProcessor the bft processor
   * @param blockCreatorFactory the block creator factory
   * @param blockchain the blockchain
   * @param eventQueue the event queue
   * @param syncState the sync state
   */
  public BftMiningCoordinator(
      final BftExecutors bftExecutors,
      final BftEventHandler eventHandler,
      final BftProcessor bftProcessor,
      final BftBlockCreatorFactory<?> blockCreatorFactory,
      final Blockchain blockchain,
      final BftEventQueue eventQueue,
      final SyncState syncState) {
    this.bftExecutors = bftExecutors;
    this.eventHandler = eventHandler;
    this.bftProcessor = bftProcessor;
    this.blockCreatorFactory = blockCreatorFactory;
    this.eventQueue = eventQueue;

    this.blockchain = blockchain;
    this.syncState = syncState;
  }

  @Override
  public void start() {
    // AERE D-549: a start() requested from the BFT event thread itself is executed on the
    // lifecycle thread: it may have to wait for an in-progress stop(), and that stop() may be
    // waiting for this very thread to leave its event loop (see lifecycleExecutor).
    if (bftProcessor.isEventThread()) {
      submitLifecycle(this::start);
      return;
    }
    synchronized (this) {
      // AERE D-549 (hyperledger/besu #11024, written from its description): start() waits for an
      // in-progress stop() to finish its teardown. 2026-10-22 on testnet 28001 a restarting
      // validator had stop() (sync listener) and start() 140 ms apart on two threads, start()
      // could run while stop() was still tearing the executors down outside any lock, and the
      // node lost its round timer for the current height (no "Moved to round" for six minutes).
      while (stopInProgress) {
        try {
          wait();
        } catch (final InterruptedException e) {
          LOG.debug("Interrupted while waiting for the BFT mining coordinator to stop.", e);
          Thread.currentThread().interrupt();
          return;
        }
      }
      if (closed) {
        LOG.debug("BFT mining coordinator is closed (node shutdown); not starting");
        return;
      }
      if (loopSubmitted) {
        // AERE D-549: the event loop of this cycle is still alive (disable() then enable() without
        // a stop()); only the tracked state goes back to RUNNING. Re-running the body would
        // install a second shutdown latch nobody counts down and start the height manager twice.
        state.compareAndSet(State.IDLE, State.RUNNING);
        return;
      }
      if (state.compareAndSet(State.IDLE, State.RUNNING)
          || state.compareAndSet(State.STOPPED, State.RUNNING)) {
        try {
          bftProcessor.start();
          bftExecutors.start();
          blockAddedObserverId = blockchain.observeBlockAdded(this);
          eventHandler.start();
          bftExecutors.executeBftProcessor(bftProcessor);
          loopSubmitted = true;
        } catch (final RuntimeException e) {
          LOG.error("Starting the BFT mining coordinator failed; rolled back to stopped", e);
          rollBackFailedStart();
          throw e;
        }
      }
    }
  }

  @Override
  public void stop() {
    final boolean onEventThread = bftProcessor.isEventThread();
    final boolean waitForLoop;
    synchronized (this) {
      // Stop from RUNNING, PAUSED, or IDLE (hyperledger/besu #10733): disable()/enable() never
      // touch the processor/executors themselves (they only flip this state), so a coordinator
      // that was started and then disabled/re-enabled without an intervening stop() can still be
      // sitting in IDLE with its processor genuinely running. PAUSED and IDLE are also reachable
      // without ever having started (e.g. enable() alone); the teardown below then does not wait
      // for a loop (none was submitted), blockchain.removeObserver() is skipped when no observer
      // was ever registered, and eventHandler.stop()/bftExecutors.stop() are self-guarded.
      if (!(state.compareAndSet(State.RUNNING, State.STOPPED)
          || state.compareAndSet(State.PAUSED, State.STOPPED)
          || state.compareAndSet(State.IDLE, State.STOPPED))) {
        return;
      }
      if (blockAddedObserverId != NOT_REGISTERED) {
        blockchain.removeObserver(blockAddedObserverId);
      }
      bftProcessor.stop();
      // AERE D-549: from here until the teardown is complete, a start() waits (see start()). The
      // lifecycle lock itself is released for the teardown, so an enable()/disable() called
      // meanwhile, even from the event thread, cannot deadlock against this stop().
      stopInProgress = true;
      waitForLoop = loopSubmitted;
    }
    if (onEventThread) {
      // AERE D-549 (hyperledger/besu #10733): requested from the BFT event thread itself (e.g. a
      // block-added observer during an import). The transition above is done here, so the current
      // event is the last one dispatched, but waiting for the loop to exit must not happen on the
      // loop's own thread. The teardown runs on a thread of its own, not on the lifecycle thread: a
      // start() waiting there for this stop() would sit in front of it.
      final Thread teardown =
          new Thread(() -> completeStop(waitForLoop), "BftMiningCoordinator-stop");
      teardown.setDaemon(true);
      teardown.start();
    } else {
      completeStop(waitForLoop);
    }
  }

  private void completeStop(final boolean waitForLoop) {
    try {
      if (waitForLoop) {
        // Make sure the processor has stopped before shutting down the executors
        try {
          bftProcessor.awaitStop();
        } catch (final InterruptedException e) {
          LOG.debug("Interrupted while waiting for BftProcessor to stop.", e);
          Thread.currentThread().interrupt();
        }
      }
      eventHandler.stop();
      bftExecutors.stop();
    } finally {
      // AERE D-549: cleared even when the teardown throws, or every later start() would wait forever
      synchronized (this) {
        loopSubmitted = false;
        stopInProgress = false;
        notifyAll();
      }
    }
  }

  // AERE D-549: called with the lifecycle lock held, when the body of start() failed half way: back
  // to a clean STOPPED, so that the next start() or stop() finds a coordinator it can handle.
  private void rollBackFailedStart() {
    if (blockAddedObserverId != NOT_REGISTERED) {
      blockchain.removeObserver(blockAddedObserverId);
    }
    bftProcessor.stop();
    eventHandler.stop();
    bftExecutors.stop();
    loopSubmitted = false;
    state.set(State.STOPPED);
  }

  // AERE D-549: lifecycle requests that must not run on the calling thread go to the lifecycle
  // thread; once the coordinator is closed (node shutdown) they are dropped instead of failing the
  // caller (a sync listener inside SyncState).
  private void submitLifecycle(final Runnable task) {
    try {
      lifecycleExecutor.execute(task);
    } catch (final RejectedExecutionException e) {
      LOG.debug("BFT mining coordinator is closed (node shutdown); lifecycle request dropped");
    }
  }

  @Override
  public void subscribe() {
    if (syncState == null) {
      return;
    }
    syncState.subscribeSyncStatus(
        syncStatus -> {
          // AERE D-549: SyncState calls its listeners from the sync threads, from inside
          // replaceSyncTarget(), which is synchronized: a blocking stop() here ran holding the
          // SyncState monitor. The transition runs on the lifecycle thread, in request order.
          submitLifecycle(
              () -> {
                if (syncState.syncTarget().isPresent()
                    || !syncState.isInitialSyncPhaseDone()) {
                  // We're syncing so stop doing other stuff
                  LOG.info("Stopping BFT mining coordinator while we are syncing");
                  stop();
                } else {
                  LOG.info("Starting BFT mining coordinator following sync");
                  enable();
                  start();
                }
              });
        });

    syncState.subscribeCompletionReached(
        new BesuEvents.InitialSyncCompletionListener() {
          @Override
          public void onInitialSyncCompleted() {
            // AERE D-549: off the notifying thread, see subscribeSyncStatus above
            submitLifecycle(
                () -> {
                  LOG.info("Starting BFT mining coordinator following initial sync");
                  enable();
                  start();
                });
          }

          @Override
          public void onInitialSyncRestart() {
            // Nothing to do. The mining coordinator won't be started until
            // sync has completed.
          }
        });
  }

  @Override
  public void awaitStop() throws InterruptedException {
    // AERE D-549: awaitStop() is the node shutdown (Runner.stopServices, after stop()). The
    // coordinator is closed first, so that a start request still queued on the lifecycle thread, or
    // a sync listener firing during the shutdown, cannot restart consensus over storage that is
    // being closed; a cycle such a request may have started in between is stopped again here.
    synchronized (this) {
      closed = true;
    }
    lifecycleExecutor.shutdownNow();
    stop();
    bftExecutors.awaitStop();
  }

  @Override
  public synchronized boolean enable() {
    // AERE D-434 (81a600236a, issue #10877): synchronized with start()/stop() so the multi-step
    // state checks below cannot interleave with a concurrent lifecycle transition.
    // Return true if we're already running or idle, or successfully switch to idle
    // UNINITIALIZED (the initial state) is treated the same as PAUSED here: neither has ever been
    // started (AERE D-549, #10733).
    if (state.get() == State.RUNNING
        || state.get() == State.IDLE
        || state.compareAndSet(State.PAUSED, State.IDLE)
        || state.compareAndSet(State.UNINITIALIZED, State.IDLE)) {
      return true;
    }
    return false;
  }

  @Override
  public synchronized boolean disable() {
    // AERE D-434 (81a600236a, issue #10877): synchronized with start()/stop() so the multi-step
    // state checks below cannot interleave with a concurrent lifecycle transition.
    // UNINITIALIZED (the initial state) is already at rest, same as PAUSED: report success without
    // transitioning, there being nothing to disable (AERE D-549, #10733).
    if (state.get() == State.PAUSED
        || state.get() == State.UNINITIALIZED
        || state.compareAndSet(State.IDLE, State.PAUSED)
        || state.compareAndSet(State.RUNNING, State.PAUSED)) {
      return true;
    }
    return false;
  }

  @Override
  public boolean isMining() {
    return state.get() == State.RUNNING;
  }

  @Override
  public Wei getMinTransactionGasPrice() {
    return blockCreatorFactory.getMinTransactionGasPrice();
  }

  @Override
  public Wei getMinPriorityFeePerGas() {
    return blockCreatorFactory.getMinPriorityFeePerGas();
  }

  @Override
  public Optional<Address> getCoinbase() {
    return Optional.of(blockCreatorFactory.getLocalAddress());
  }

  @Override
  public Optional<Block> createBlock(
      final BlockHeader parentHeader,
      final List<Transaction> transactions,
      final List<BlockHeader> ommers) {
    // One-off block creation has not been implemented
    return Optional.empty();
  }

  @Override
  public Optional<Block> createBlock(final BlockHeader parentHeader, final long timestamp) {
    // One-off block creation has not been implemented
    return Optional.empty();
  }

  @Override
  public void changeTargetGasLimit(final Long targetGasLimit) {
    blockCreatorFactory.changeTargetGasLimit(targetGasLimit);
  }

  @Override
  public void onBlockAdded(final BlockAddedEvent event) {
    if (event.isNewCanonicalHead()) {
      LOG.trace("New canonical head detected");
      eventQueue.add(new NewChainHead(event.getHeader()));
    }
  }

  @Override
  public void removeObserver() {
    blockchain.removeObserver(blockAddedObserverId);
  }
}
