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
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.events.BftEvent;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * AERE D-549 (hyperledger/besu #10733, with one deviation): the BftProcessor shutdown latch belongs
 * to ONE start/stop cycle, awaitStop() waits for a loop that was handed to an executor even if it
 * has not entered run() yet, an event polled while the processor was being stopped is not
 * dispatched, and isEventThread() is true on the loop's own thread only.
 */
public class BftProcessorCycleTest {

  @Test
  @Timeout(20)
  public void awaitStopWaitsForTheCurrentCycleNotTheLastOne() throws Exception {
    final BftEventQueue queue = mock(BftEventQueue.class);
    when(queue.poll(anyLong(), any())).thenReturn(null);
    final BftProcessor processor = new BftProcessor(queue, mock(EventMultiplexer.class));

    // cycle 1: the loop runs, is stopped and exits; its latch is counted down
    processor.start();
    final Thread first = new Thread(processor, "d549-cycle-1");
    first.start();
    processor.stop();
    first.join(5000);
    assertThat(first.isAlive()).isFalse();
    processor.awaitStop();

    // cycle 2: started and stopped before its loop ran; awaitStop() must wait for THIS cycle's
    // loop to exit, not return on the spent latch of cycle 1
    processor.start();
    processor.stop();
    final CountDownLatch returned = new CountDownLatch(1);
    final Thread waiter = awaitingThread(processor, returned);
    waiter.start();
    assertThat(returned.await(2, TimeUnit.SECONDS))
        .as("awaitStop() of the second cycle must wait for the second event loop")
        .isFalse();
    final Thread second = new Thread(processor, "d549-cycle-2");
    second.start();
    assertThat(returned.await(5, TimeUnit.SECONDS))
        .as("awaitStop() returns once the second event loop has exited")
        .isTrue();
    second.join(5000);
    waiter.join(5000);
  }

  @Test
  @Timeout(20)
  public void awaitStopWaitsForASubmittedLoopThatHasNotStartedYet() throws Exception {
    // the deviation from #10733: no early return when the loop has not run yet. A loop handed to
    // the executor but not yet inside run() is exactly the one the teardown must wait for.
    final BftProcessor processor =
        new BftProcessor(mock(BftEventQueue.class), mock(EventMultiplexer.class));
    processor.start();
    processor.stop();
    final CountDownLatch returned = new CountDownLatch(1);
    final Thread waiter = awaitingThread(processor, returned);
    waiter.start();
    assertThat(returned.await(2, TimeUnit.SECONDS))
        .as("awaitStop() must wait for a submitted loop that has not entered run() yet")
        .isFalse();
    final Thread late = new Thread(processor, "d549-late-loop");
    late.start();
    assertThat(returned.await(5, TimeUnit.SECONDS))
        .as("awaitStop() returns once that loop has run and exited")
        .isTrue();
    late.join(5000);
    waiter.join(5000);
  }

  @Test
  @Timeout(20)
  public void anEventPolledWhileStoppingIsNotDispatched() throws Exception {
    final BftEventQueue queue = mock(BftEventQueue.class);
    final EventMultiplexer multiplexer = mock(EventMultiplexer.class);
    final BftProcessor processor = new BftProcessor(queue, multiplexer);
    final BftEvent event = mock(BftEvent.class);
    // stop() lands while the loop is inside poll(): the event handed back by that poll must not be
    // dispatched (a queued BlockTimerExpiry would otherwise seal one more block after shutdown)
    when(queue.poll(anyLong(), any()))
        .thenAnswer(
            invocation -> {
              processor.stop();
              return event;
            });
    processor.start();
    final Thread loop = new Thread(processor, "d549-cycle-3");
    loop.start();
    loop.join(5000);
    assertThat(loop.isAlive()).isFalse();
    verify(multiplexer, never()).handleBftEvent(event);
    processor.awaitStop();
  }

  @Test
  @Timeout(20)
  public void isEventThreadIsTrueOnlyOnTheLoopThread() throws Exception {
    // the coordinator decides on this answer whether a stop()/start() must leave the calling thread
    final BftEventQueue queue = mock(BftEventQueue.class);
    final EventMultiplexer multiplexer = mock(EventMultiplexer.class);
    final BftProcessor processor = new BftProcessor(queue, multiplexer);
    final AtomicReference<Boolean> onLoop = new AtomicReference<>();
    final BftEvent event = mock(BftEvent.class);
    when(queue.poll(anyLong(), any())).thenReturn(event);
    doAnswer(
            invocation -> {
              onLoop.set(processor.isEventThread());
              processor.stop();
              return null;
            })
        .when(multiplexer)
        .handleBftEvent(any());
    processor.start();
    final Thread loop = new Thread(processor, "d549-loop");
    loop.start();
    loop.join(5000);
    assertThat(loop.isAlive()).isFalse();
    assertThat(onLoop.get()).as("isEventThread() is true on the event loop thread").isTrue();
    assertThat(processor.isEventThread())
        .as("isEventThread() is false on any other thread")
        .isFalse();
  }

  private static Thread awaitingThread(final BftProcessor processor, final CountDownLatch returned) {
    final Thread thread =
        new Thread(
            () -> {
              try {
                processor.awaitStop();
              } catch (final InterruptedException e) {
                Thread.currentThread().interrupt();
              }
              returned.countDown();
            },
            "d549-await");
    thread.setDaemon(true);
    return thread;
  }
}
