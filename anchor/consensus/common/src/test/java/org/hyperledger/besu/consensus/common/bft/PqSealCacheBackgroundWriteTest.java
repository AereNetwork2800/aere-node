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

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.lang.management.ManagementFactory;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * D-479 (2026-10-12): the seal file is written OFF the consensus thread, and the files end exactly as the calling
 * thread would have left them.
 *
 * <p>MEASURED FIRST, on chain 2800: at every heard Commit {@code record} rewrote the head file with an fsync in the
 * calling thread, the single QBFT event thread; on the fleet's data volumes one such write costs 6-16 ms (median), and
 * the thread stayed busy 4-9 ms after every Commit against ~1 ms after a Prepare (measured, D-479). The first form
 * of the repair (one FIFO queue) and the second (coalesced against the state WAITING, not the state on DISK; an Error
 * on the writer thread stopped it for good) were refused by the adversarial reviews of the same day; the third bounded
 * the HEIGHTS that wait but not the keys of one height (a Byzantine validator naming a new digest at every Commit made
 * each of them wait, with an fsync), let an Error from {@code execute} leave the drain flag set for good, let a drain
 * nobody runs hold the flag, and let the window frames wait behind heads without a bound. The fourth review passed the
 * fourth form with five minor findings: an Error from {@code execute} reached the consensus thread (where BftProcessor
 * halts mining on any Throwable), the writer thread was made at the first write (in the consensus thread), the
 * notifyAll that ends a drain had no probe, the line about a drain with no step named a cause nobody measured and was
 * not thinned, and the harness could read old results and live tools. This class measures the fifth form. Every test
 * has at least one planted negative in the D-479 harness that turns it red, from the reason written
 * in it:
 *
 * <ol>
 *   <li>{@link #theWriteLeavesTheCallingThread()}: with a writer that only queues, nothing is on disk when {@code
 *       record} returns.
 *   <li>{@link #theFilesHoldTheSameBytesStepByStep()}: run after every call, the writer leaves byte-identical head
 *       file, previous slot and window journal to the calling-thread path, at every step.
 *   <li>{@link #theFilesHoldTheSameBytesWhenCoalesced()}: run only at the end, the same files, the same bytes.
 *   <li>{@link #oneWritePerKeyOfTheLastTwoHeightsWaits()}: 28 heard Commits over 4 blocks with the writer held leave 2
 *       writes waiting (the keys of the last two heights) and run 2.
 *   <li>{@link #aRefusingWriterNeverCostsTheWrite()}: a writer that refuses: the write happens here, as before.
 *   <li>{@link #thePropertyKeepsTheCallingThread()}: {@code aere.pq.sealStore.background=false}.
 *   <li>{@link #theProductionWriterRunsOffTheCallingThread()}: the writer {@code writeInBackground} sets up writes the
 *       head on its own thread, with the bytes the calling thread would have written.
 *   <li>{@link #flushWaitsForTheQueuedWrites()}: {@code flush} returns only when the queued write is on disk.
 *   <li>{@link #aWriteQueuedForAnotherTargetGoesNowhere()}: a write queued before the target changed, and one the
 *       writer already holds when it changes, write nothing anywhere.
 *   <li>{@link #theRoundBoundPathGoesThroughTheWriterStepByStep()}: from H_r - 1 (SEALSTORE-2, recordExtras, the late
 *       window frames of resolvePending), step by step, the same files as the calling thread.
 *   <li>{@link #anErrorInAWriteDoesNotStopTheWriter()}: an Error thrown inside a head write stays in the writer, and the
 *       next height still reaches the disk (flush true).
 *   <li>The queue rules, on {@code writeHead} directly (12a-12d): {@link #aKeyHeardAgainGoesToTheBack()} (A, B, A' at
 *       one height runs B then A'); {@link #theLastKeyKeepsWhatTheFileWouldKeep()} (fewer rows kept out, more rows in,
 *       as many rows kept out below H_fin and in from H_fin); {@link #onlyTheKeysOfTwoHeightsWait()} (the margin, a gap
 *       in the heights, and the files with gaps byte for byte); {@link #aLowerHeightBehindAHigherOneIsNotWritten()}.
 *   <li>{@link #disablePersistenceWritesWhatWaits()}: with a late writer, the file exists when disable returns.
 *   <li>{@link #enablePersistenceWritesWhatWaitsIntoTheOldTargetFirst()}: the same for a new target: the old one gets
 *       the write, the new one nothing.
 *   <li>{@link #clearDropsWhatWaits()}: a write put before clear() does not land after it.
 *   <li>{@link #aDrainOfAnEarlierEpochStops()}: a drain started before the epoch moved does not take the writes of the
 *       new one.
 *   <li>Third review, the keys of one height (rule d): {@link #distinctKeysAtOneHeightLeaveTwoWritesWaiting()} (a flood
 *       of digests at one height through {@code record}: two writes wait, the head and the previous slot end as on the
 *       calling thread); {@link #theFirstKeyOfAHeightStaysBesideTheNewest()} (A, B, C, D at one height runs A then D).
 *   <li>Third and fourth review, the drain flag: {@link #anErrorFromExecuteDoesNotLeaveTheFlagSet()} (fourth review:
 *       an Error from execute is a refusal, the write is done on the spot and the Error does not reach the caller; the
 *       next write goes to the writer and is drained); {@link #aDrainLeftWithoutAWorkerIsScheduledAgain()} (a drain the
 *       executor never runs is replaced after the threshold, not before).
 *   <li>Third review, the window frames: {@link #windowFramesDoNotWaitBehindHeadsThatKeepComing()} (one frame after
 *       every head write); {@link #theWindowFramesThatWaitAreBounded()} (at most the retention window, the oldest go,
 *       counted).
 *   <li>Third review, the epoch guards of the four writes form 3 left without a probe, each with the target moved
 *       while the writer holds that very write: {@link #aRoundBoundWriteTheWriterTookGoesNowhere()} (SEALSTORE-2 from
 *       {@code record}), {@link #anExtrasWriteTheWriterTookGoesNowhere()} ({@code recordExtras}), {@link
 *       #aWindowFrameTheWriterTookGoesNowhere()} (the frame from {@code record}), {@link
 *       #aLateFrameTheWriterTookGoesNowhere()} (the late frame from {@code resolvePending}).
 *   <li>Fourth review: {@link #theWriterThreadIsStartedByWriteInBackground()} (the writer thread exists when
 *       writeInBackground returns, before any write, and runs the first head write); {@link
 *       #anErrorFromExecuteIsWrittenHereWithNoLockHeld()} (the write done on the spot holds no lock of the store, and
 *       four writers, a reader and clear() at once, with every other execute throwing, end with no deadlock and no
 *       Error at a caller); {@link #flushReturnsWhenTheQueueEmptiesNotAtItsDeadline()} (within twice a delayed
 *       write); {@link #aWriterThatTakesNoStepIsNamedForWhatWasMeasured()} (a writer alive but slow: the line says
 *       what was measured and the state of the thread read, and is written at the 1st, 2nd, 4th... event only).
 * </ol>
 *
 * <p>NOT MEASURED here: the gain on the chain (the D-479 harness measures it on a network after deployment), the cost of
 * the clean-stop flush on a real JVM stop (a shutdown hook is not driven from a unit test), a data race on the
 * snapshots (they are taken under the map lock; a race is not something a deterministic test can show), the window
 * between a write's epoch check and its read of the target (a thread stalled there for the whole bounded flush), a real
 * OutOfMemoryError from a real executor (the probes throw a planted Error from {@code execute}, and lose a drain on
 * purpose, as a dead writer thread with no replacement would), a drain done on the spot beside one an executor still
 * runs (it needs execute to fail while the writer thread is alive and taking writes), the absence of every deadlock
 * (the concurrent probe shows none in its run and that the write on the spot holds no lock; it is not a proof over all
 * interleavings), and what a restart loses when window frames are dropped in a real stall.
 */
public class PqSealCacheBackgroundWriteTest {

  private static final long CHAIN_ID = 2_800L;

  /** Heights below any 1(b) round-bound height (no configuration is armed): the SEALSTORE-1 head file. */
  private static final long FIRST = 50_000L;

  private static final int HEIGHTS = 4;

  private static final int VALIDATORS = 7;

  /** The threshold of a drain nobody runs, as production has it (read before any probe lowers it). */
  private static final long STUCK_AS_SHIPPED = PqSealCache.stuckDrainNanos;

  @TempDir private Path tmp;

  private final PqSealCache cache = PqSealCache.instance();

  @BeforeEach
  public void setUp() {
    PqSealCache.beforeHeadWriteForTesting = null;
    PqSealCache.beforeWindowWriteForTesting = null;
    PqSealCache.stuckDrainNanos = STUCK_AS_SHIPPED;
    System.clearProperty(PqSealCache.PROPERTY_BACKGROUND);
    System.clearProperty(PqSealStore.PROPERTY_FSYNC);
    PqAnchorProducer.useConfigForTesting(null);
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
    cache.disablePersistence();
    cache.clear();
  }

  @AfterEach
  public void tearDown() {
    PqSealCache.beforeHeadWriteForTesting = null;
    PqSealCache.beforeWindowWriteForTesting = null;
    PqSealCache.stuckDrainNanos = STUCK_AS_SHIPPED;
    System.clearProperty(PqSealCache.PROPERTY_BACKGROUND);
    cache.disablePersistence();
    cache.clear();
    System.clearProperty(PqSealStore.PROPERTY_FSYNC);
    PqAnchorProducer.useConfigForTesting(null);
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
  }

  private static Hash hashOf(final long n) {
    return Hash.hash(Bytes.ofUnsignedLong(n));
  }

  /** A seal with deterministic bytes, distinct per (index, height, salt); nothing judges it below H_fin. */
  private static FalconSeal seal(final int index, final long n, final int salt) {
    final byte[] b = new byte[650];
    for (int i = 0; i < b.length; i++) {
      b[i] = (byte) (index * 31L + n * 7 + salt * 13L + i);
    }
    return new FalconSeal(index, Bytes.wrap(b));
  }

  /** What QbftRound does: at every heard Commit, every seal heard so far for the block. One Runnable per call. */
  private List<Runnable> callsAt(final long... heights) {
    final List<Runnable> out = new ArrayList<>();
    for (final long h : heights) {
      final List<FalconSeal> soFar = new ArrayList<>();
      for (int i = 0; i < VALIDATORS; i++) {
        soFar.add(seal(i, h, 0));
        final List<FalconSeal> snapshot = List.copyOf(soFar);
        out.add(() -> cache.record(h, hashOf(h), 0, snapshot));
      }
    }
    return out;
  }

  /** {@link #HEIGHTS} consecutive heights from {@link #FIRST}. */
  private List<Runnable> calls() {
    final long[] heights = new long[HEIGHTS];
    for (int i = 0; i < HEIGHTS; i++) {
      heights[i] = FIRST + i;
    }
    return callsAt(heights);
  }

  /** Every regular file under the data directory, by relative path, with its bytes. */
  private static Map<String, Bytes> filesUnder(final Path dir) throws Exception {
    final Map<String, Bytes> out = new TreeMap<>();
    try (Stream<Path> walk = Files.walk(dir)) {
      for (final Path p : walk.filter(Files::isRegularFile).toList()) {
        out.put(dir.relativize(p).toString().replace('\\', '/'), Bytes.wrap(Files.readAllBytes(p)));
      }
    }
    return out;
  }

  /** The files after each call, written in the calling thread (the behaviour before D-479). */
  private List<Map<String, Bytes>> inlineTrace(final Path dir, final List<Runnable> calls, final Runnable armJudge)
      throws Exception {
    cache.enablePersistence(dir, CHAIN_ID);
    armJudge.run();
    final List<Map<String, Bytes>> trace = new ArrayList<>();
    for (final Runnable c : calls) {
      c.run();
      trace.add(filesUnder(dir));
    }
    cache.disablePersistence();
    cache.clear();
    return trace;
  }

  /**
   * The head file's bytes as a probe polling a RUNNING writer sees them, empty when it is not there. The writer rotates
   * it (D-330: the head moves to the previous slot, then a new head is renamed into place), so between the two it can be
   * gone for a moment; a poll that read it with a bare readAllBytes raced the writer (seen on the laptop, 2026-10-12,
   * as a NoSuchFileException under the fara-coalescenta planting, which makes the writer rotate fourteen times).
   */
  private static Bytes headBytesWhileWriting(final Path head) throws java.io.IOException {
    try {
      return Files.isRegularFile(head) ? Bytes.wrap(Files.readAllBytes(head)) : Bytes.EMPTY;
    } catch (final java.nio.file.NoSuchFileException rotating) {
      return Bytes.EMPTY;
    }
  }

  /** A writer that only queues; the probe decides when what it holds runs (in the probe's own thread). */
  private static final class Held implements Executor {
    private final List<Runnable> tasks = new ArrayList<>();

    @Override
    public void execute(final Runnable r) {
      tasks.add(r);
    }

    void runAll() {
      while (!tasks.isEmpty()) {
        tasks.remove(0).run();
      }
    }
  }

  /** A writer that runs each task on a thread of its own after 300 ms; the probe joins every thread it started. */
  private static final class Late implements Executor {
    private final List<Thread> threads = new ArrayList<>();

    @Override
    public synchronized void execute(final Runnable r) {
      final Thread t =
          new Thread(
              () -> {
                try {
                  Thread.sleep(300);
                } catch (final InterruptedException e) {
                  Thread.currentThread().interrupt();
                }
                r.run();
              },
              "late-writer");
      threads.add(t);
      t.start();
    }

    private synchronized List<Thread> started() {
      return List.copyOf(threads);
    }

    void joinAll() throws InterruptedException {
      for (final Thread t : started()) {
        t.join(10_000L);
        assertThat(t.isAlive()).describedAs("the control: the late writer thread ended").isFalse();
      }
    }
  }

  /** The Error a probe plants in a head write: a plain Error, not one the JVM or JUnit treats in a special way. */
  private static final class PlantedError extends Error {
    private static final long serialVersionUID = 1L;

    PlantedError() {
      super("planted by the probe: an Error inside a head write");
    }
  }

  /** 12a-12d: a head write that only notes its tag, so the order the writer runs them is what the probe reads. */
  private static Runnable tagged(final List<String> ran, final String tag) {
    return () -> ran.add(tag);
  }

  /**
   * 12b: arms H_fin for the queue rule only. {@link PqSealCache#judgeGoverns} reads nothing but the height; the
   * identity {@link AerePqFinality#install} requires is installed with one epoch and no registry, which nothing in this
   * probe reads (writeHead is called directly, with writes that only note a tag).
   */
  private static void armFinalityAt(final long hFin) {
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(1L, null);
    AerePqIdentity.install(new AerePqIdentity.Config(1L, epochs, 1L));
    AerePqFinality.install(hFin, CHAIN_ID, (h, i, m, s) -> false);
    assertThat(PqSealCache.judgeGoverns(hFin)).describedAs("the control: H_fin is armed").isTrue();
    assertThat(PqSealCache.judgeGoverns(hFin - 1)).describedAs("the control: below H_fin nothing changed").isFalse();
  }

  /** The head file and the previous slot only (the window journal left out): what D-330 restores from. */
  private static Map<String, Bytes> headFiles(final Map<String, Bytes> files) {
    final Map<String, Bytes> out = new TreeMap<>();
    for (final String name : List.of(PqSealStore.FILE_NAME, PqSealStore.PREVIOUS_FILE_NAME)) {
      if (files.containsKey(name)) {
        out.put(name, files.get(name));
      }
    }
    return out;
  }

  /** The window journal only (every file in a subdirectory of the data directory). */
  private static Map<String, Bytes> windowFiles(final Map<String, Bytes> files) {
    final Map<String, Bytes> out = new TreeMap<>();
    files.forEach(
        (name, bytes) -> {
          if (name.contains("/")) {
            out.put(name, bytes);
          }
        });
    return out;
  }

  /** The files once every call ran in the calling thread (the behaviour before D-479), nothing traced in between. */
  private Map<String, Bytes> inlineFinal(final Path dir, final List<Runnable> calls) throws Exception {
    cache.enablePersistence(dir, CHAIN_ID);
    calls.forEach(Runnable::run);
    final Map<String, Bytes> files = filesUnder(dir);
    cache.disablePersistence();
    cache.clear();
    return files;
  }

  /** A digest a Byzantine validator names at height n, distinct per i and from every honest hash. */
  private static Hash garbage(final long n, final int i) {
    return Hash.hash(Bytes.concatenate(Bytes.of(2), Bytes.ofUnsignedLong(n), Bytes.ofUnsignedInt(i)));
  }

  /** From H_r - 1 the store keys on (hash, round) and writes SEALSTORE-2; nothing else is armed. */
  private static void armRoundBound() {
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, 1_000L, Map.of(1_000L, 0, 1_010L, 3), OptionalInt.empty(), false)
            .withAnchorV2Block(1_005L)
            .withCommitRoundBlock(FIRST - 100L));
  }

  /** Every heard seal verifies (as in the round-bound step-by-step probe): the SEALSTORE-2 rows are written. */
  private void acceptEverySeal() {
    cache.judgeWith((h, hash, r, wire, i, sig) -> true);
  }

  /** Moves the persistence target to {@code to} the first time the hook runs; the flag says it did. */
  private AtomicBoolean moveOnce(final Path to) {
    final AtomicBoolean moved = new AtomicBoolean();
    final Runnable move =
        () -> {
          if (moved.compareAndSet(false, true)) {
            cache.enablePersistence(to, CHAIN_ID);
          }
        };
    PqSealCache.beforeHeadWriteForTesting = move;
    PqSealCache.beforeWindowWriteForTesting = null;
    return moved;
  }

  /** As {@link #moveOnce}, on the window frames' hook. */
  private AtomicBoolean moveOnceAtAWindowFrame(final Path to) {
    final AtomicBoolean moved = new AtomicBoolean();
    PqSealCache.beforeHeadWriteForTesting = null;
    PqSealCache.beforeWindowWriteForTesting =
        () -> {
          if (moved.compareAndSet(false, true)) {
            cache.enablePersistence(to, CHAIN_ID);
          }
        };
    return moved;
  }

  @Test
  public void theWriteLeavesTheCallingThread() throws Exception {
    final Path dir = Files.createDirectories(tmp.resolve("queued"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Held held = new Held();
    cache.writeWith(held);
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    assertThat(Files.exists(PqSealStore.fileIn(dir)))
        .describedAs("nothing is written in the calling thread: the write went to the writer")
        .isFalse();
    held.runAll();
    assertThat(Files.exists(PqSealStore.fileIn(dir)))
        .describedAs("the handed-over write lands when the writer runs it")
        .isTrue();
  }

  @Test
  public void theFilesHoldTheSameBytesStepByStep() throws Exception {
    final List<Runnable> calls = calls();
    final List<Map<String, Bytes>> before =
        inlineTrace(Files.createDirectories(tmp.resolve("inline")), calls, () -> {});
    assertThat(before.get(before.size() - 1))
        .describedAs("the control: the calling thread wrote a head file and a previous slot")
        .containsKeys(PqSealStore.FILE_NAME, PqSealStore.PREVIOUS_FILE_NAME);
    assertThat(before.get(before.size() - 1).keySet().stream().filter(k -> k.contains("/")).count())
        .describedAs("the control: the window journal has at least one segment")
        .isPositive();
    final Path dir = Files.createDirectories(tmp.resolve("through-the-writer"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Held held = new Held();
    cache.writeWith(held);
    for (int i = 0; i < calls.size(); i++) {
      calls.get(i).run();
      held.runAll();
      assertThat(filesUnder(dir))
          .describedAs("after call %d: the same files, the same bytes, through the writer, step by step", i)
          .isEqualTo(before.get(i));
    }
  }

  @Test
  public void theFilesHoldTheSameBytesWhenCoalesced() throws Exception {
    final List<Runnable> calls = calls();
    final List<Map<String, Bytes>> before =
        inlineTrace(Files.createDirectories(tmp.resolve("inline")), calls, () -> {});
    final Path dir = Files.createDirectories(tmp.resolve("coalesced"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Held held = new Held();
    cache.writeWith(held);
    calls.forEach(Runnable::run);
    held.runAll();
    assertThat(filesUnder(dir))
        .describedAs("coalesced: the same files, the same bytes at the end, previous slot included")
        .isEqualTo(before.get(before.size() - 1));
  }

  @Test
  public void oneWritePerKeyOfTheLastTwoHeightsWaits() throws Exception {
    final Path dir = Files.createDirectories(tmp.resolve("held"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Held held = new Held();
    cache.writeWith(held);
    final List<Runnable> calls = calls();
    calls.forEach(Runnable::run);
    assertThat(cache.pendingHeadCount())
        .describedAs(
            "one waiting write per key of the last two heights: %d heard Commits over %d blocks", calls.size(), HEIGHTS)
        .isEqualTo(2);
    final long before = cache.headWritesRun();
    held.runAll();
    assertThat(cache.headWritesRun() - before)
        .describedAs("one waiting write per key of the last two heights: the writer ran two head writes")
        .isEqualTo(2L);
  }

  @Test
  public void aRefusingWriterNeverCostsTheWrite() throws Exception {
    final Path dir = Files.createDirectories(tmp.resolve("refused"));
    cache.enablePersistence(dir, CHAIN_ID);
    cache.writeWith(
        task -> {
          throw new RejectedExecutionException("the writer refuses (planted in the probe)");
        });
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    assertThat(Files.exists(PqSealStore.fileIn(dir)))
        .describedAs("a refused write runs in the calling thread, as before")
        .isTrue();
  }

  @Test
  public void thePropertyKeepsTheCallingThread() {
    System.setProperty(PqSealCache.PROPERTY_BACKGROUND, "false");
    cache.writeInBackground();
    assertThat(cache.writesInBackground())
        .describedAs("aere.pq.sealStore.background=false keeps the writes in the calling thread")
        .isFalse();
    System.clearProperty(PqSealCache.PROPERTY_BACKGROUND);
    cache.writeInBackground();
    assertThat(cache.writesInBackground()).describedAs("without the property, a background writer").isTrue();
    cache.disablePersistence();
    assertThat(cache.writesInBackground()).describedAs("disablePersistence stops the writer").isFalse();
  }

  @Test
  public void theProductionWriterRunsOffTheCallingThread() throws Exception {
    final List<Runnable> calls = calls();
    final List<Map<String, Bytes>> before =
        inlineTrace(Files.createDirectories(tmp.resolve("inline-head")), calls, () -> {});
    final Bytes expected = before.get(before.size() - 1).get(PqSealStore.FILE_NAME);
    final Path dir = Files.createDirectories(tmp.resolve("background"));
    cache.enablePersistence(dir, CHAIN_ID);
    cache.writeInBackground();
    calls.forEach(Runnable::run);
    final Path head = PqSealStore.fileIn(dir);
    Bytes seen = Bytes.EMPTY;
    for (int i = 0; i < 1000 && !expected.equals(seen); i++) {
      Thread.sleep(10);
      seen = headBytesWhileWriting(head);
    }
    assertThat(seen)
        .describedAs("the production writer wrote the head file the calling thread would have written")
        .isEqualTo(expected);
    assertThat(cache.lastHeadWriteThread())
        .describedAs("the head was written by the background writer thread, not the calling one")
        .isEqualTo("aere-pq-seal-writer");
  }

  @Test
  public void flushWaitsForTheQueuedWrites() throws Exception {
    final Path dir = Files.createDirectories(tmp.resolve("flushed"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Late late = new Late();
    cache.writeWith(late);
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    final boolean flushed = cache.flush(10_000L);
    final boolean written = Files.exists(PqSealStore.fileIn(dir));
    late.joinAll();
    assertThat(flushed).describedAs("flush returns true once nothing waits").isTrue();
    assertThat(written).describedAs("flush returns only when the queued write is on disk").isTrue();
  }

  @Test
  public void aWriteQueuedForAnotherTargetGoesNowhere() throws Exception {
    final Path first = Files.createDirectories(tmp.resolve("first"));
    final Path second = Files.createDirectories(tmp.resolve("second"));
    cache.enablePersistence(first, CHAIN_ID);
    final Held held = new Held();
    cache.writeWith(held);
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    // the writer never runs before the target changes: the bounded flush of enablePersistence runs out
    cache.enablePersistence(second, CHAIN_ID);
    held.runAll();
    assertThat(Files.exists(PqSealStore.fileIn(second)))
        .describedAs("a write queued for another target goes nowhere: nothing in the new data directory")
        .isFalse();
    assertThat(Files.exists(PqSealStore.fileIn(first)))
        .describedAs("a write queued for another target goes nowhere: nor in the old one (the flush ran out)")
        .isFalse();
    // the write is already in the writer's hands when the target changes: its own epoch keeps it out
    final Path third = Files.createDirectories(tmp.resolve("third"));
    final Path fourth = Files.createDirectories(tmp.resolve("fourth"));
    cache.enablePersistence(third, CHAIN_ID);
    cache.record(FIRST + 1, hashOf(FIRST + 1), 0, List.of(seal(0, FIRST + 1, 0)));
    final AtomicBoolean moved = new AtomicBoolean();
    PqSealCache.beforeHeadWriteForTesting =
        () -> {
          if (moved.compareAndSet(false, true)) {
            cache.enablePersistence(fourth, CHAIN_ID);
          }
        };
    held.runAll();
    assertThat(moved.get())
        .describedAs("the control: the target moved while the writer held the write")
        .isTrue();
    assertThat(Files.exists(PqSealStore.fileIn(fourth)))
        .describedAs("a write the writer already took goes nowhere when the target moves: nothing in the new one")
        .isFalse();
    assertThat(Files.exists(PqSealStore.fileIn(third)))
        .describedAs("a write the writer already took goes nowhere when the target moves: nor in the old one")
        .isFalse();
  }

  @Test
  public void theRoundBoundPathGoesThroughTheWriterStepByStep() throws Exception {
    // from H_r - 1 the store keys on (hash, round), writes SEALSTORE-2 and SEALWINDOW-2; nothing else is armed
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, 1_000L, Map.of(1_000L, 0, 1_010L, 3), OptionalInt.empty(), false)
            .withAnchorV2Block(1_005L)
            .withCommitRoundBlock(FIRST - 100L));
    final long n = FIRST;
    final Hash digest = Hash.hash(Bytes.fromHexString("0xd1"));
    final Address author = Address.fromHexString("0x00000000000000000000000000000000000000a1");
    final byte slh = SealSchemes.SLH_DSA_128S.wireId();
    final List<FalconSeal> four = new ArrayList<>();
    final List<SchemeSeal> extras = new ArrayList<>();
    final List<FalconSeal> seven = new ArrayList<>();
    for (int i = 0; i < VALIDATORS; i++) {
      if (i < 4) {
        four.add(seal(i, n, 0));
        extras.add(new SchemeSeal(slh, i, Bytes.wrap(new byte[] {(byte) i, 1, 2, 3})));
      }
      seven.add(seal(i, n, 0));
    }
    final List<FalconSeal> round1 = List.of(seal(0, n, 1), seal(1, n, 1), seal(2, n, 1));
    final List<Runnable> calls =
        List.of(
            () -> cache.record(n, hashOf(n), 0, four),
            () -> cache.recordExtras(n, hashOf(n), 0, extras),
            () -> cache.record(n, hashOf(n), 0, seven),
            () -> cache.record(n + 1, hashOf(n + 1), 0, List.of(seal(0, n + 1, 0), seal(1, n + 1, 0))),
            () -> cache.recordPendingRound(n, digest, 1, author, round1, List.of()),
            () -> cache.resolvePending(n, hashOf(n), r -> digest));
    final Runnable acceptAll = () -> cache.judgeWith((h, hash, r, wire, i, sig) -> true);
    final List<Map<String, Bytes>> before =
        inlineTrace(Files.createDirectories(tmp.resolve("inline-rounds")), calls, acceptAll);
    assertThat(before.get(1))
        .describedAs("the control: recordExtras rewrote the SEALSTORE-2 head file")
        .isNotEqualTo(before.get(0));
    assertThat(before.get(5))
        .describedAs("the control: resolvePending appended a late window frame")
        .isNotEqualTo(before.get(4));
    final Path dir = Files.createDirectories(tmp.resolve("rounds-through-the-writer"));
    cache.enablePersistence(dir, CHAIN_ID);
    acceptAll.run();
    final Held held = new Held();
    cache.writeWith(held);
    for (int i = 0; i < calls.size(); i++) {
      calls.get(i).run();
      held.runAll();
      assertThat(filesUnder(dir))
          .describedAs("round-bound, after call %d: the same files, the same bytes, through the writer, step by step", i)
          .isEqualTo(before.get(i));
    }
  }

  @Test
  public void anErrorInAWriteDoesNotStopTheWriter() throws Exception {
    final List<Runnable> calls =
        List.of(
            () -> cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0))),
            () -> cache.record(FIRST + 1, hashOf(FIRST + 1), 0, List.of(seal(0, FIRST + 1, 0))));
    final List<Map<String, Bytes>> before =
        inlineTrace(Files.createDirectories(tmp.resolve("inline-error")), calls, () -> {});
    final Bytes expected = before.get(1).get(PqSealStore.FILE_NAME);
    final Path dir = Files.createDirectories(tmp.resolve("error"));
    cache.enablePersistence(dir, CHAIN_ID);
    cache.writeInBackground();
    final AtomicBoolean thrown = new AtomicBoolean();
    PqSealCache.beforeHeadWriteForTesting =
        () -> {
          if (thrown.compareAndSet(false, true)) {
            throw new PlantedError();
          }
        };
    boolean reachedTheCaller = false;
    try {
      calls.get(0).run();
    } catch (final PlantedError e) {
      reachedTheCaller = true;
    }
    assertThat(reachedTheCaller).describedAs("an Error in a write stays in the writer thread").isFalse();
    calls.get(1).run();
    assertThat(cache.flush(10_000L))
        .describedAs("an Error in one write does not stop the writer: flush returns true once the next height is written")
        .isTrue();
    final Path head = PqSealStore.fileIn(dir);
    Bytes seen = Bytes.EMPTY;
    for (int i = 0; i < 1000 && !expected.equals(seen); i++) {
      seen = headBytesWhileWriting(head);
      if (!expected.equals(seen)) {
        Thread.sleep(10);
      }
    }
    assertThat(seen)
        .describedAs("an Error in one write does not stop the writer: the next height reaches the disk")
        .isEqualTo(expected);
    // read only now: the writer ran the first height before the second, which is on disk; read right after flush, the
    // control depended on flush having waited, and went red under a planting that is about flush, not about the Error
    assertThat(thrown.get()).describedAs("the control: the planted Error was thrown in a head write").isTrue();
  }

  @Test
  public void aKeyHeardAgainGoesToTheBack() {
    final Held held = new Held();
    cache.writeWith(held);
    final List<String> ran = new ArrayList<>();
    cache.writeHead(FIRST, hashOf(1), 5, tagged(ran, "A"));
    cache.writeHead(FIRST, hashOf(2), 1, tagged(ran, "B"));
    cache.writeHead(FIRST, hashOf(1), 3, tagged(ran, "A'"));
    held.runAll();
    assertThat(ran)
        .describedAs(
            "a key heard again goes to the back, whatever its rows: the calling thread wrote B over A, then A' over B")
        .containsExactly("B", "A'");
  }

  @Test
  public void theLastKeyKeepsWhatTheFileWouldKeep() {
    final Held held = new Held();
    cache.writeWith(held);
    final List<String> ran = new ArrayList<>();
    cache.writeHead(FIRST, hashOf(FIRST), 5, tagged(ran, "K5"));
    cache.writeHead(FIRST, hashOf(FIRST), 3, tagged(ran, "K3"));
    held.runAll();
    assertThat(ran)
        .describedAs("a state with fewer rows than the one waiting for its key is not written")
        .containsExactly("K5");
    ran.clear();
    cache.writeHead(FIRST + 1, hashOf(FIRST + 1), 3, tagged(ran, "L3"));
    cache.writeHead(FIRST + 1, hashOf(FIRST + 1), 4, tagged(ran, "L4"));
    held.runAll();
    assertThat(ran)
        .describedAs("a state with more rows replaces the one waiting for its key")
        .containsExactly("L4");
    ran.clear();
    cache.writeHead(FIRST + 2, hashOf(FIRST + 2), 3, tagged(ran, "M3"));
    cache.writeHead(FIRST + 2, hashOf(FIRST + 2), 3, tagged(ran, "M3b"));
    held.runAll();
    assertThat(ran)
        .describedAs("below H_fin a state with as many rows is not written: the calling thread skips it")
        .containsExactly("M3");
    ran.clear();
    final long hFin = FIRST + 100;
    armFinalityAt(hFin);
    cache.writeHead(hFin, hashOf(hFin), 3, tagged(ran, "P3"));
    cache.writeHead(hFin, hashOf(hFin), 3, tagged(ran, "P3b"));
    held.runAll();
    assertThat(ran)
        .describedAs("from H_fin a state with as many rows replaces the one waiting: the file is rewritten then")
        .containsExactly("P3b");
  }

  @Test
  public void onlyTheKeysOfTwoHeightsWait() throws Exception {
    final List<Runnable> gaps = callsAt(FIRST + 20, FIRST + 23, FIRST + 27);
    final List<Map<String, Bytes>> inline =
        inlineTrace(Files.createDirectories(tmp.resolve("inline-gaps")), gaps, () -> {});
    assertThat(inline.get(inline.size() - 1))
        .describedAs("the control: with gaps the calling thread wrote a head file and a previous slot")
        .containsKeys(PqSealStore.FILE_NAME, PqSealStore.PREVIOUS_FILE_NAME);
    final Held held = new Held();
    cache.writeWith(held);
    final List<String> ran = new ArrayList<>();
    for (long n = FIRST; n < FIRST + 4; n++) {
      cache.writeHead(n, hashOf(n), 1, tagged(ran, "h" + (n - FIRST)));
    }
    assertThat(cache.pendingHeadCount())
        .describedAs("only the keys of two heights wait: the head and the one below it")
        .isEqualTo(2);
    held.runAll();
    assertThat(ran)
        .describedAs("only the keys of two heights wait: the writer ran the head and the one below it")
        .containsExactly("h2", "h3");
    ran.clear();
    cache.writeHead(FIRST + 10, hashOf(FIRST + 10), 1, tagged(ran, "g10"));
    cache.writeHead(FIRST + 13, hashOf(FIRST + 13), 1, tagged(ran, "g13"));
    cache.writeHead(FIRST + 17, hashOf(FIRST + 17), 1, tagged(ran, "g17"));
    held.runAll();
    assertThat(ran)
        .describedAs("a gap in the heights: the highest height below the head still waits, for the previous slot")
        .containsExactly("g13", "g17");
    final Path dir = Files.createDirectories(tmp.resolve("gaps"));
    cache.enablePersistence(dir, CHAIN_ID);
    gaps.forEach(Runnable::run);
    held.runAll();
    assertThat(filesUnder(dir))
        .describedAs("heights with gaps, run only at the end: the same files, the same bytes, previous slot included")
        .isEqualTo(inline.get(inline.size() - 1));
  }

  @Test
  public void aLowerHeightBehindAHigherOneIsNotWritten() {
    final Held held = new Held();
    cache.writeWith(held);
    final List<String> ran = new ArrayList<>();
    cache.writeHead(FIRST, hashOf(1), 2, tagged(ran, "A"));
    cache.writeHead(FIRST + 1, hashOf(3), 2, tagged(ran, "C"));
    cache.writeHead(FIRST, hashOf(1), 3, tagged(ran, "A'"));
    held.runAll();
    assertThat(ran)
        .describedAs("a height below one that waits is not written: by then the file holds the higher one")
        .containsExactly("A", "C");
  }

  @Test
  public void disablePersistenceWritesWhatWaits() throws Exception {
    final Path dir = Files.createDirectories(tmp.resolve("disabled"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Late late = new Late();
    cache.writeWith(late);
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    cache.disablePersistence();
    final boolean written = Files.exists(PqSealStore.fileIn(dir));
    late.joinAll();
    assertThat(written).describedAs("disablePersistence writes what waits before it returns").isTrue();
  }

  @Test
  public void enablePersistenceWritesWhatWaitsIntoTheOldTargetFirst() throws Exception {
    final Path first = Files.createDirectories(tmp.resolve("old-target"));
    final Path second = Files.createDirectories(tmp.resolve("new-target"));
    cache.enablePersistence(first, CHAIN_ID);
    final Late late = new Late();
    cache.writeWith(late);
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    cache.enablePersistence(second, CHAIN_ID);
    final boolean inFirst = Files.exists(PqSealStore.fileIn(first));
    final boolean inSecond = Files.exists(PqSealStore.fileIn(second));
    late.joinAll();
    assertThat(inFirst)
        .describedAs("enablePersistence writes what waits into the target it was queued for, first")
        .isTrue();
    assertThat(inSecond)
        .describedAs("enablePersistence writes what waits into the target it was queued for: nothing in the new one")
        .isFalse();
  }

  @Test
  public void clearDropsWhatWaits() throws Exception {
    final Path dir = Files.createDirectories(tmp.resolve("cleared"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Held held = new Held();
    cache.writeWith(held);
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    final Map<String, Bytes> beforeClear = filesUnder(dir);
    // the writer never runs before clear(): its bounded flush runs out
    cache.clear();
    held.runAll();
    assertThat(filesUnder(dir))
        .describedAs("a write put before clear() does not land after it")
        .isEqualTo(beforeClear);
  }

  @Test
  public void aDrainOfAnEarlierEpochStops() throws Exception {
    final Path first = Files.createDirectories(tmp.resolve("epoch-first"));
    final Path second = Files.createDirectories(tmp.resolve("epoch-second"));
    cache.enablePersistence(first, CHAIN_ID);
    final Held old = new Held();
    cache.writeWith(old);
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    // the flush runs out: old keeps the drain of the earlier epoch
    cache.enablePersistence(second, CHAIN_ID);
    final Held current = new Held();
    cache.writeWith(current);
    cache.record(FIRST + 1, hashOf(FIRST + 1), 0, List.of(seal(0, FIRST + 1, 0)));
    final Map<String, Bytes> beforeOld = filesUnder(second);
    old.runAll();
    assertThat(filesUnder(second))
        .describedAs("a drain of an earlier epoch stops: it leaves the writes of the new one to their own drain")
        .isEqualTo(beforeOld);
    current.runAll();
    assertThat(Files.exists(PqSealStore.fileIn(second)))
        .describedAs("the control: the drain of the new epoch writes them")
        .isTrue();
  }

  @Test
  public void distinctKeysAtOneHeightLeaveTwoWritesWaiting() throws Exception {
    // no fsync: the property changes no rule, and the calling-thread run below writes the head FLOOD + 14 times
    System.setProperty(PqSealStore.PROPERTY_FSYNC, "false");
    final int flood = 300;
    final long n = FIRST;
    final List<Runnable> below = new ArrayList<>();
    for (int i = 0; i < VALIDATORS; i++) {
      final List<FalconSeal> one = List.of(seal(i, n - 1, 0));
      below.add(() -> cache.record(n - 1, hashOf(n - 1), 0, one));
    }
    final List<Runnable> atN = new ArrayList<>();
    // a Byzantine validator names a new digest at every Commit it sends at height n (QbftRound records the seals of a
    // Commit heard before the proposal under the Commit's own digest), then the honest Commits of the decided block
    for (int g = 0; g < flood; g++) {
      final Hash digest = garbage(n, g);
      final List<FalconSeal> one = List.of(seal(VALIDATORS + 2, n, g));
      atN.add(() -> cache.record(n, digest, 0, one));
    }
    for (int i = 0; i < VALIDATORS; i++) {
      final List<FalconSeal> one = List.of(seal(i, n, 0));
      atN.add(() -> cache.record(n, hashOf(n), 0, one));
    }
    final List<Runnable> all = new ArrayList<>(below);
    all.addAll(atN);
    final Map<String, Bytes> inline = inlineFinal(Files.createDirectories(tmp.resolve("inline-flood")), all);
    assertThat(headFiles(inline))
        .describedAs("the control: the calling thread ended with a head file and a previous slot")
        .containsKeys(PqSealStore.FILE_NAME, PqSealStore.PREVIOUS_FILE_NAME);
    final Path dir = Files.createDirectories(tmp.resolve("flood"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Held held = new Held();
    cache.writeWith(held);
    below.forEach(Runnable::run);
    held.runAll();
    atN.forEach(Runnable::run);
    assertThat(cache.pendingHeadCount())
        .describedAs(
            "%d distinct keys at one height: two writes of it wait, the first and the newest", flood + 1)
        .isEqualTo(2);
    final long ran = cache.headWritesRun();
    held.runAll();
    assertThat(cache.headWritesRun() - ran)
        .describedAs("%d distinct keys at one height: the writer ran two head writes for it", flood + 1)
        .isEqualTo(2L);
    assertThat(headFiles(filesUnder(dir)))
        .describedAs("a flood at one height: the head file and the previous slot end as on the calling thread")
        .isEqualTo(headFiles(inline));
  }

  @Test
  public void theFirstKeyOfAHeightStaysBesideTheNewest() {
    final Held held = new Held();
    cache.writeWith(held);
    final List<String> ran = new ArrayList<>();
    cache.writeHead(FIRST, hashOf(1), 2, tagged(ran, "A"));
    cache.writeHead(FIRST, hashOf(2), 2, tagged(ran, "B"));
    cache.writeHead(FIRST, hashOf(3), 2, tagged(ran, "C"));
    cache.writeHead(FIRST, hashOf(4), 2, tagged(ran, "D"));
    assertThat(cache.pendingHeadCount())
        .describedAs("of the keys of one height two writes wait, the first and the newest")
        .isEqualTo(2);
    held.runAll();
    assertThat(ran)
        .describedAs(
            "the first key of a height stays beside the newest: the calling thread wrote A, then each key over the one"
                + " before, D last")
        .containsExactly("A", "D");
  }

  @Test
  public void anErrorFromExecuteDoesNotLeaveTheFlagSet() throws Exception {
    final List<Runnable> calls =
        List.of(
            () -> cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0))),
            () -> cache.record(FIRST + 1, hashOf(FIRST + 1), 0, List.of(seal(0, FIRST + 1, 0))));
    final List<Map<String, Bytes>> before =
        inlineTrace(Files.createDirectories(tmp.resolve("inline-execute")), calls, () -> {});
    final Path dir = Files.createDirectories(tmp.resolve("execute-error"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Held held = new Held();
    final AtomicInteger offered = new AtomicInteger();
    final AtomicBoolean thrown = new AtomicBoolean();
    // the first drain is refused with an Error, as an executor that must start a thread and cannot does
    // (OutOfMemoryError: unable to create native thread); the next ones are taken
    cache.writeWith(
        task -> {
          if (offered.getAndIncrement() == 0) {
            thrown.set(true);
            throw new PlantedError();
          }
          held.execute(task);
        });
    boolean reachedTheCaller = false;
    try {
      calls.get(0).run();
    } catch (final PlantedError e) {
      reachedTheCaller = true;
    }
    assertThat(thrown.get())
        .describedAs("the control: execute threw the planted Error for the first drain")
        .isTrue();
    // fourth review: in the consensus thread an Error that goes on halts mining (BftProcessor catches every Throwable)
    assertThat(reachedTheCaller)
        .describedAs("an Error from execute is a refusal: it does not reach the caller")
        .isFalse();
    assertThat(headFiles(filesUnder(dir)))
        .describedAs("an Error from execute is a refusal: the write was done on the spot, in the calling thread")
        .isEqualTo(headFiles(before.get(0)));
    calls.get(1).run();
    assertThat(headFiles(filesUnder(dir)))
        .describedAs("the control: the next write went to the writer, not here")
        .isEqualTo(headFiles(before.get(0)));
    held.runAll();
    assertThat(headFiles(filesUnder(dir)))
        .describedAs("an Error from execute does not leave the drain flag set: the next write is drained by the writer")
        .isEqualTo(headFiles(before.get(1)));
  }

  @Test
  public void aDrainLeftWithoutAWorkerIsScheduledAgain() throws Exception {
    final long thresholdMillis = 500L;
    PqSealCache.stuckDrainNanos = TimeUnit.MILLISECONDS.toNanos(thresholdMillis);
    final List<Runnable> calls =
        List.of(
            () -> cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0))),
            () -> cache.record(FIRST + 1, hashOf(FIRST + 1), 0, List.of(seal(0, FIRST + 1, 0))),
            () -> cache.record(FIRST + 2, hashOf(FIRST + 2), 0, List.of(seal(0, FIRST + 2, 0))));
    final List<Map<String, Bytes>> before =
        inlineTrace(Files.createDirectories(tmp.resolve("inline-orphan")), calls, () -> {});
    final Path dir = Files.createDirectories(tmp.resolve("orphan"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Held held = new Held();
    final AtomicInteger offered = new AtomicInteger();
    // the first drain is taken and never run: the drain of a writer thread that died with no thread to replace it
    cache.writeWith(
        task -> {
          if (offered.getAndIncrement() > 0) {
            held.execute(task);
          }
        });
    final long again = cache.drainsScheduledAgain();
    calls.get(0).run();
    calls.get(1).run();
    held.runAll();
    assertThat(headFiles(filesUnder(dir)))
        .describedAs("the control: the drain handed over was lost and, within the threshold, nothing replaced it")
        .isEmpty();
    Thread.sleep(2 * thresholdMillis);
    calls.get(2).run();
    held.runAll();
    assertThat(headFiles(filesUnder(dir)))
        .describedAs("a drain left without a worker is scheduled again: the heights reach the disk")
        .isEqualTo(headFiles(before.get(2)));
    assertThat(cache.drainsScheduledAgain() - again)
        .describedAs("the control: one drain was scheduled again, by the first write past the threshold")
        .isEqualTo(1L);
  }

  @Test
  public void windowFramesDoNotWaitBehindHeadsThatKeepComing() throws Exception {
    final int heights = 40;
    final List<Runnable> calls = new ArrayList<>();
    for (long h = FIRST; h < FIRST + heights; h++) {
      final long at = h;
      calls.add(() -> cache.record(at, hashOf(at), 0, List.of(seal(0, at, 0))));
    }
    final Map<String, Bytes> inline = inlineFinal(Files.createDirectories(tmp.resolve("inline-windows")), calls);
    assertThat(windowFiles(inline))
        .describedAs("the control: the calling thread wrote a window journal")
        .isNotEmpty();
    final Path dir = Files.createDirectories(tmp.resolve("windows-behind-heads"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Held held = new Held();
    cache.writeWith(held);
    final int[] next = {1};
    final int[] most = {0};
    // the next height arrives during every head write: the heads never stop coming while the writer works
    PqSealCache.beforeHeadWriteForTesting =
        () -> {
          if (next[0] < heights) {
            calls.get(next[0]++).run();
            most[0] = Math.max(most[0], cache.pendingWindowCount());
          }
        };
    calls.get(0).run();
    held.runAll();
    PqSealCache.beforeHeadWriteForTesting = null;
    assertThat(next[0])
        .describedAs("the control: a head write arrived during every head write")
        .isEqualTo(heights);
    assertThat(most[0])
        .describedAs(
            "with a head write arriving during every head write, the window frames do not wait behind them: one"
                + " waits at a time")
        .isEqualTo(1);
    assertThat(filesUnder(dir))
        .describedAs("heads that keep coming: the same files, the same bytes, window journal included")
        .isEqualTo(inline);
  }

  @Test
  public void theWindowFramesThatWaitAreBounded() throws Exception {
    // no fsync: the property changes no rule, and the end of this probe writes the frames that waited
    System.setProperty(PqSealStore.PROPERTY_FSYNC, "false");
    final int cap = PqSealCache.maxPendingWindows();
    assertThat((long) cap)
        .describedAs("the control: the cap is the retention window, in heights")
        .isEqualTo(cache.retentionBlocks());
    final int over = 20;
    final Path dir = Files.createDirectories(tmp.resolve("windows-bounded"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Held held = new Held();
    cache.writeWith(held);
    final long dropped = cache.windowFramesDropped();
    // every new height hands the journal a frame for the height below; the writer runs nothing until the end (a
    // blocked disk): cap + over frames
    for (long h = FIRST; h <= FIRST + cap + over; h++) {
      cache.record(h, hashOf(h), 0, List.of(seal(0, h, 0)));
    }
    assertThat(cache.pendingWindowCount())
        .describedAs("the window frames that wait are bounded: %d at most", cap)
        .isEqualTo(cap);
    assertThat(cache.windowFramesDropped() - dropped)
        .describedAs("the window frames that did not fit are counted")
        .isEqualTo((long) over);
    held.runAll();
    assertThat(cache.pendingWindowCount()).describedAs("the control: the writer wrote what waited").isZero();
    assertThat(windowFiles(filesUnder(dir)))
        .describedAs("the control: the frames that waited reached the journal")
        .isNotEmpty();
  }

  @Test
  public void aRoundBoundWriteTheWriterTookGoesNowhere() throws Exception {
    armRoundBound();
    final Path third = Files.createDirectories(tmp.resolve("rounds-third"));
    final Path fourth = Files.createDirectories(tmp.resolve("rounds-fourth"));
    cache.enablePersistence(third, CHAIN_ID);
    acceptEverySeal();
    final Held held = new Held();
    cache.writeWith(held);
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0), seal(1, FIRST, 0)));
    final AtomicBoolean moved = moveOnce(fourth);
    held.runAll();
    assertThat(moved.get())
        .describedAs("the control: the target moved while the writer held the round-bound write")
        .isTrue();
    assertThat(filesUnder(fourth))
        .describedAs("a round-bound write the writer already took goes nowhere when the target moves: nothing in the new one")
        .isEmpty();
    assertThat(filesUnder(third))
        .describedAs("a round-bound write the writer already took goes nowhere when the target moves: nor in the old one")
        .isEmpty();
  }

  @Test
  public void anExtrasWriteTheWriterTookGoesNowhere() throws Exception {
    armRoundBound();
    final Path third = Files.createDirectories(tmp.resolve("extras-third"));
    final Path fourth = Files.createDirectories(tmp.resolve("extras-fourth"));
    cache.enablePersistence(third, CHAIN_ID);
    acceptEverySeal();
    final Held held = new Held();
    cache.writeWith(held);
    // the Falcon row first (an extra reaches the head file only beside the Falcon row of its index), on disk
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    held.runAll();
    final Map<String, Bytes> oldBefore = filesUnder(third);
    assertThat(oldBefore)
        .describedAs("the control: the Falcon row reached the old target")
        .containsKey(PqSealStore.FILE_NAME);
    final AtomicBoolean moved = moveOnce(fourth);
    final byte slh = SealSchemes.SLH_DSA_128S.wireId();
    cache.recordExtras(
        FIRST, hashOf(FIRST), 0, List.of(new SchemeSeal(slh, 0, Bytes.wrap(new byte[] {0, 1, 2, 3}))));
    held.runAll();
    assertThat(moved.get())
        .describedAs("the control: the target moved while the writer held the extras write")
        .isTrue();
    assertThat(filesUnder(fourth))
        .describedAs("an extras write the writer already took goes nowhere when the target moves: nothing in the new one")
        .isEmpty();
    assertThat(filesUnder(third))
        .describedAs("an extras write the writer already took goes nowhere when the target moves: nor in the old one")
        .isEqualTo(oldBefore);
  }

  @Test
  public void aWindowFrameTheWriterTookGoesNowhere() throws Exception {
    final Path third = Files.createDirectories(tmp.resolve("window-third"));
    final Path fourth = Files.createDirectories(tmp.resolve("window-fourth"));
    cache.enablePersistence(third, CHAIN_ID);
    final Held held = new Held();
    cache.writeWith(held);
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    // the second height hands the journal a frame for the first
    cache.record(FIRST + 1, hashOf(FIRST + 1), 0, List.of(seal(0, FIRST + 1, 0)));
    final AtomicBoolean moved = moveOnceAtAWindowFrame(fourth);
    held.runAll();
    assertThat(moved.get())
        .describedAs("the control: the target moved while the writer held a window frame")
        .isTrue();
    assertThat(filesUnder(fourth))
        .describedAs("a window frame the writer already took goes nowhere when the target moves: nothing in the new one")
        .isEmpty();
    assertThat(windowFiles(filesUnder(third)))
        .describedAs("a window frame the writer already took goes nowhere when the target moves: nor in the old one")
        .isEmpty();
  }

  @Test
  public void aLateFrameTheWriterTookGoesNowhere() throws Exception {
    armRoundBound();
    final long n = FIRST;
    final Path third = Files.createDirectories(tmp.resolve("late-third"));
    final Path fourth = Files.createDirectories(tmp.resolve("late-fourth"));
    cache.enablePersistence(third, CHAIN_ID);
    acceptEverySeal();
    final Held held = new Held();
    cache.writeWith(held);
    cache.record(n, hashOf(n), 0, List.of(seal(0, n, 0), seal(1, n, 0)));
    // the next height hands n to the journal, so a round of n resolved later goes there as a late frame
    cache.record(n + 1, hashOf(n + 1), 0, List.of(seal(0, n + 1, 0)));
    final Hash digest = Hash.hash(Bytes.fromHexString("0xd1"));
    final Address author = Address.fromHexString("0x00000000000000000000000000000000000000a1");
    cache.recordPendingRound(
        n, digest, 1, author, List.of(seal(0, n, 1), seal(1, n, 1), seal(2, n, 1)), List.of());
    held.runAll();
    final Map<String, Bytes> oldBefore = filesUnder(third);
    final AtomicBoolean moved = moveOnceAtAWindowFrame(fourth);
    assertThat(cache.resolvePending(n, hashOf(n), r -> digest))
        .describedAs("the control: the pending round was resolved")
        .isEqualTo(1);
    held.runAll();
    assertThat(moved.get())
        .describedAs("the control: the target moved while the writer held the late window frame")
        .isTrue();
    assertThat(filesUnder(fourth))
        .describedAs("a late window frame the writer already took goes nowhere when the target moves: nothing in the new one")
        .isEmpty();
    assertThat(filesUnder(third))
        .describedAs("a late window frame the writer already took goes nowhere when the target moves: nor in the old one")
        .isEqualTo(oldBefore);
  }

  // ---- fourth review (2026-10-12) ----

  /** Every live thread with the name of the production writer thread. */
  private static Set<Thread> writerThreads() {
    final Set<Thread> out = new HashSet<>();
    for (final Thread t : Thread.getAllStackTraces().keySet()) {
      if (t.isAlive() && "aere-pq-seal-writer".equals(t.getName())) {
        out.add(t);
      }
    }
    return out;
  }

  /** A store of its own, made with the constructor the singleton uses: counters from zero, locks of its own. */
  private static PqSealCache ownCache() throws Exception {
    final Constructor<PqSealCache> c = PqSealCache.class.getDeclaredConstructor();
    c.setAccessible(true);
    return c.newInstance();
  }

  /** A private lock object of a store, read by reflection: the probe asks whether a thread holds it. */
  private static Object lockOf(final PqSealCache store, final String name) throws Exception {
    final Field f = PqSealCache.class.getDeclaredField(name);
    f.setAccessible(true);
    return f.get(store);
  }

  private static void sleepQuietly(final long millis) {
    try {
      Thread.sleep(millis);
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  @Test
  public void theWriterThreadIsStartedByWriteInBackground() throws Exception {
    final Path dir = Files.createDirectories(tmp.resolve("started-at-setup"));
    cache.enablePersistence(dir, CHAIN_ID);
    final Set<Thread> before = writerThreads();
    cache.writeInBackground();
    final Set<Thread> started = writerThreads();
    started.removeAll(before);
    // fourth review: before, the executor made its thread at the first write, that is in the consensus thread, where a
    // failure to make a thread (OutOfMemoryError: unable to create native thread) fell
    assertThat(started)
        .describedAs("the writer thread exists when writeInBackground returns, before the first write")
        .hasSize(1);
    final Thread writerThread = started.iterator().next();
    final AtomicReference<Thread> firstWriteOn = new AtomicReference<>();
    final CountDownLatch firstWrite = new CountDownLatch(1);
    PqSealCache.beforeHeadWriteForTesting =
        () -> {
          if (firstWriteOn.compareAndSet(null, Thread.currentThread())) {
            firstWrite.countDown();
          }
        };
    cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
    assertThat(firstWrite.await(10, TimeUnit.SECONDS)).describedAs("the control: the first head write ran").isTrue();
    assertThat(firstWriteOn.get())
        .describedAs("the control: the first head write ran on the thread writeInBackground started")
        .isSameAs(writerThread);
  }

  @Test
  public void anErrorFromExecuteIsWrittenHereWithNoLockHeld() throws Exception {
    // no fsync: the property changes no rule, and this probe is about locks, not about the disk
    System.setProperty(PqSealStore.PROPERTY_FSYNC, "false");
    final PqSealCache own = ownCache();
    final Object pendingLock = lockOf(own, "pendingLock");
    final Object writeLock = lockOf(own, "writeLock");
    final Path dir = Files.createDirectories(tmp.resolve("here-no-lock"));
    own.enablePersistence(dir, CHAIN_ID);
    final ExecutorService real = Executors.newSingleThreadExecutor();
    try {
      // 1. every execute throws: the heads are written here, in the calling thread; the hook notes every lock of the
      //    store the writing thread holds then (the writer thread, and the path before D-479, hold none)
      own.writeWith(
          task -> {
            throw new PlantedError();
          });
      final Thread caller = Thread.currentThread();
      final AtomicInteger writtenHere = new AtomicInteger();
      final List<String> locksHeld = Collections.synchronizedList(new ArrayList<>());
      PqSealCache.beforeHeadWriteForTesting =
          () -> {
            if (Thread.currentThread() == caller) {
              writtenHere.incrementAndGet();
            }
            if (Thread.holdsLock(own)) {
              locksHeld.add("the map lock");
            }
            if (Thread.holdsLock(pendingLock)) {
              locksHeld.add("pendingLock");
            }
            if (Thread.holdsLock(writeLock)) {
              locksHeld.add("writeLock");
            }
          };
      Throwable reached = null;
      try {
        own.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
        own.record(FIRST + 1, hashOf(FIRST + 1), 0, List.of(seal(0, FIRST + 1, 0)));
      } catch (final PlantedError e) {
        reached = e;
      } finally {
        PqSealCache.beforeHeadWriteForTesting = null;
      }
      assertThat(reached).describedAs("an Error from execute does not reach the caller of record").isNull();
      assertThat(writtenHere.get())
          .describedAs("the control: after an Error from execute both heads were written in the calling thread")
          .isEqualTo(2);
      assertThat(locksHeld)
          .describedAs("a write done here after an Error from execute holds no lock of the store")
          .isEmpty();
      // 2. at once: four writers (every other execute throws, the rest go to one writer thread), a reader and clear();
      //    every thread ends within the bound, none is deadlocked, no Error reaches a caller
      final AtomicInteger offers = new AtomicInteger();
      own.writeWith(
          task -> {
            if (offers.getAndIncrement() % 2 == 0) {
              throw new PlantedError();
            }
            real.execute(task);
          });
      final AtomicLong nextHeight = new AtomicLong(FIRST + 10);
      final List<Throwable> escaped = Collections.synchronizedList(new ArrayList<>());
      final int writers = 4;
      final int perWriter = 150;
      final AtomicInteger writersLeft = new AtomicInteger(writers);
      final CountDownLatch go = new CountDownLatch(1);
      final List<Thread> threads = new ArrayList<>();
      for (int w = 0; w < writers; w++) {
        threads.add(
            new Thread(
                () -> {
                  try {
                    go.await();
                    for (int i = 0; i < perWriter; i++) {
                      final long h = nextHeight.getAndIncrement();
                      own.record(h, hashOf(h), 0, List.of(seal(i % VALIDATORS, h, 0)));
                    }
                  } catch (final InterruptedException e) {
                    Thread.currentThread().interrupt();
                    escaped.add(e);
                  } catch (final Throwable t) {
                    escaped.add(t);
                  } finally {
                    writersLeft.decrementAndGet();
                  }
                },
                "d479-writer-" + w));
      }
      threads.add(
          new Thread(
              () -> {
                try {
                  go.await();
                  while (writersLeft.get() > 0) {
                    assertThat(own.entryCount()).isNotNegative();
                    assertThat(own.pendingCount()).isNotNegative();
                    Thread.sleep(1L);
                  }
                } catch (final InterruptedException e) {
                  Thread.currentThread().interrupt();
                  escaped.add(e);
                } catch (final Throwable t) {
                  escaped.add(t);
                }
              },
              "d479-reader"));
      threads.add(
          new Thread(
              () -> {
                try {
                  go.await();
                  for (int i = 0; i < 5 && writersLeft.get() > 0; i++) {
                    own.clear();
                    Thread.sleep(20L);
                  }
                } catch (final InterruptedException e) {
                  Thread.currentThread().interrupt();
                  escaped.add(e);
                } catch (final Throwable t) {
                  escaped.add(t);
                }
              },
              "d479-clear"));
      threads.forEach(Thread::start);
      go.countDown();
      final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(60);
      for (final Thread t : threads) {
        t.join(Math.max(1L, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())));
      }
      final long[] deadlocked = ManagementFactory.getThreadMXBean().findDeadlockedThreads();
      final long stillRunning = threads.stream().filter(Thread::isAlive).count();
      real.shutdown();
      final boolean writerEnded = real.awaitTermination(10, TimeUnit.SECONDS);
      assertThat(deadlocked).describedAs("at once, after Errors from execute: no thread is deadlocked").isNull();
      assertThat(stillRunning)
          .describedAs("at once, after Errors from execute: every thread ended within the bound")
          .isZero();
      assertThat(escaped).describedAs("at once: no Error from execute reached a caller").isEmpty();
      assertThat(offers.get()).describedAs("the control: execute was offered drains at once").isGreaterThan(1);
      assertThat(writerEnded).describedAs("the control: the writer thread ended its drains").isTrue();
      // 3. the store still writes as the calling thread does: a height above all, with execute throwing, written here
      final long top = nextHeight.get() + 10;
      final List<FalconSeal> topSeals = List.of(seal(0, top, 0), seal(1, top, 0));
      final PqSealCache reference = ownCache();
      final Path referenceDir = Files.createDirectories(tmp.resolve("here-no-lock-reference"));
      reference.enablePersistence(referenceDir, CHAIN_ID);
      reference.record(top, hashOf(top), 0, topSeals);
      reference.disablePersistence();
      own.writeWith(
          task -> {
            throw new PlantedError();
          });
      own.record(top, hashOf(top), 0, topSeals);
      assertThat(Bytes.wrap(Files.readAllBytes(PqSealStore.fileIn(dir))))
          .describedAs(
              "after the run at once the store still writes: a height above all, as the calling thread writes it")
          .isEqualTo(Bytes.wrap(Files.readAllBytes(PqSealStore.fileIn(referenceDir))));
    } finally {
      PqSealCache.beforeHeadWriteForTesting = null;
      real.shutdownNow();
      own.disablePersistence();
    }
  }

  @Test
  public void flushReturnsWhenTheQueueEmptiesNotAtItsDeadline() throws Exception {
    // no fsync: the property changes no rule, and the time measured is the delay planted below, not the disk
    System.setProperty(PqSealStore.PROPERTY_FSYNC, "false");
    final long delayMillis = 500L;
    final Path dir = Files.createDirectories(tmp.resolve("flush-prompt"));
    cache.enablePersistence(dir, CHAIN_ID);
    final ExecutorService delayed = Executors.newSingleThreadExecutor();
    try {
      cache.writeWith(
          task ->
              delayed.execute(
                  () -> {
                    sleepQuietly(delayMillis);
                    task.run();
                  }));
      cache.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
      final long t0 = System.nanoTime();
      final boolean flushed = cache.flush(8_000L);
      final long tookMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
      final boolean written = Files.exists(PqSealStore.fileIn(dir));
      assertThat(flushed).describedAs("the control: flush returns true once nothing waits").isTrue();
      assertThat(written).describedAs("the control: the delayed write is on disk when flush returns").isTrue();
      // fourth review: the notifyAll that ends a drain had no probe; without it flush returns at its deadline
      assertThat(tookMillis)
          .describedAs(
              "flush returns when the queue empties, within twice the delayed write (%d ms), not at its deadline",
              delayMillis)
          .isLessThanOrEqualTo(2 * delayMillis);
    } finally {
      delayed.shutdownNow();
    }
  }

  @Test
  public void aWriterThatTakesNoStepIsNamedForWhatWasMeasured() throws Exception {
    // no fsync: the property changes no rule; the stall is the one planted below
    System.setProperty(PqSealStore.PROPERTY_FSYNC, "false");
    PqSealCache.stuckDrainNanos = TimeUnit.MILLISECONDS.toNanos(200);
    final PqSealCache own = ownCache();
    final Path dir = Files.createDirectories(tmp.resolve("slow-writer"));
    own.enablePersistence(dir, CHAIN_ID);
    own.writeInBackground();
    try {
      // each of the first three head writes holds 600 ms in the production writer thread (an fsync on a volume that
      // stalls): the thread is ALIVE all along, and a new height arrives every 250 ms
      final AtomicInteger slowLeft = new AtomicInteger(3);
      PqSealCache.beforeHeadWriteForTesting =
          () -> {
            if (slowLeft.getAndDecrement() > 0) {
              sleepQuietly(600L);
            }
          };
      for (int i = 0; i < 8; i++) {
        final long h = FIRST + i;
        own.record(h, hashOf(h), 0, List.of(seal(0, h, 0)));
        Thread.sleep(250L);
      }
      assertThat(own.flush(10_000L)).describedAs("the control: everything reaches the disk").isTrue();
      PqSealCache.beforeHeadWriteForTesting = null;
      final long events = own.drainsScheduledAgain();
      final long lines = own.stuckLinesWritten();
      long powersOfTwo = 0L;
      for (long k = 1L; k <= events; k++) {
        if (Long.bitCount(k) == 1) {
          powersOfTwo++;
        }
      }
      assertThat(events)
          .describedAs("the control: the slow writer took no step for longer than the threshold, three times or more")
          .isGreaterThanOrEqualTo(3L);
      // fourth review: the line named a cause nobody measured ("a writer thread that died") for a writer alive but slow
      assertThat(own.lastStuckLine())
          .describedAs(
              "the line says only what was measured: no writer step, blocked or gone, the writer thread as read")
          .contains("no writer step for")
          .contains("the writer is blocked or gone")
          .contains("writer thread: alive")
          .doesNotContain("died");
      assertThat(lines)
          .describedAs(
              "the line is thinned in powers of two: %d line(s) for %d drain(s) scheduled again", lines, events)
          .isEqualTo(powersOfTwo)
          .isLessThan(events);
    } finally {
      PqSealCache.beforeHeadWriteForTesting = null;
      own.disablePersistence();
    }
  }

  @Test
  public void anErrorOnTheDyingWriterThreadIsNotDrainedThere() throws Exception {
    // fifth review (2026-10-14): a writer thread dying on an Error asks for a new drain (afterError); when execute
    // itself then throws (no thread can be made), form 5 drained on the dying thread, whose next write threw the same
    // Error, and afterError -> scheduleDrain -> drainPending went round without bound. Now the flag goes back and the
    // next caller drains on the spot. No fsync: the property changes no rule, and this probe is about threads.
    System.setProperty(PqSealStore.PROPERTY_FSYNC, "false");
    final PqSealCache own = ownCache();
    final Path dir = Files.createDirectories(tmp.resolve("dying-writer"));
    own.enablePersistence(dir, CHAIN_ID);
    final CountDownLatch go = new CountDownLatch(1);
    final CountDownLatch died = new CountDownLatch(1);
    final AtomicReference<Thread> writerThread = new AtomicReference<>();
    final AtomicReference<Throwable> uncaught = new AtomicReference<>();
    final AtomicInteger executes = new AtomicInteger();
    // the first execute runs its drain on a thread of its own, once the probe lets it go; every later execute throws,
    // as an executor that can make no thread does
    own.writeWith(
        task -> {
          if (executes.getAndIncrement() > 0) {
            throw new PlantedError();
          }
          final Thread t =
              new Thread(
                  () -> {
                    try {
                      go.await();
                    } catch (final InterruptedException e) {
                      Thread.currentThread().interrupt();
                      return;
                    }
                    task.run();
                  },
                  "d479-dying-writer");
          t.setUncaughtExceptionHandler(
              (thread, error) -> {
                uncaught.set(error);
                died.countDown();
              });
          writerThread.set(t);
          t.start();
        });
    final Thread caller = Thread.currentThread();
    final AtomicInteger throwsLeft = new AtomicInteger(1);
    final AtomicInteger writesOnWriterAfterItsError = new AtomicInteger();
    final AtomicInteger writesOnCaller = new AtomicInteger();
    PqSealCache.beforeHeadWriteForTesting =
        () -> {
          final Thread here = Thread.currentThread();
          if (here == writerThread.get()) {
            if (throwsLeft.getAndDecrement() > 0) {
              throw new PlantedError();
            }
            writesOnWriterAfterItsError.incrementAndGet();
          } else if (here == caller) {
            writesOnCaller.incrementAndGet();
          }
        };
    try {
      own.record(FIRST, hashOf(FIRST), 0, List.of(seal(0, FIRST, 0)));
      own.record(FIRST + 1, hashOf(FIRST + 1), 0, List.of(seal(0, FIRST + 1, 0)));
      assertThat(writerThread.get()).describedAs("the control: the first drain went to a writer thread").isNotNull();
      assertThat(own.pendingHeadCount())
          .describedAs("the control: two heads wait before the writer runs")
          .isEqualTo(2);
      go.countDown();
      assertThat(died.await(10, TimeUnit.SECONDS))
          .describedAs("the control: the writer thread died on the planted Error")
          .isTrue();
      assertThat(uncaught.get())
          .describedAs("the control: the Error that killed the writer thread went on")
          .isInstanceOf(PlantedError.class);
      assertThat(executes.get())
          .describedAs("the control: afterError asked the executor for a new drain, and it threw")
          .isGreaterThanOrEqualTo(2);
      assertThat(writesOnWriterAfterItsError.get())
          .describedAs("no write ran on the dying writer thread after its Error")
          .isZero();
      assertThat(own.pendingHeadCount())
          .describedAs("the write the dying thread could not hand over still waits")
          .isEqualTo(1);
      Throwable reached = null;
      try {
        own.record(FIRST + 2, hashOf(FIRST + 2), 0, List.of(seal(0, FIRST + 2, 0)));
      } catch (final PlantedError e) {
        reached = e;
      }
      assertThat(reached).describedAs("an Error from execute does not reach the caller of record").isNull();
      assertThat(writesOnCaller.get())
          .describedAs("the control: the next caller drained the writes on the spot, both heights")
          .isEqualTo(2);
      assertThat(own.pendingHeadCount()).describedAs("nothing waits after the caller's drain").isZero();
      assertThat(Files.exists(PqSealStore.fileIn(dir)))
          .describedAs("the head file exists after the caller's drain")
          .isTrue();
    } finally {
      PqSealCache.beforeHeadWriteForTesting = null;
      go.countDown();
      own.disablePersistence();
    }
  }
}
