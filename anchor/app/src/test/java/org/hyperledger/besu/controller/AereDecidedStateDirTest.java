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
package org.hyperledger.besu.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecisionJournal;
import org.hyperledger.besu.datatypes.Hash;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE D-587 (2026-11-05): the directory of rule D's durable state. Each probe has the plant that turns it RED for its own
 * reason, set at run time in AereDecidedStateDir by the D-587 harness: S1 "implicit-scrie" (the default branch disabled) -> S1
 * RED; S2 "fara-jurnal" (the journal's segments not copied) -> S2 RED; S3 "doua-alese" (two states not refused) -> S3 RED;
 * S4 "jurnal-in-date" (the journal not next to the head) -> S4 RED; S5 "pierdut-tacut" (a moved state that is gone not
 * refused) -> S5 RED; S6 "fara-proba" (the directory not probed at startup) -> S6 RED. The repairs after the
 * adversarial review (2026-11-05, W1-W7 of D2G-REVIZIE), T1-T8, with theirs: P7 (a missing directory forced and a failed
 * move-aside stopping the start) -> T1; P9 (the originals left by a kill after the marker refused) -> T2; P10 (state put
 * aside without a marker not looked for when unset) -> T3; P11 (no read of the state files) -> T4; P12 (no marker, both
 * directories with state: refused, not redone) -> T5; P13 (the origin's node not compared) -> T6; P14 (a blank value
 * refused) -> T7; P15 (a state directory inside the data directory accepted) -> T8.
 */
public class AereDecidedStateDirTest {

  private static final long CHAIN = 2800L;

  @TempDir Path tmp;

  private static AereDecisionJournal.JournalRecord record(final long n, final int seed) {
    return new AereDecisionJournal.JournalRecord(
        CHAIN,
        n,
        Hash.hash(Bytes.of(seed, (int) n)),
        0,
        List.of(Bytes.of(1, seed), Bytes.of(2, seed)),
        Bytes.of(3, seed, 4));
  }

  private static AereDecidedHead.Decided decided(final long n) {
    return new AereDecidedHead.Decided(n, Hash.hash(Bytes.of(9, (int) n)));
  }

  /** A data directory as a -2f validator leaves it: D at 100, decisions at 63, 64 and 101 (two segments). */
  private Path dataAsTheOldBinaryLeavesIt() throws IOException {
    final Path data = Files.createDirectories(tmp.resolve("data"));
    AereDecidedHead.writeDurably(data.resolve(AereDecidedHead.FILE_NAME), decided(100), AereDecidedHead.Proof.Q1);
    final AereDecisionJournal j = AereDecisionJournal.in(data, CHAIN);
    j.write(record(63, 1));
    j.write(record(64, 2));
    j.write(record(101, 3));
    return data;
  }

  private static List<Long> heights(final Path stateDirectory) {
    final List<Long> out = new ArrayList<>();
    for (final AereDecisionJournal.JournalRecord r : AereDecisionJournal.in(stateDirectory, CHAIN).readAll()) {
      out.add(r.number());
    }
    return out;
  }

  private static List<String> listing(final Path dir) throws IOException {
    try (Stream<Path> s = Files.walk(dir)) {
      return s.map(p -> dir.relativize(p).toString()).sorted().toList();
    }
  }

  private static byte[] bytes(final Path p) throws IOException {
    return Files.readAllBytes(p);
  }

  /** S1: unset is the data directory, and nothing is written or moved: the node behaves exactly as -2f. */
  @Test
  public void unsetIsTheDataDirectoryAndNothingIsWritten() throws IOException {
    final Path data = dataAsTheOldBinaryLeavesIt();
    final List<String> before = listing(data);
    final byte[] head = bytes(data.resolve(AereDecidedHead.FILE_NAME));
    final Path resolved = AereDecidedStateDir.resolve(data, null, null);
    assertThat(resolved).as("unset: the data directory itself").isEqualTo(data);
    final Path prepared = AereDecidedStateDir.prepare(data, resolved);
    assertThat(prepared).isEqualTo(data);
    assertThat(AereDecidedStateDir.headFile(prepared))
        .as("the head file of -2f")
        .isEqualTo(data.resolve(AereDecidedHead.FILE_NAME));
    assertThat(AereDecidedStateDir.of(AereDecidedStateDir.headFile(prepared), data))
        .as("the journal of -2f, next to the head")
        .isEqualTo(data.toAbsolutePath());
    assertThat(listing(data)).as("S1: no file written, moved or removed").isEqualTo(before);
    assertThat(bytes(data.resolve(AereDecidedHead.FILE_NAME))).isEqualTo(head);
    assertThat(heights(data)).containsExactly(101L, 64L, 63L);
  }

  /** S2: the move copies, reads back, keeps the originals aside and marks both directories; a second start is a no-op. */
  @Test
  public void theStateIsMovedVerifiedAndTheOriginalsKept() throws IOException {
    final Path data = dataAsTheOldBinaryLeavesIt();
    final Path state = tmp.resolve("local").resolve("decided");
    final byte[] head = bytes(data.resolve(AereDecidedHead.FILE_NAME));
    final Path prepared = AereDecidedStateDir.prepare(data, state);
    assertThat(prepared).isEqualTo(state);
    assertThat(bytes(AereDecidedStateDir.headFile(state))).as("the decided head moved byte for byte").isEqualTo(head);
    assertThat(AereDecidedHead.read(AereDecidedStateDir.headFile(state)).orElseThrow().decided())
        .isEqualTo(decided(100));
    assertThat(heights(state)).as("S2: every journaled decision is in the new directory").containsExactly(101L, 64L, 63L);
    assertThat(AereDecidedStateDir.stateFiles(data)).as("nothing left where -2f reads").isEmpty();
    final List<Path> aside;
    try (Stream<Path> s = Files.list(data)) {
      aside = s.filter(p -> p.getFileName().toString().startsWith(AereDecidedStateDir.ASIDE_PREFIX)).toList();
    }
    assertThat(aside).as("the originals kept aside").hasSize(1);
    assertThat(bytes(aside.get(0).resolve(AereDecidedHead.FILE_NAME))).isEqualTo(head);
    assertThat(heights(aside.get(0))).containsExactly(101L, 64L, 63L);
    assertThat(Files.readString(data.resolve(AereDecidedStateDir.MARKER), StandardCharsets.US_ASCII))
        .contains("target " + state);
    assertThat(Files.readString(state.resolve(AereDecidedStateDir.ORIGIN), StandardCharsets.US_ASCII))
        .contains("data " + data);
    final List<String> after = listing(state);
    assertThat(AereDecidedStateDir.prepare(data, state)).as("a second start").isEqualTo(state);
    assertThat(listing(state)).as("the second start moves nothing").isEqualTo(after);
  }

  /** S3: both directories holding state is refused, and neither is touched. */
  @Test
  public void twoStatesAreRefusedAndNothingIsChosen() throws IOException {
    final Path data = dataAsTheOldBinaryLeavesIt();
    final Path state = tmp.resolve("decided");
    AereDecidedStateDir.prepare(data, state);
    // a binary of -2f ran after the move (a rollback without the copy back) and decided 102 in the data directory
    AereDecidedHead.writeDurably(data.resolve(AereDecidedHead.FILE_NAME), decided(102), AereDecidedHead.Proof.Q1);
    AereDecisionJournal.in(data, CHAIN).write(record(102, 4));
    final byte[] newer = bytes(data.resolve(AereDecidedHead.FILE_NAME));
    final byte[] older = bytes(AereDecidedStateDir.headFile(state));
    // catchThrowable, not assertThatThrownBy: with no throwable the latter fails before .as() applies, so the plant P3
    // would fail for "no throwable" without naming S3 (measured 2026-11-05 04:32Z, the first full proba)
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data, state)))
        .as("S3: two states, the node does not choose")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_TWO);
    assertThat(bytes(data.resolve(AereDecidedHead.FILE_NAME))).isEqualTo(newer);
    assertThat(bytes(AereDecidedStateDir.headFile(state))).isEqualTo(older);
    assertThat(heights(state)).as("S3: the moved journal untouched").containsExactly(101L, 64L, 63L);
  }

  /**
   * S4: a decision journaled before a kill (the import never happened) is read back after the restart, from the directory
   * next to the head file, both for a decision journaled by -2f (moved) and one journaled in the new directory. The data
   * directory, where -2f reads, does not see the second one: that is what the rollback tool's copy back is for.
   */
  @Test
  public void aDecisionJournaledBeforeAKillIsReadAfterTheRestart() throws IOException {
    final Path data = dataAsTheOldBinaryLeavesIt(); // 101 journaled by -2f, the process killed before the import
    final Path state = tmp.resolve("decided");
    final Path dir = AereDecidedStateDir.prepare(data, state);
    final Path journalDir = AereDecidedStateDir.of(AereDecidedStateDir.headFile(dir), data);
    assertThat(journalDir).as("S4: the journal lives next to the head file").isEqualTo(state);
    assertThat(heights(journalDir)).as("the decision journaled by -2f before the kill").startsWith(101L);
    AereDecisionJournal.in(journalDir, CHAIN).write(record(102, 5)); // journaled, then killed before the import
    final Path again = AereDecidedStateDir.prepare(data, AereDecidedStateDir.resolve(data, state.toString(), null));
    final Path journalAgain = AereDecidedStateDir.of(AereDecidedStateDir.headFile(again), data);
    assertThat(heights(journalAgain)).as("after the restart the decision is read").containsExactly(102L, 101L, 64L, 63L);
    assertThat(Files.exists(state.resolve(AereDecisionJournal.DIRECTORY).resolve("seg-1.bin")))
        .as("written in the state directory")
        .isTrue();
    assertThat(heights(data)).as("where -2f reads, the decision is not").doesNotContain(102L);
  }

  /** S5: a moved state whose directory no longer holds it (wiped disk, replaced server) is refused, and so is unset. */
  @Test
  public void aMovedStateThatIsGoneIsRefused() throws IOException {
    final Path data = dataAsTheOldBinaryLeavesIt();
    final Path state = tmp.resolve("decided");
    AereDecidedStateDir.prepare(data, state);
    // the volume is moved to a new server: the local directory is empty there
    try (Stream<Path> s = Files.walk(state)) {
      for (final Path p : s.sorted((a, b) -> b.compareTo(a)).toList()) {
        Files.delete(p);
      }
    }
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data, state)))
        .as("S5: the state was moved here and is not here")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_LOST);
    assertThat(Files.exists(state.resolve(AereDecidedStateDir.ORIGIN))).as("nothing started from an empty state").isFalse();
    assertThatThrownBy(() -> AereDecidedStateDir.prepare(data, AereDecidedStateDir.resolve(data, null, null)))
        .as("unset on a data directory whose state was moved")
        .hasMessageStartingWith(AereDecidedStateDir.CODE_LOST);
    // control: the other origin is refused as foreign
    final Path other = Files.createDirectories(tmp.resolve("other"));
    final Path data2 = Files.createDirectories(tmp.resolve("data2"));
    AereDecidedStateDir.prepare(data2, other);
    assertThatThrownBy(() -> AereDecidedStateDir.prepare(Files.createDirectories(tmp.resolve("data3")), other))
        .hasMessageStartingWith(AereDecidedStateDir.CODE_FOREIGN);
  }

  /** S6: a directory that cannot be written is refused at startup, not at the first decision; a blank or relative value too. */
  @Test
  public void anUnusableDirectoryIsRefusedAtStartup() throws IOException {
    final Path data = dataAsTheOldBinaryLeavesIt();
    final Path blocker = Files.writeString(tmp.resolve("a-file"), "x");
    final List<String> before = listing(data);
    assertThatThrownBy(() -> AereDecidedStateDir.prepare(data, blocker.resolve("decided")))
        .as("S6: refused at startup with the probe's code")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_UNUSABLE);
    assertThat(listing(data)).as("nothing moved").isEqualTo(before);
    // a blank value is unset since the review (W4), see T7
    assertThatThrownBy(() -> AereDecidedStateDir.resolve(data, null, "relative/dir"))
        .hasMessageStartingWith(AereDecidedStateDir.CODE_UNUSABLE);
    assertThat(AereDecidedStateDir.resolve(data, "/x/prop", "/x/env")).as("the property wins").isEqualTo(Path.of("/x/prop"));
  }

  private static final String SEG = AereDecisionJournal.DIRECTORY + "/seg-0.bin";

  private static void put(final Path file, final String text) throws IOException {
    Files.createDirectories(file.getParent());
    Files.write(file, text.getBytes(StandardCharsets.US_ASCII));
  }

  private static String read(final Path file) throws IOException {
    return new String(Files.readAllBytes(file), StandardCharsets.US_ASCII);
  }

  private static void origin(final Path state, final Path data) throws IOException {
    put(state.resolve(AereDecidedStateDir.ORIGIN), "aere-decided-origin v1\ndata " + data.toAbsolutePath().normalize() + "\n");
  }

  private static Path onlyAside(final Path data) throws IOException {
    try (Stream<Path> s = Files.list(data)) {
      final List<Path> a =
          s.filter(p -> p.getFileName().toString().startsWith(AereDecidedStateDir.ASIDE_PREFIX)).toList();
      assertThat(a).as("one directory put aside").hasSize(1);
      return a.get(0);
    }
  }

  /** T1 (W6): a head with no journal directory is moved, and a start without the property after it is refused. */
  @Test
  public void aHeadWithoutAJournalDirectoryIsMovedAndMarked() throws IOException {
    final Path data = Files.createDirectories(tmp.resolve("data"));
    AereDecidedHead.writeDurably(data.resolve(AereDecidedHead.FILE_NAME), decided(100), AereDecidedHead.Proof.Q1);
    final Path state = tmp.resolve("decided");
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data, state)))
        .as("T1: a head with no journal directory is moved, not refused")
        .isNull();
    assertThat(Files.isRegularFile(AereDecidedStateDir.headFile(state))).as("T1: the head moved").isTrue();
    assertThat(Files.isRegularFile(data.resolve(AereDecidedStateDir.MARKER))).as("T1: the marker written").isTrue();
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data, data)))
        .as("T1: a start without the property after the move")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_LOST);
  }

  /** T2: the originals a kill left in the data directory after the marker are put aside at the next start. */
  @Test
  public void anInterruptedMoveAsideIsFinishedAtTheNextStart() throws IOException {
    final Path data = dataAsTheOldBinaryLeavesIt();
    final Path state = tmp.resolve("decided");
    AereDecidedStateDir.prepare(data, state);
    final Path aside = onlyAside(data);
    final List<String> moved = AereDecidedStateDir.stateFiles(aside);
    // the kill between the marker and the move aside: the originals are still in the data directory
    for (final String f : moved) {
      Files.move(aside.resolve(f), data.resolve(f));
    }
    final List<String> stateBefore = listing(state);
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data, state)))
        .as("T2: an interrupted move aside is finished, not refused")
        .isNull();
    assertThat(AereDecidedStateDir.stateFiles(data)).as("T2: nothing left where -2f reads").isEmpty();
    assertThat(AereDecidedStateDir.stateFiles(aside)).as("T2: the originals aside").isEqualTo(moved);
    assertThat(listing(state)).as("T2: the state directory untouched").isEqualTo(stateBefore);
  }

  /** T3 (W2): rule-D state put aside with no marker (a move an older binary was killed in) is not lost unset. */
  @Test
  public void aStatePutAsideWithoutAMarkerIsRefusedWhenUnset() throws IOException {
    final Path data = Files.createDirectories(tmp.resolve("data"));
    final Path aside = data.resolve(AereDecidedStateDir.ASIDE_PREFIX + "2026-11-05T00-00-00Z");
    put(aside.resolve(AereDecidedHead.FILE_NAME), "HEAD-AT-H");
    put(aside.resolve(SEG), "DECISION-AT-H+1");
    Files.createDirectories(data.resolve(AereDecisionJournal.DIRECTORY));
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data, data)))
        .as("T3: a start without the property, the state put aside without a marker")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_LOST);
    final Path fresh = Files.createDirectories(tmp.resolve("fresh"));
    assertThat(AereDecidedStateDir.prepare(fresh, fresh)).as("control: nothing ever moved").isEqualTo(fresh);
  }

  /** T4 (W7): a state file this process cannot read is refused, not taken as absent (EIO from /proc/self/mem). */
  @Test
  public void anUnreadableStateFileIsRefused() throws IOException {
    final Path eio = Path.of("/proc/self/mem");
    assumeTrue(Files.isRegularFile(eio), "needs Linux /proc");
    final Path data = Files.createDirectories(tmp.resolve("data-eio"));
    Files.createSymbolicLink(data.resolve(AereDecidedHead.FILE_NAME), eio);
    // control of the method: a regular file to the node, whose read fails
    assertThat(AereDecidedStateDir.stateFiles(data)).containsExactly(AereDecidedHead.FILE_NAME);
    assertThat(catchThrowable(() -> Files.readAllBytes(data.resolve(AereDecidedHead.FILE_NAME))))
        .isInstanceOf(IOException.class);
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data, data)))
        .as("T4: an unreadable decided head, unset")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_UNREADABLE);
    final Path data2 = Files.createDirectories(tmp.resolve("data-eio2"));
    put(data2.resolve(AereDecidedHead.FILE_NAME), "HEAD-AT-H");
    Files.createDirectories(data2.resolve(AereDecisionJournal.DIRECTORY));
    Files.createSymbolicLink(data2.resolve(SEG), eio);
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data2, data2)))
        .as("T4: an unreadable journal segment, unset")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_UNREADABLE);
    final Path data3 = dataAsTheOldBinaryLeavesIt();
    final Path state = tmp.resolve("decided");
    AereDecidedStateDir.prepare(data3, state);
    Files.delete(AereDecidedStateDir.headFile(state));
    Files.createSymbolicLink(AereDecidedStateDir.headFile(state), eio);
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data3, state)))
        .as("T4: an unreadable decided head in the state directory")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_UNREADABLE);
  }

  /** T5 (W1): a first move killed during the copy (origin, no marker, data intact) is redone, not refused. */
  @Test
  public void anInterruptedCopyIsRedone() throws IOException {
    final Path data = Files.createDirectories(tmp.resolve("data"));
    final Path state = tmp.resolve("decided");
    put(data.resolve(AereDecidedHead.FILE_NAME), "HEAD-AT-H");
    put(data.resolve(SEG), "DECISION-AT-H+1");
    origin(state, data);
    put(state.resolve(AereDecidedHead.FILE_NAME), "HEAD-AT-H");
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data, state)))
        .as("T5: an interrupted copy is redone, not refused")
        .isNull();
    assertThat(Files.isRegularFile(state.resolve(SEG))).as("T5: the journal copied").isTrue();
    assertThat(read(state.resolve(SEG))).isEqualTo("DECISION-AT-H+1");
    assertThat(AereDecidedStateDir.stateFiles(data)).as("T5: the originals aside").isEmpty();
    // W1B: an older binary's move aside killed after the head left (head aside, the segment still in the data directory)
    final Path data2 = Files.createDirectories(tmp.resolve("data2"));
    final Path state2 = tmp.resolve("decided2");
    final Path aside = data2.resolve(AereDecidedStateDir.ASIDE_PREFIX + "2026-11-05T00-00-00Z");
    put(aside.resolve(AereDecidedHead.FILE_NAME), "HEAD-AT-H");
    put(data2.resolve(SEG), "DECISION-AT-H+1");
    origin(state2, data2);
    put(state2.resolve(AereDecidedHead.FILE_NAME), "HEAD-AT-H");
    put(state2.resolve(SEG), "DECISION-AT-H+1");
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data2, state2)))
        .as("T5: an interrupted move aside of an older binary is finished, not refused")
        .isNull();
    assertThat(AereDecidedStateDir.stateFiles(data2)).isEmpty();
    assertThat(read(aside.resolve(SEG))).isEqualTo("DECISION-AT-H+1");
    // control: a file in the state directory neither in the data directory nor aside is a second state
    final Path data3 = Files.createDirectories(tmp.resolve("data3"));
    final Path state3 = tmp.resolve("decided3");
    put(data3.resolve(AereDecidedHead.FILE_NAME), "HEAD-AT-H");
    origin(state3, data3);
    put(state3.resolve(SEG), "ANOTHER-DECISION");
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data3, state3)))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_TWO);
  }

  /** T6 (W3): the origin carries the node's address; another node at the same data path does not adopt the state. */
  @Test
  public void anotherNodeDoesNotAdoptTheState() throws IOException {
    final Path data = dataAsTheOldBinaryLeavesIt();
    final Path state = tmp.resolve("decided");
    final String a = "0xAA00000000000000000000000000000000000001";
    AereDecidedStateDir.prepare(data, state, a);
    assertThat(read(state.resolve(AereDecidedStateDir.ORIGIN)))
        .as("T6: the origin names the node")
        .contains("node 0xaa00000000000000000000000000000000000001");
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data, state, "0xbb00000000000000000000000000000000000002")))
        .as("T6: another node at the same data path")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_FOREIGN);
    assertThat(AereDecidedStateDir.prepare(data, state, a)).as("control: the same node starts").isEqualTo(state);
  }

  /** T7 (W4): an empty or blank value is unset (an environment file line "AERE_PQ_DECIDED_STATE_DIR="), exactly -2f. */
  @Test
  public void anEmptyValueIsUnset() {
    final Path data = tmp.resolve("data");
    assertThat(catchThrowable(() -> AereDecidedStateDir.resolve(data, null, "")))
        .as("T7: an empty variable is unset, not refused")
        .isNull();
    assertThat(AereDecidedStateDir.resolve(data, null, "")).isEqualTo(data);
    assertThat(AereDecidedStateDir.resolve(data, "  ", null)).isEqualTo(data);
    assertThat(AereDecidedStateDir.resolve(data, "", "/x/env")).isEqualTo(Path.of("/x/env"));
  }

  /** T8 (W5): a state directory inside the data directory is refused; on the same device outside it, a warning. */
  @Test
  public void aStateDirectoryInsideTheDataDirectoryIsRefused() throws IOException {
    final Path data = dataAsTheOldBinaryLeavesIt();
    final List<String> before = listing(data);
    assertThat(catchThrowable(() -> AereDecidedStateDir.prepare(data, data.resolve("aere-state"))))
        .as("T8: a state directory inside the data directory")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(AereDecidedStateDir.CODE_UNUSABLE);
    assertThat(listing(data)).as("nothing moved").isEqualTo(before);
    assertThat(AereDecidedStateDir.sameDevice(data, tmp)).as("the method of the warning").isTrue();
    assertThat(AereDecidedStateDir.prepare(data, tmp.resolve("decided"))).isEqualTo(tmp.resolve("decided"));
  }

  /**
   * T9 (V1): an origin that names no node is not adopted by a node that knows its address; production always passes it,
   * so only a start with the identity unknown (or a hand) writes such an origin.
   */
  @Test
  public void anOriginWithoutItsNodeIsNotAdopted() throws IOException {
    final Path data = dataAsTheOldBinaryLeavesIt();
    final Path state = tmp.resolve("decided");
    AereDecidedStateDir.prepare(data, state);
    assertThat(read(state.resolve(AereDecidedStateDir.ORIGIN))).as("fixture: the origin names no node").doesNotContain("node ");
    final List<String> before = listing(state);
    final AtomicReference<Path> chosen = new AtomicReference<>();
    final Throwable t =
        catchThrowable(() -> chosen.set(AereDecidedStateDir.prepare(data, state, "0xBB00000000000000000000000000000000000002")));
    assertThat(t)
        .withFailMessage("T9: node 0xbb... adopted an origin that names no node: %s", chosen.get())
        .isInstanceOf(IllegalStateException.class);
    assertThat(t).hasMessageStartingWith(AereDecidedStateDir.CODE_ANONYMOUS);
    assertThat(listing(state)).as("T9: nothing written").isEqualTo(before);
    assertThat(AereDecidedStateDir.prepare(data, state)).as("control: an unknown identity is not compared").isEqualTo(state);
  }
}
