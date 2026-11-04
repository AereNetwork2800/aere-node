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
/*
 * AERE D-412, project 2(c), the journal of decisions (AereDecisionJournal), its own probes. Each has the plant that must
 * turn it red, set at RUN time in the class under test (a condition made false, never code removed):
 *  - roundTripNewestFirst: three decisions written, read back newest first, byte for byte.
 *  - sameHeightTheLaterWriteFirst: two records at one height (a round re-decided after a restart is impossible, but a
 *    record re-written is not): the later one comes first.
 *  - tornTailIsIgnored (J7): a frame cut short at the end of a segment is ignored and counted; the records before it
 *    stay. Plant "fara-suma" does not matter here (the length check ends it).
 *  - wrongChecksumEndsTheSegment (J7): one byte of the LAST record's payload flipped: that record is not returned.
 *    Plant "fara-suma" (the checksum not compared) -> the altered record is returned, RED.
 *  - productionJournalForcesWhateverTheSealStoreSays (J6): with aere.pq.sealStore.fsync=false the production journal
 *    still forces every write. Plant "jurnal-asculta-de-sealStore" -> RED.
 *  - everyWriteIsForced (J6): a spy on the force sees one call per write plus one per new segment directory.
 *  - anotherChainIsSkipped: a record of chain 28001 in the journal of chain 2800 is skipped and counted.
 *  - oldSegmentsArePruned: only the segments within KEEP_HEIGHTS below the newest record remain.
 *  - aRecordOfAnotherChainIsRefusedOnWrite.
 */
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.datatypes.Hash;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

public class AereDecisionJournalTest {

  private static final long CHAIN = 2800L;

  @TempDir Path dir;

  @AfterEach
  void clearProperty() {
    System.clearProperty("aere.pq.sealStore.fsync");
  }

  private static AereDecisionJournal.JournalRecord record(final long n, final int round, final int seed) {
    return new AereDecisionJournal.JournalRecord(
        CHAIN,
        n,
        Hash.hash(Bytes.of((byte) seed, (byte) (n & 0xff), (byte) round)),
        round,
        List.of(Bytes.of(1, 2, 3, seed), Bytes.of(4, 5, 6, seed)),
        Bytes.of(9, 9, 9, (int) (n & 0xff)));
  }

  private AereDecisionJournal journal(final AereDecisionJournal.Force force) {
    return new AereDecisionJournal(dir.resolve(AereDecisionJournal.DIRECTORY), CHAIN, force);
  }

  private static void assertSame(final AereDecisionJournal.JournalRecord a, final AereDecisionJournal.JournalRecord b) {
    assertThat(a.chainId()).isEqualTo(b.chainId());
    assertThat(a.number()).isEqualTo(b.number());
    assertThat(a.hash()).isEqualTo(b.hash());
    assertThat(a.round()).isEqualTo(b.round());
    assertThat(a.commits()).isEqualTo(b.commits());
    assertThat(a.sealedBlock()).isEqualTo(b.sealedBlock());
  }

  private Path onlySegment() throws IOException {
    try (Stream<Path> s = Files.list(dir.resolve(AereDecisionJournal.DIRECTORY))) {
      final List<Path> all = s.toList();
      assertThat(all).hasSize(1);
      return all.get(0);
    }
  }

  @Test
  public void roundTripNewestFirst() throws IOException {
    final AereDecisionJournal j = journal(AereDecisionJournal.Force.ALWAYS);
    final AereDecisionJournal.JournalRecord r1 = record(100, 0, 1);
    final AereDecisionJournal.JournalRecord r2 = record(101, 2, 2);
    final AereDecisionJournal.JournalRecord r3 = record(102, 0, 3);
    j.write(r1);
    j.write(r2);
    j.write(r3);
    final List<AereDecisionJournal.JournalRecord> back = journal(AereDecisionJournal.Force.ALWAYS).readAll();
    assertThat(back).hasSize(3);
    assertSame(back.get(0), r3);
    assertSame(back.get(1), r2);
    assertSame(back.get(2), r1);
  }

  @Test
  public void sameHeightTheLaterWriteFirst() throws IOException {
    final AereDecisionJournal j = journal(AereDecisionJournal.Force.ALWAYS);
    j.write(record(200, 0, 1));
    j.write(record(200, 1, 2));
    final List<AereDecisionJournal.JournalRecord> back = j.readAll();
    assertThat(back).hasSize(2);
    assertThat(back.get(0).round()).isEqualTo(1);
    assertThat(back.get(1).round()).isEqualTo(0);
  }

  @Test
  public void tornTailIsIgnored() throws IOException {
    final AereDecisionJournal j = journal(AereDecisionJournal.Force.ALWAYS);
    j.write(record(300, 0, 1));
    j.write(record(301, 0, 2));
    // a third frame cut short: its length says 1000 bytes, only 7 follow
    Files.write(onlySegment(), new byte[] {0, 0, 3, (byte) 0xe8, 1, 2, 3, 4, 5, 6, 7}, StandardOpenOption.APPEND);
    final AereDecisionJournal reader = journal(AereDecisionJournal.Force.ALWAYS);
    final List<AereDecisionJournal.JournalRecord> back = reader.readAll();
    assertThat(back).extracting(AereDecisionJournal.JournalRecord::number).containsExactly(301L, 300L);
    assertThat(reader.torn()).isEqualTo(1);
  }

  @Test
  public void wrongChecksumEndsTheSegment() throws IOException {
    final AereDecisionJournal j = journal(AereDecisionJournal.Force.ALWAYS);
    j.write(record(400, 0, 1));
    j.write(record(401, 0, 2));
    final Path seg = onlySegment();
    final byte[] bytes = Files.readAllBytes(seg);
    // a byte inside the LAST record's payload (well before its 32-byte checksum)
    bytes[bytes.length - 40] ^= 0x01;
    Files.write(seg, bytes);
    final AereDecisionJournal reader = journal(AereDecisionJournal.Force.ALWAYS);
    final List<AereDecisionJournal.JournalRecord> back = reader.readAll();
    assertThat(back).extracting(AereDecisionJournal.JournalRecord::number).containsExactly(400L);
    assertThat(reader.torn()).isEqualTo(1);
  }

  @Test
  public void productionJournalForcesWhateverTheSealStoreSays() {
    System.setProperty("aere.pq.sealStore.fsync", "false");
    final AereDecisionJournal j = AereDecisionJournal.in(dir, CHAIN);
    assertThat(j.force()).isSameAs(AereDecisionJournal.Force.ALWAYS);
    assertThat(j.directory()).isEqualTo(dir.resolve(AereDecisionJournal.DIRECTORY).toAbsolutePath());
  }

  @Test
  public void everyWriteIsForced() throws IOException {
    final AtomicInteger forced = new AtomicInteger();
    final AereDecisionJournal.Force spy =
        (FileChannel ch) -> {
          forced.incrementAndGet();
          ch.force(true);
        };
    final AereDecisionJournal j = journal(spy);
    j.write(record(500, 0, 1)); // new segment: the frame, then the directory
    assertThat(forced.get()).isEqualTo(2);
    j.write(record(501, 0, 2)); // same segment: the frame only
    assertThat(forced.get()).isEqualTo(3);
    j.write(record(512, 0, 3)); // 512 / 64 = 8, a new segment again
    assertThat(forced.get()).isEqualTo(5);
  }

  @Test
  public void anotherChainIsSkipped() throws IOException {
    final AereDecisionJournal other =
        new AereDecisionJournal(dir.resolve(AereDecisionJournal.DIRECTORY), 28001L, AereDecisionJournal.Force.ALWAYS);
    other.write(
        new AereDecisionJournal.JournalRecord(28001L, 600, Hash.ZERO, 0, List.of(Bytes.of(1)), Bytes.of(2)));
    final AereDecisionJournal j = journal(AereDecisionJournal.Force.ALWAYS);
    j.write(record(601, 0, 1));
    final List<AereDecisionJournal.JournalRecord> back = j.readAll();
    assertThat(back).extracting(AereDecisionJournal.JournalRecord::number).containsExactly(601L);
    assertThat(j.skipped()).isEqualTo(1);
  }

  @Test
  public void oldSegmentsArePruned() throws IOException {
    final AereDecisionJournal j = journal(AereDecisionJournal.Force.ALWAYS);
    for (long n = 0; n <= 1024; n += 64) {
      j.write(record(n, 0, (int) (n & 0x7f)));
    }
    // newest 1024: kept from 1024 - 256 = 768, i.e. segments 12 (768..831) and above
    final List<AereDecisionJournal.JournalRecord> back = j.readAll();
    assertThat(back).extracting(AereDecisionJournal.JournalRecord::number).containsExactly(1024L, 960L, 896L, 832L, 768L);
    try (Stream<Path> s = Files.list(dir.resolve(AereDecisionJournal.DIRECTORY))) {
      assertThat(s.count()).isEqualTo(5);
    }
  }

  @Test
  public void aRecordOfAnotherChainIsRefusedOnWrite() {
    final AereDecisionJournal j = journal(AereDecisionJournal.Force.ALWAYS);
    assertThatThrownBy(
            () ->
                j.write(new AereDecisionJournal.JournalRecord(1L, 1, Hash.ZERO, 0, List.of(), Bytes.of(1))))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
