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

import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPException;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.TreeMap;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-412, blocker 2, project 2(c): the journal of this validator's
 * own DECISIONS, written on the QBFT thread BEFORE the decided block is imported, and read at startup.
 *
 * <p>WHY. The decided head D moves after the import, on its own executor, and its file is written there. A process that
 * dies between the import and that write restarts with the block stored at h and D at h-1, so it runs h again, where an
 * honest proposer builds a NEW block over D; with a quorum of nodes in that window (a fleet restart) a second block is
 * decided at h with zero bad keys (D2.2). The journal closes the window: the record of the decision (the round's counted
 * commits, signed, and the sealed block itself) is durable before the block exists in the chain, so at startup the node
 * knows the decision and can PROVE it, to itself (the same Q1 predicate as the live collector, through {@code
 * AereDecisionEvidence}) and to a laggard (the echo).
 *
 * <p>FORMAT. A directory of append-only segments, {@code seg-<n / 64>.bin}, each a sequence of frames {@code length(4,
 * big-endian) || record || keccak256(record)}, where a record is {@code RLP["AERE-D412-DECISION-1", chainId, n, hash, r,
 * [commit, ...], sealedBlock]}: the commits are the encoded signed messages exactly as counted by the round, and the
 * sealed block is the block given to the importer (its RLP). Only the newest {@link #KEEP_HEIGHTS} heights are kept.
 *
 * <p>DURABILITY. Every write ends with {@code FileChannel.force(true)} on the segment, and a new segment also forces its
 * directory. It does NOT follow {@code aere.pq.sealStore.fsync}: that switch trades the seal cache's durability for speed,
 * and a journal that could be switched off would close the window only on the nodes that did not switch it off (J6).
 *
 * <p>READING. Frames are read in order; a short tail, a length beyond the file, or a checksum that does not match ends
 * that segment (an append-only file is torn only at its end; a record after a bad one cannot be trusted to be aligned),
 * and the reading goes on with the next segment. A record of another chain, another domain or that does not decode is
 * skipped and counted. Nothing here judges a decision: the reader returns records, the caller proves them.
 */
public final class AereDecisionJournal {

  private static final Logger LOG = LoggerFactory.getLogger(AereDecisionJournal.class);

  /** The directory under the node's data directory. */
  public static final String DIRECTORY = "aere-decided-journal";

  /** The domain label of a record. A new string: no other AERE structure starts with it. */
  public static final String DOMAIN = "AERE-D412-DECISION-1";

  /** Heights per segment. */
  public static final int SEGMENT_HEIGHTS = 64;

  /** Heights kept below the newest record (the window W of rule D). */
  public static final int KEEP_HEIGHTS = 256;

  /** A record larger than this is refused on write and treated as a torn frame on read. */
  public static final int MAX_RECORD_BYTES = 16 * 1024 * 1024;

  /** The alarm code of a write that failed (the window D2.2 is open again for that height). */
  public static final String CODE_WRITE = "AERE-D412-JOURNAL-01";

  private static final int CHECKSUM_BYTES = 32;

  /** How a segment is forced to disk; a test spies on it (J6). */
  @FunctionalInterface
  public interface Force {
    /**
     * Force a channel.
     *
     * @param channel the channel
     * @throws IOException when the force fails
     */
    void force(FileChannel channel) throws IOException;

    /** The production force: data and metadata. */
    Force ALWAYS = channel -> channel.force(true);
  }

  /** One decision. */
  public static final class JournalRecord {
    private final long chainId;
    private final long number;
    private final Hash hash;
    private final int round;
    private final List<Bytes> commits;
    private final Bytes sealedBlock;

    /**
     * A decision.
     *
     * @param chainId the chain id
     * @param number the height
     * @param hash the on-chain hash of the decided block
     * @param round the round that committed it
     * @param commits the round's counted commits, encoded
     * @param sealedBlock the sealed block given to the importer, as RLP
     */
    public JournalRecord(
        final long chainId,
        final long number,
        final Hash hash,
        final int round,
        final List<Bytes> commits,
        final Bytes sealedBlock) {
      if (number < 0 || round < 0) {
        throw new IllegalArgumentException("negative height or round");
      }
      this.chainId = chainId;
      this.number = number;
      this.hash = Objects.requireNonNull(hash, "hash");
      this.round = round;
      this.commits = List.copyOf(commits);
      this.sealedBlock = Objects.requireNonNull(sealedBlock, "sealedBlock");
    }

    /**
     * The chain id.
     *
     * @return the chain id
     */
    public long chainId() {
      return chainId;
    }

    /**
     * The height.
     *
     * @return the height
     */
    public long number() {
      return number;
    }

    /**
     * The on-chain hash of the decided block.
     *
     * @return the hash
     */
    public Hash hash() {
      return hash;
    }

    /**
     * The round that committed.
     *
     * @return the round
     */
    public int round() {
      return round;
    }

    /**
     * The counted commits, encoded.
     *
     * @return the commits
     */
    public List<Bytes> commits() {
      return commits;
    }

    /**
     * The sealed block, as RLP.
     *
     * @return the block
     */
    public Bytes sealedBlock() {
      return sealedBlock;
    }
  }

  private final Path directory;
  private final long chainId;
  private final Force force;
  private long newest = -1;
  private long skipped;
  private long torn;

  /**
   * A journal in {@code dataDirectory/}{@link #DIRECTORY}.
   *
   * @param dataDirectory the node's data directory
   * @param chainId the chain id every record must carry
   * @return the journal
   */
  public static AereDecisionJournal in(final Path dataDirectory, final long chainId) {
    return new AereDecisionJournal(dataDirectory.resolve(DIRECTORY), chainId, Force.ALWAYS);
  }

  /**
   * A journal in a directory, with a given force (tests).
   *
   * @param directory the journal's directory
   * @param chainId the chain id every record must carry
   * @param force how a segment is forced
   */
  public AereDecisionJournal(final Path directory, final long chainId, final Force force) {
    this.directory = Objects.requireNonNull(directory, "directory").toAbsolutePath();
    this.chainId = chainId;
    this.force = Objects.requireNonNull(force, "force");
  }

  /**
   * The journal's directory.
   *
   * @return the directory
   */
  public Path directory() {
    return directory;
  }

  /**
   * How this journal forces a segment (J6: the production journal forces always, whatever {@code
   * aere.pq.sealStore.fsync} says).
   *
   * @return the force
   */
  Force force() {
    return force;
  }

  /**
   * Append a decision durably: the frame is written and forced before this returns. Then the segments that end more than
   * {@link #KEEP_HEIGHTS} heights below the newest record are deleted.
   *
   * @param record the decision
   * @throws IOException when the write or the force fails (the caller counts it and alarms; the decision is still taken)
   */
  public synchronized void write(final JournalRecord record) throws IOException {
    if (record.chainId() != chainId) {
      throw new IllegalArgumentException(
          "record of chain " + record.chainId() + " in the journal of chain " + chainId);
    }
    final byte[] payload = encode(record);
    if (payload.length > MAX_RECORD_BYTES) {
      throw new IOException("record of " + payload.length + " bytes is above " + MAX_RECORD_BYTES);
    }
    final ByteBuffer frame = ByteBuffer.allocate(4 + payload.length + CHECKSUM_BYTES);
    frame.putInt(payload.length);
    frame.put(payload);
    frame.put(Hash.hash(Bytes.wrap(payload)).getBytes().toArrayUnsafe());
    frame.flip();
    Files.createDirectories(directory);
    final Path segment = segmentOf(record.number());
    final boolean created = !Files.exists(segment);
    try (FileChannel channel =
        FileChannel.open(
            segment, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND)) {
      while (frame.hasRemaining()) {
        channel.write(frame);
      }
      force.force(channel);
    }
    if (created) {
      try (FileChannel dir = FileChannel.open(directory, StandardOpenOption.READ)) {
        force.force(dir);
      }
    }
    newest = Math.max(newest, record.number());
    prune();
  }

  /**
   * Every intact record, newest height first; for the same height, the one written last first.
   *
   * @return the records
   */
  public synchronized List<JournalRecord> readAll() {
    final NavigableMap<Long, Path> segments = segments();
    final List<JournalRecord> out = new ArrayList<>();
    for (final Path segment : segments.values()) {
      final byte[] bytes;
      try {
        bytes = Files.readAllBytes(segment);
      } catch (final IOException e) {
        LOG.warn("AERE D-412 journal: cannot read {}: {}", segment, e.getMessage());
        continue;
      }
      final ByteBuffer in = ByteBuffer.wrap(bytes);
      while (in.remaining() > 0) {
        if (in.remaining() < 4) {
          torn++;
          break;
        }
        final int length = in.getInt();
        if (length < 0 || length > MAX_RECORD_BYTES || length + CHECKSUM_BYTES > in.remaining()) {
          torn++;
          break;
        }
        final byte[] payload = new byte[length];
        in.get(payload);
        final byte[] sum = new byte[CHECKSUM_BYTES];
        in.get(sum);
        if (!Arrays.equals(Hash.hash(Bytes.wrap(payload)).getBytes().toArrayUnsafe(), sum)) {
          torn++;
          LOG.warn(
              "AERE D-412 journal: a frame of {} fails its checksum; the rest of that segment is not read",
              segment.getFileName());
          break;
        }
        try {
          final JournalRecord record = decode(payload);
          if (record.chainId() != chainId) {
            skipped++;
            continue;
          }
          out.add(record);
          newest = Math.max(newest, record.number());
        } catch (final RLPException | IllegalArgumentException e) {
          skipped++;
          LOG.warn("AERE D-412 journal: a record of {} does not decode: {}", segment.getFileName(), e.getMessage());
        }
      }
    }
    // newest height first; within a height, the later write (later in the list) first
    final List<JournalRecord> ordered = new ArrayList<>(out.size());
    for (int i = out.size() - 1; i >= 0; i--) {
      ordered.add(out.get(i));
    }
    ordered.sort(Comparator.comparingLong(JournalRecord::number).reversed());
    return ordered;
  }

  /**
   * Frames that ended a segment early (torn tail, impossible length, wrong checksum), over this journal's reads.
   *
   * @return the count
   */
  public synchronized long torn() {
    return torn;
  }

  /**
   * Records skipped on read (another chain, another domain, not decodable).
   *
   * @return the count
   */
  public synchronized long skipped() {
    return skipped;
  }

  // ------------------------------------------------------------------------------------------
  // the record
  // ------------------------------------------------------------------------------------------

  static byte[] encode(final JournalRecord record) {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(Bytes.wrap(DOMAIN.getBytes(StandardCharsets.US_ASCII)));
    out.writeLongScalar(record.chainId());
    out.writeLongScalar(record.number());
    out.writeBytes(record.hash().getBytes());
    out.writeLongScalar(record.round());
    out.startList();
    for (final Bytes commit : record.commits()) {
      out.writeBytes(commit);
    }
    out.endList();
    out.writeBytes(record.sealedBlock());
    out.endList();
    return out.encoded().toArrayUnsafe();
  }

  static JournalRecord decode(final byte[] payload) {
    final BytesValueRLPInput in = new BytesValueRLPInput(Bytes.wrap(payload), false);
    in.enterList();
    final String domain = new String(in.readBytes().toArrayUnsafe(), StandardCharsets.US_ASCII);
    if (!DOMAIN.equals(domain)) {
      throw new IllegalArgumentException("domain '" + domain + "'");
    }
    final long chain = in.readLongScalar();
    final long number = in.readLongScalar();
    final Bytes hash = in.readBytes();
    if (hash.size() != 32) {
      throw new IllegalArgumentException("hash of " + hash.size() + " bytes");
    }
    final long round = in.readLongScalar();
    if (round > Integer.MAX_VALUE) {
      throw new IllegalArgumentException("round " + round);
    }
    final List<Bytes> commits = new ArrayList<>();
    in.enterList();
    while (!in.isEndOfCurrentList()) {
      commits.add(in.readBytes());
    }
    in.leaveList();
    final Bytes block = in.readBytes();
    in.leaveList();
    if (!in.isDone()) {
      throw new IllegalArgumentException("trailing bytes after the record");
    }
    return new JournalRecord(chain, number, Hash.wrap(Bytes32.wrap(hash)), (int) round, commits, block);
  }

  // ------------------------------------------------------------------------------------------
  // segments
  // ------------------------------------------------------------------------------------------

  private Path segmentOf(final long number) {
    return directory.resolve("seg-" + (number / SEGMENT_HEIGHTS) + ".bin");
  }

  private NavigableMap<Long, Path> segments() {
    final TreeMap<Long, Path> out = new TreeMap<>();
    if (!Files.isDirectory(directory)) {
      return out;
    }
    try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory, "seg-*.bin")) {
      for (final Path p : stream) {
        final String name = p.getFileName().toString();
        try {
          out.put(Long.parseLong(name.substring(4, name.length() - 4)), p);
        } catch (final NumberFormatException e) {
          LOG.warn("AERE D-412 journal: {} is not a segment; ignored", name);
        }
      }
    } catch (final IOException e) {
      LOG.warn("AERE D-412 journal: cannot list {}: {}", directory, e.getMessage());
    }
    return out;
  }

  private void prune() {
    final long keepFrom = newest - KEEP_HEIGHTS;
    if (keepFrom <= 0) {
      return;
    }
    for (final var e : segments().entrySet()) {
      final long lastHeightOfSegment = (e.getKey() + 1) * SEGMENT_HEIGHTS - 1;
      if (lastHeightOfSegment < keepFrom) {
        try {
          Files.deleteIfExists(e.getValue());
        } catch (final IOException ex) {
          LOG.warn("AERE D-412 journal: cannot delete {}: {}", e.getValue(), ex.getMessage());
        }
      }
    }
  }
}
