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

import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.CRC32;

import org.apache.tuweni.bytes.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AIP-21, SECOND HALF (2026-09-18): the finality window on disk.
 *
 * <p>The first half gave every validator a window of heard Falcon seals ({@link PqSealCache}) and a
 * method that reads it back ({@code aere_getPqFinality}). The window lived in memory only, so a node
 * that restarted answered {@code unavailable} for every block it had heard before the restart. This
 * class is the journal that carries the window across a restart.
 *
 * <p>SHAPE. One directory under the node's data directory, {@value #DIRECTORY_NAME}, holding
 * SEGMENT files of {@value #SEGMENT_BLOCKS} heights each ({@code w-<height / 64>.rlp}). A segment is
 * a sequence of FRAMES: {@code length(4, big endian) || payload || crc32(payload)(4)}, the payload
 * being the RLP list {@code [DOMAIN, chainId, blockNumber, blockHash, certificate]} with the
 * certificate encoded exactly as {@link PqSealStore} and the header encode it. Frames are only ever
 * APPENDED, one per heard block, when the next height begins; whole segments below the window are
 * deleted. The footprint is therefore bounded by the window, whatever the age of the node.
 *
 * <p>WHY THIS IS NOT A8 IN ANOTHER COAT, the same argument as {@link PqSealStore}: a seal is
 * SELF-VERIFYING. Nothing read from this directory is believed. {@link PqSealCache} re-verifies
 * every seal against the registry epoch bound at its height, over the message rebuilt from the
 * CANONICAL hash this process reads from its own chain at that height; a frame for a hash that is
 * not canonical is dropped before a single signature is looked at. A forged journal can obtain the
 * empty window an absent journal already gives, and nothing else.
 *
 * <p>WHAT A FAULT COSTS. Every method here is written not to throw on bad input: a torn tail (the
 * node died mid-append), a flipped byte, a directory where a file should be, a journal from another
 * chain. A bad frame costs that frame and what FOLLOWS it in the same segment (a frame boundary
 * cannot be trusted after a bad length), never the node. Writes are best effort and unsynced: the
 * head file of {@link PqSealStore} is the one liveness depends on, and it keeps its fsync.
 */
public final class PqSealWindowStore {

  private static final Logger LOG = LoggerFactory.getLogger(PqSealWindowStore.class);

  /** Directory name under the node's data directory. */
  public static final String DIRECTORY_NAME = "aere-pq-seal-window";

  /** Domain separator of a frame payload. */
  public static final String DOMAIN = "AERE-PQ-SEALWINDOW-1";

  private static final Bytes DOMAIN_BYTES = Bytes.wrap(DOMAIN.getBytes(StandardCharsets.US_ASCII));

  /**
   * 1(b) (2026-10-01): the domain of a ROUND-BOUND frame, one per (n, r, hash), for the heights whose commit seals
   * name their round: RLP["AERE-PQ-SEALWINDOW-2", chainId, n, r, hash, [[index, signature], ...]]. Below H_r the
   * frames are form 1, byte for byte as before; the reader drops a frame whose form is wrong for its height.
   */
  public static final String DOMAIN_2 = "AERE-PQ-SEALWINDOW-2";

  private static final Bytes DOMAIN_2_BYTES = Bytes.wrap(DOMAIN_2.getBytes(StandardCharsets.US_ASCII));

  /** The round of a form-1 frame: none. */
  public static final int NO_ROUND = -1;

  /** Heights per segment file. */
  public static final long SEGMENT_BLOCKS = 64L;

  /** A segment larger than this is ignored whole. */
  public static final long MAX_SEGMENT_BYTES = 64L * 1024L * 1024L;

  /** A frame payload larger than this ends the reading of its segment. */
  public static final int MAX_FRAME_BYTES = 4 * 1024 * 1024;

  /** More seals than this in one frame is not a certificate. */
  public static final int MAX_SEALS = 1024;

  /** System property: {@code false} turns the journal off (the window is then memory only). */
  public static final String PROPERTY_PERSIST = "aere.pq.finality.persist";

  private static final Pattern SEGMENT_NAME = Pattern.compile("^w-(\\d{1,18})\\.rlp$");

  private PqSealWindowStore() {}

  /**
   * One heard block as the journal holds it. Unverified: the caller verifies.
   *
   * @param blockNumber the height
   * @param round the round the seals were given in (form 2), or {@link #NO_ROUND} (form 1)
   * @param blockHash the round-independent on-chain hash the seals were heard for
   * @param seals the heard seals, index-sorted
   */
  public record Heard(long blockNumber, int round, Bytes blockHash, List<FalconSeal> seals) {
    /**
     * A form-1 frame (no round), as before 1(b).
     *
     * @param blockNumber the height
     * @param blockHash the on-chain hash
     * @param seals the heard seals
     */
    public Heard(final long blockNumber, final Bytes blockHash, final List<FalconSeal> seals) {
      this(blockNumber, NO_ROUND, blockHash, seals);
    }
  }

  /**
   * Whether the journal is enabled for this process.
   *
   * @return false only when {@value #PROPERTY_PERSIST} is {@code false}
   */
  public static boolean enabled() {
    return !"false".equalsIgnoreCase(System.getProperty(PROPERTY_PERSIST));
  }

  /**
   * The journal directory of a node.
   *
   * @param dataDirectory the node's data directory
   * @return the directory the segments live in
   */
  public static Path directoryIn(final Path dataDirectory) {
    return dataDirectory.resolve(DIRECTORY_NAME);
  }

  /**
   * The segment file a height belongs to.
   *
   * @param directory the journal directory
   * @param blockNumber the height
   * @return the segment path
   */
  public static Path segmentFor(final Path directory, final long blockNumber) {
    return directory.resolve("w-" + (blockNumber / SEGMENT_BLOCKS) + ".rlp");
  }

  /**
   * Encode one frame payload.
   *
   * @param chainId the chain id
   * @param heard the heard block
   * @return the RLP payload
   */
  public static byte[] encode(final long chainId, final Heard heard) {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    final boolean form2 = heard.round() != NO_ROUND;
    out.writeBytes(form2 ? DOMAIN_2_BYTES : DOMAIN_BYTES);
    out.writeLongScalar(chainId);
    out.writeLongScalar(heard.blockNumber());
    if (form2) {
      out.writeIntScalar(heard.round());
    }
    out.writeBytes(heard.blockHash());
    PqAnchor.writeCertificate(out, heard.seals());
    out.endList();
    return out.encoded().toArrayUnsafe();
  }

  /**
   * Append one heard block to its segment. Best effort, unsynced.
   *
   * @param directory the journal directory
   * @param chainId the chain id
   * @param heard the heard block
   * @throws IOException when the file system refuses; the caller logs and carries on
   */
  public static void append(final Path directory, final long chainId, final Heard heard)
      throws IOException {
    Files.createDirectories(directory);
    final byte[] payload = encode(chainId, heard);
    final CRC32 crc = new CRC32();
    crc.update(payload, 0, payload.length);
    final ByteBuffer frame = ByteBuffer.allocate(4 + payload.length + 4);
    frame.putInt(payload.length);
    frame.put(payload);
    frame.putInt((int) crc.getValue());
    frame.flip();
    try (FileChannel channel =
        FileChannel.open(
            segmentFor(directory, heard.blockNumber()),
            StandardOpenOption.CREATE,
            StandardOpenOption.WRITE,
            StandardOpenOption.APPEND)) {
      while (frame.hasRemaining()) {
        channel.write(frame);
      }
    }
  }

  /**
   * Delete every segment that lies WHOLLY below the window.
   *
   * @param directory the journal directory
   * @param highestBlock the highest height heard
   * @param window the retention window in blocks
   * @return how many segment files were deleted
   */
  public static int pruneSegments(final Path directory, final long highestBlock, final long window) {
    if (directory == null || !Files.isDirectory(directory)) {
      return 0;
    }
    final long oldestKept = Math.max(0L, highestBlock - window);
    int deleted = 0;
    try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory)) {
      for (final Path file : stream) {
        final Matcher m = SEGMENT_NAME.matcher(file.getFileName().toString());
        if (!m.matches()) {
          continue;
        }
        final long lastHeightOfSegment = (Long.parseLong(m.group(1)) + 1L) * SEGMENT_BLOCKS - 1L;
        if (lastHeightOfSegment < oldestKept) {
          try {
            Files.deleteIfExists(file);
            deleted++;
          } catch (final IOException e) {
            LOG.debug("AERE FEREASTRA-SIGILII: could not delete {} ({}).", file, e.toString());
          }
        }
      }
    } catch (final IOException | RuntimeException e) {
      LOG.debug("AERE FEREASTRA-SIGILII: could not list {} ({}).", directory, e.toString());
    }
    return deleted;
  }

  /**
   * Read every frame for a height range, oldest first. Never throws; never verifies.
   *
   * @param directory the journal directory
   * @param chainId the chain id this node runs
   * @param fromBlock the lowest height wanted, inclusive
   * @param toBlock the highest height wanted, inclusive
   * @return the frames that decoded, for this chain, within the range
   */
  public static List<Heard> readAll(
      final Path directory, final long chainId, final long fromBlock, final long toBlock) {
    final List<Heard> out = new ArrayList<>();
    if (directory == null || toBlock < fromBlock || !Files.isDirectory(directory)) {
      return out;
    }
    final List<Path> segments = new ArrayList<>();
    try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory)) {
      for (final Path file : stream) {
        final Matcher m = SEGMENT_NAME.matcher(file.getFileName().toString());
        if (!m.matches()) {
          continue;
        }
        final long first = Long.parseLong(m.group(1)) * SEGMENT_BLOCKS;
        final long last = first + SEGMENT_BLOCKS - 1L;
        if (last >= fromBlock && first <= toBlock) {
          segments.add(file);
        }
      }
    } catch (final IOException | RuntimeException e) {
      LOG.warn(
          "AERE FEREASTRA-SIGILII: the window journal {} could not be listed ({}); IGNORED, the "
              + "window starts empty exactly as it did before this journal existed.",
          directory,
          e.toString());
      return out;
    }
    for (final Path segment : segments) {
      readSegment(segment, chainId, fromBlock, toBlock, out);
    }
    out.sort(Comparator.comparingLong(Heard::blockNumber));
    return out;
  }

  private static void readSegment(
      final Path segment,
      final long chainId,
      final long fromBlock,
      final long toBlock,
      final List<Heard> out) {
    final byte[] raw;
    try {
      if (!Files.isRegularFile(segment)) {
        return;
      }
      final long size = Files.size(segment);
      if (size <= 0 || size > MAX_SEGMENT_BYTES) {
        LOG.warn(
            "AERE FEREASTRA-SIGILII: segment {} has an implausible size ({} bytes); IGNORED.",
            segment,
            size);
        return;
      }
      raw = Files.readAllBytes(segment);
    } catch (final IOException | RuntimeException e) {
      LOG.warn(
          "AERE FEREASTRA-SIGILII: segment {} could not be read ({}); IGNORED.",
          segment,
          e.toString());
      return;
    }
    final ByteBuffer buffer = ByteBuffer.wrap(raw);
    int frames = 0;
    while (buffer.remaining() >= 8) {
      final int length = buffer.getInt();
      if (length <= 0 || length > MAX_FRAME_BYTES || buffer.remaining() < length + 4) {
        LOG.info(
            "AERE FEREASTRA-SIGILII: segment {} ends in a torn or implausible frame after {} good "
                + "frame(s); what follows it is dropped.",
            segment,
            frames);
        return;
      }
      final byte[] payload = new byte[length];
      buffer.get(payload);
      final int storedCrc = buffer.getInt();
      final CRC32 crc = new CRC32();
      crc.update(payload, 0, payload.length);
      if ((int) crc.getValue() != storedCrc) {
        LOG.warn(
            "AERE FEREASTRA-SIGILII: segment {} holds a frame whose checksum does not match after "
                + "{} good frame(s); it and what follows it are dropped.",
            segment,
            frames);
        return;
      }
      frames++;
      final Heard heard = decode(payload, chainId);
      if (heard != null && heard.blockNumber() >= fromBlock && heard.blockNumber() <= toBlock) {
        out.add(heard);
      }
    }
  }

  private static Heard decode(final byte[] payload, final long chainId) {
    try {
      final RLPInput in = new BytesValueRLPInput(Bytes.wrap(payload), false);
      in.enterList();
      final Bytes domain = in.readBytes();
      final boolean form2 = DOMAIN_2_BYTES.equals(domain);
      if (!form2 && !DOMAIN_BYTES.equals(domain)) {
        return null;
      }
      if (in.readLongScalar() != chainId) {
        return null;
      }
      final long blockNumber = in.readLongScalar();
      final int round = form2 ? in.readIntScalar() : NO_ROUND;
      if (form2 && (round < 0 || round > PqAnchorV3.MAX_ROUND)) {
        return null;
      }
      final Bytes blockHash = in.readBytes();
      if (blockNumber < 0 || blockHash.size() != 32) {
        return null;
      }
      final List<FalconSeal> seals = new ArrayList<>();
      in.enterList();
      while (!in.isEndOfCurrentList()) {
        if (seals.size() >= MAX_SEALS) {
          return null;
        }
        in.enterList();
        final int index = in.readIntScalar();
        final Bytes signature = in.readBytes();
        in.leaveList();
        seals.add(new FalconSeal(index, signature));
      }
      in.leaveList();
      in.leaveList();
      return new Heard(blockNumber, round, blockHash, seals);
    } catch (final RuntimeException e) {
      return null;
    }
  }

  /**
   * Count the frames of a journal, for tests and for the operator's curiosity. Never throws.
   *
   * @param directory the journal directory
   * @param chainId the chain id
   * @return how many frames decode for this chain, at any height
   */
  public static int frameCount(final Path directory, final long chainId) {
    return readAll(directory, chainId, 0L, Long.MAX_VALUE).size();
  }

  /**
   * The seals of one frame collection, for callers that hold a plain collection.
   *
   * @param blockNumber the height
   * @param blockHash the on-chain hash
   * @param seals the heard seals
   * @return the frame value, seals index-sorted
   */
  public static Heard heard(
      final long blockNumber, final Bytes blockHash, final Collection<FalconSeal> seals) {
    return new Heard(blockNumber, blockHash, PqAnchor.sortedByIndex(new ArrayList<>(seals)));
  }

  /**
   * A form-2 frame value: the seals of ONE round of a round-bound height (1(b)).
   *
   * @param blockNumber the height
   * @param round the round
   * @param blockHash the on-chain hash
   * @param seals the heard seals of that round
   * @return the frame value, seals index-sorted
   */
  public static Heard heardRound(
      final long blockNumber, final int round, final Bytes blockHash, final Collection<FalconSeal> seals) {
    return new Heard(blockNumber, round, blockHash, PqAnchor.sortedByIndex(new ArrayList<>(seals)));
  }
}
