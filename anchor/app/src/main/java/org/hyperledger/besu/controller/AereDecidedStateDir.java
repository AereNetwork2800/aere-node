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

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecisionJournal;
import org.hyperledger.besu.datatypes.Hash;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import org.apache.tuweni.bytes.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-587 (2026-11-05): where the durable state of rule D lives, the decided head file ({@link AereDecidedHead#FILE_NAME})
 * and the journal of decisions ({@link AereDecisionJournal#DIRECTORY}).
 *
 * <p>WHY. Both are written durably on the path of every decision: the journal on the QBFT thread before the import (D-412
 * 2(c)), the decided head before the next height starts (only D starts a height). On a network volume that crawls (await
 * of hundreds of milliseconds, 2800 on 2026-10-26 and 2026-10-31..11-02) every decision waits for it; a directory on the
 * host's LOCAL disk keeps both writes off that volume. NOT a cure for a volume that STOPS (2800, 2026-11-04 15:02:23-15:12:44Z):
 * the import of the block into the database waits for the same volume (measured on 28099, 2026-11-05).
 *
 * <p>UNSET (the default, an empty or blank value included): the data directory, exactly as before; nothing is written or
 * moved here. Two refusals guard the state of an earlier move: a data directory carrying the marker of a move ({@value
 * #CODE_LOST}), or holding no rule-D state while a directory put aside by a move holds it ({@value #CODE_LOST}); and every
 * state file must be readable ({@value #CODE_UNREADABLE}), since an unreadable decided head would be taken as absent.
 *
 * <p>SET to another directory: absolute, outside the data directory, creatable and writable (a probe file is written and
 * forced at startup, in the journal's directory too, {@value #CODE_UNUSABLE}); a directory on the same device as the data
 * directory is accepted with a warning ({@value #WARN_SAME_DEVICE}). It carries an origin file ({@value #ORIGIN}) naming
 * the data directory it serves and, when known, the node's address (an origin without it is refused by a node that knows
 * its address, {@value #CODE_ANONYMOUS}); the data directory carries a marker ({@value #MARKER})
 * naming it, the directory the originals are put aside in and each original's keccak256. The order of the first move is
 * fixed, so that a kill at any step leaves a state the next start resolves without a human: (1) the origin, (2) the copy
 * (temporary file, force, atomic rename, force of the directory), read back byte for byte, (3) the marker, (4) the
 * originals moved aside (kept, never deleted here). Without the marker the node never ran from the state directory (the
 * marker is written before the state directory is returned), so the data directory is authoritative and an interrupted
 * copy is redone; with it the state directory is authoritative and originals still in the data directory are put aside,
 * when each one is byte for byte the original the marker names. The node never chooses between two states ({@value
 * #CODE_TWO}); a marker whose directory does not carry this node's origin (a wiped disk, a replaced server, another mount)
 * is {@value #CODE_LOST}; an origin of another data directory or another node, or state without an origin, is {@value
 * #CODE_FOREIGN}.
 *
 * <p>NOT covered here, by design: going back to a binary that knows nothing of this setting reads the data directory, where
 * the state no longer is. The copy back belongs to the rollback tool, with the node stopped.
 */
public final class AereDecidedStateDir {

  private static final Logger LOG = LoggerFactory.getLogger(AereDecidedStateDir.class);

  /** System property: the directory of rule D's durable state. Unset or blank: the data directory. */
  public static final String PROPERTY = "aere.pq.decided.stateDir";

  /** Environment twin of {@link #PROPERTY}. */
  public static final String ENV = "AERE_PQ_DECIDED_STATE_DIR";

  /** In the data directory, after a move: where the state went. */
  public static final String MARKER = "aere-decided-MOVED";

  /** In the state directory: the data directory it serves. */
  public static final String ORIGIN = "aere-decided-ORIGIN";

  /** The prefix of the subdirectory the moved files are put aside in, inside the data directory. */
  public static final String ASIDE_PREFIX = "aere-decided-moved-";

  /** The directory is not absolute, inside the data directory, cannot be created, or cannot be written and forced. */
  public static final String CODE_UNUSABLE = "AERE-D587-STATE-01";

  /** Both the data directory and the state directory hold rule-D state. */
  public static final String CODE_TWO = "AERE-D587-STATE-02";

  /** The state was moved, and the directory the node is started with does not hold it. */
  public static final String CODE_LOST = "AERE-D587-STATE-03";

  /** The copy failed or did not read back identical. */
  public static final String CODE_COPY = "AERE-D587-STATE-04";

  /** The state directory belongs to another data directory or another node, or holds state without an origin. */
  public static final String CODE_FOREIGN = "AERE-D587-STATE-05";

  /** A rule-D state file cannot be read by this process (it would be taken as absent). */
  public static final String CODE_UNREADABLE = "AERE-D587-STATE-06";

  /**
   * The origin names no node while this node's identity is known. A node that knows its identity (every production start:
   * the controller passes its address) always writes it into a new origin, so an origin without it was not written by
   * such a start, and adopting it would let any node at the same data path take the state (V1, 2026-11-05).
   */
  public static final String CODE_ANONYMOUS = "AERE-D587-STATE-07";

  /** The warning of a state directory on the same device as the data directory. */
  public static final String WARN_SAME_DEVICE = "AERE-D587-SAME-DEVICE";

  private static final String MARKER_MAGIC = "aere-decided-moved v1";
  private static final String ORIGIN_MAGIC = "aere-decided-origin v1";
  private static final String PROBE = ".aere-decided-probe";

  private AereDecidedStateDir() {}

  private static boolean isBlank(final String value) {
    return value == null || value.trim().isEmpty();
  }

  /**
   * The state directory from a property and an environment value (the property wins). An empty or blank value is unset (an
   * environment file line "AERE_PQ_DECIDED_STATE_DIR=" behaves as no line).
   *
   * @param dataDirectory the node's data directory
   * @param property the system property value, possibly null
   * @param env the environment value, possibly null
   * @return the state directory; the data directory itself when neither is set
   * @throws IllegalStateException {@value #CODE_UNUSABLE} when a value is present but relative
   */
  public static Path resolve(final Path dataDirectory, final String property, final String env) {
    final String raw = !isBlank(property) ? property : (!isBlank(env) ? env : null);
    if (raw == null) {
      return dataDirectory;
    }
    final String value = raw.trim();
    if (!Path.of(value).isAbsolute()) {
      throw new IllegalStateException(
          CODE_UNUSABLE
              + ": "
              + PROPERTY
              + " / "
              + ENV
              + " is set but not an absolute directory: '"
              + raw
              + "'. A mistyped value must refuse to start, never fall back to the data directory.");
    }
    return Path.of(value);
  }

  /**
   * The state directory of this process.
   *
   * @param dataDirectory the node's data directory
   * @return the state directory
   */
  public static Path fromSystem(final Path dataDirectory) {
    return resolve(dataDirectory, System.getProperty(PROPERTY), System.getenv(ENV));
  }

  /**
   * The decided head file in a state directory.
   *
   * @param stateDirectory the state directory
   * @return the file
   */
  public static Path headFile(final Path stateDirectory) {
    return stateDirectory.resolve(AereDecidedHead.FILE_NAME);
  }

  /**
   * The state directory of an installed decided head: the journal lives next to its file, always.
   *
   * @param headFile the decided head's file ({@link AereDecidedHead#file})
   * @param dataDirectory the fallback when the file has no parent
   * @return the directory
   */
  public static Path of(final Path headFile, final Path dataDirectory) {
    final Path parent = headFile.toAbsolutePath().getParent();
    return parent != null ? parent : dataDirectory;
  }

  /**
   * {@link #prepare(Path, Path, String)} with the node's identity unknown (the origin's node is not compared).
   *
   * @param dataDirectory the node's data directory
   * @param stateDirectory the state directory ({@link #fromSystem})
   * @return the directory the decided head and the journal must use
   * @throws IllegalStateException with one of the codes of this class
   */
  public static Path prepare(final Path dataDirectory, final Path stateDirectory) {
    return prepare(dataDirectory, stateDirectory, "");
  }

  /**
   * Make the state directory ready before the decided head and the journal are opened: move the state from the data
   * directory when it is there, finish a move a kill interrupted, or refuse with a named code. Unset (state directory ==
   * data directory): nothing is written.
   *
   * @param dataDirectory the node's data directory
   * @param stateDirectory the state directory ({@link #fromSystem})
   * @param nodeIdentity this node's address (0x...), or empty when unknown; written into a new origin and compared with
   *     the origin's
   * @return the directory the decided head and the journal must use
   * @throws IllegalStateException with one of the codes of this class
   */
  public static Path prepare(final Path dataDirectory, final Path stateDirectory, final String nodeIdentity) {
    final Path data = dataDirectory.toAbsolutePath().normalize();
    final Path state = stateDirectory.toAbsolutePath().normalize();
    final String node = nodeIdentity == null ? "" : nodeIdentity.trim().toLowerCase(Locale.ROOT);
    final Path markerFile = data.resolve(MARKER);
    final Optional<List<String>> markerLines = readLines(markerFile, MARKER_MAGIC);
    final Optional<String> marker = markerLines.map(l -> value(l, "target ", markerFile));
    if (state.equals(data)) {
      if (marker.isPresent()) {
        throw refuse(
            CODE_LOST,
            "the data directory "
                + data
                + " says its rule-D state was moved to "
                + marker.get()
                + ", and "
                + PROPERTY
                + " is unset. Set it to that directory, or copy the state back with the rollback tool (which removes "
                + MARKER
                + ").");
      }
      final List<String> here = stateFiles(data);
      final Optional<String> movedAside = here.isEmpty() ? asideHoldingState(data) : Optional.empty();
      if (movedAside.isPresent()) {
        throw refuse(
            CODE_LOST,
            "the data directory "
                + data
                + " holds no rule-D state, and "
                + movedAside.get()
                + " holds the state a move put aside with no "
                + MARKER
                + " (a move interrupted by an older binary): set "
                + PROPERTY
                + " to the directory it was moved to, or copy it back by hand; the node does not start without it");
      }
      requireReadable(data, here);
      return dataDirectory;
    }
    if (state.startsWith(data)) {
      throw refuse(
          CODE_UNUSABLE,
          "the state directory " + state + " is inside the data directory " + data + ": it would share its volume");
    }
    if (marker.isPresent() && !Path.of(marker.get()).normalize().equals(state)) {
      throw refuse(
          CODE_LOST,
          "the data directory " + data + " says its rule-D state was moved to " + marker.get() + ", not to " + state);
    }
    probe(state);
    if (sameDevice(data, state)) {
      LOG.warn(
          "{}: the rule-D state directory {} is on the same device as the data directory {}; it keeps the state off"
              + " the data volume only on another device",
          WARN_SAME_DEVICE,
          state,
          data);
    }
    final Path originFile = state.resolve(ORIGIN);
    final Optional<List<String>> originLines = readLines(originFile, ORIGIN_MAGIC);
    final Optional<String> origin = originLines.map(l -> value(l, "data ", originFile));
    if (origin.isPresent() && !Path.of(origin.get()).normalize().equals(data)) {
      throw refuse(CODE_FOREIGN, "the state directory " + state + " serves the data directory " + origin.get());
    }
    final String originNode = originLines.map(l -> optionalValue(l, "node ")).orElse("");
    if (!originNode.isEmpty() && !node.isEmpty() && !originNode.equals(node)) {
      throw refuse(
          CODE_FOREIGN,
          "the state directory " + state + " holds the rule-D state of node " + originNode + ", not of this node " + node);
    }
    if (originLines.isPresent() && originNode.isEmpty() && !node.isEmpty()) {
      throw refuse(
          CODE_ANONYMOUS,
          "the state directory "
              + state
              + " has an "
              + ORIGIN
              + " that names no node, and this node is "
              + node
              + "; a start that knows its node always names it, so this origin was not written by one. The node does not"
              + " adopt it: add the line \"node "
              + node
              + "\" only if this state is this node's (otherwise copy it back with the rollback tool)");
    }
    final List<String> inData = stateFiles(data);
    final List<String> inState = stateFiles(state);
    if (!inState.isEmpty() && origin.isEmpty()) {
      throw refuse(
          CODE_FOREIGN,
          "the state directory "
              + state
              + " holds rule-D state ("
              + inState.size()
              + " file(s)) but no "
              + ORIGIN
              + "; a copy interrupted before its origin was written looks the same: empty it and restart");
    }
    if (marker.isPresent() && origin.isEmpty()) {
      throw refuse(
          CODE_LOST,
          "the data directory "
              + data
              + " says its rule-D state was moved to "
              + state
              + ", and that directory does not hold it (a wiped disk, a replaced server, another mount). Copy it"
              + " there from where it was written; only if it cannot be had, remove "
              + MARKER
              + " to start from the data directory's state (a single node only: a quorum restarted that way can decide"
              + " a height twice)");
    }
    try {
      if (marker.isPresent()) {
        if (!inData.isEmpty()) {
          // the originals of a move a kill interrupted after the marker: put aside, each one only if it is byte for byte
          // the original the marker names (a binary that knows nothing of the move may have written newer state here)
          final Map<String, String> recorded = recordedFiles(markerLines.get());
          for (final String f : inData) {
            final String expected = recorded.get(f);
            if (expected == null || !expected.equals(keccak(Files.readAllBytes(data.resolve(f))))) {
              throw refuse(
                  CODE_TWO,
                  "both "
                      + data
                      + " ("
                      + inData
                      + ") and "
                      + state
                      + " ("
                      + inState
                      + ") hold rule-D state, and "
                      + data.resolve(f)
                      + " is not the original "
                      + MARKER
                      + " names. The node does not choose: keep the state of the higher decided head (the rollback tool"
                      + " for the data directory's) and move the other aside");
            }
          }
          finishAside(data, value(markerLines.get(), "aside ", markerFile), inData);
        }
      } else {
        // no marker: the node never ran from the state directory (the marker is written before prepare returns it), so
        // the data directory is authoritative and what the state directory holds is a copy a kill interrupted: redone.
        // A file there with no original in the data directory is accepted only as a byte-identical copy of an original
        // already put aside (a move-aside interrupted by an older binary); anything else is a second state.
        final Map<String, Path> sources = new TreeMap<>();
        for (final String f : inData) {
          sources.put(f, data.resolve(f));
        }
        String aside = "-";
        for (final String f : inState) {
          if (sources.containsKey(f)) {
            continue;
          }
          final Optional<String> copy = asideCopyOf(data, f, Files.readAllBytes(state.resolve(f)));
          if (copy.isEmpty() && !inData.isEmpty()) {
            throw refuse(
                CODE_TWO,
                "both "
                    + data
                    + " ("
                    + inData
                    + ") and "
                    + state
                    + " ("
                    + inState
                    + ") hold rule-D state, and "
                    + state.resolve(f)
                    + " is neither in the data directory nor a copy of an original put aside there. The node does not"
                    + " choose: keep the state of the higher decided head and move the other aside");
          }
          if (copy.isPresent()) {
            aside = copy.get();
          }
        }
        if (origin.isEmpty()) {
          writeDurably(
              originFile, ORIGIN_MAGIC + "\ndata " + data + "\n" + (node.isEmpty() ? "" : "node " + node + "\n"));
        }
        copyAndVerify(sources, state);
        if (!inData.isEmpty() && "-".equals(aside)) {
          aside = ASIDE_PREFIX + Instant.now().toString().replace(':', '-');
        }
        // the marker BEFORE the originals leave the data directory: a kill between the two leaves a marker naming them,
        // never rule-D state gone from the data directory without a marker
        writeDurably(markerFile, markerText(state, aside, sources));
        if (!inData.isEmpty()) {
          finishAside(data, aside, inData);
        }
      }
    } catch (final IOException e) {
      throw refuse(CODE_COPY, "the move of rule-D state from " + data + " to " + state + " failed: " + e.getMessage());
    }
    requireReadable(state, stateFiles(state));
    LOG.info(
        "AERE D-587 rule-D state directory {} (data directory {}, node {}): {} file(s) moved",
        state,
        data,
        node.isEmpty() ? "unknown" : node,
        inData.size());
    return stateDirectory;
  }

  /**
   * The rule-D state files of a directory, relative: the decided head file and the journal's segments.
   *
   * @param directory the directory
   * @return the relative names, sorted
   */
  static List<String> stateFiles(final Path directory) {
    final List<String> out = new ArrayList<>();
    if (Files.isRegularFile(headFile(directory))) {
      out.add(AereDecidedHead.FILE_NAME);
    }
    final Path journal = directory.resolve(AereDecisionJournal.DIRECTORY);
    if (Files.isDirectory(journal)) {
      try (DirectoryStream<Path> s = Files.newDirectoryStream(journal, "seg-*.bin")) {
        for (final Path p : s) {
          if (Files.isRegularFile(p)) {
            out.add(AereDecisionJournal.DIRECTORY + "/" + p.getFileName());
          }
        }
      } catch (final IOException e) {
        throw refuse(CODE_UNUSABLE, "cannot list " + journal + ": " + e.getMessage());
      }
    }
    out.sort(String::compareTo);
    return out;
  }

  /**
   * Whether two paths are on the same file store (device).
   *
   * @param a a path
   * @param b another path
   * @return true when both are on one file store; false when not, or when it cannot be told
   */
  static boolean sameDevice(final Path a, final Path b) {
    try {
      return Files.getFileStore(a).equals(Files.getFileStore(b));
    } catch (final IOException | RuntimeException e) {
      return false;
    }
  }

  private static List<Path> asideDirectories(final Path data) {
    final List<Path> out = new ArrayList<>();
    if (!Files.isDirectory(data)) {
      return out;
    }
    try (DirectoryStream<Path> s = Files.newDirectoryStream(data, ASIDE_PREFIX + "*")) {
      for (final Path p : s) {
        if (Files.isDirectory(p)) {
          out.add(p);
        }
      }
    } catch (final IOException e) {
      throw refuse(CODE_UNUSABLE, "cannot list " + data + ": " + e.getMessage());
    }
    out.sort(Path::compareTo);
    return out;
  }

  private static Optional<String> asideHoldingState(final Path data) {
    for (final Path p : asideDirectories(data)) {
      if (!stateFiles(p).isEmpty()) {
        return Optional.of(p.toString());
      }
    }
    return Optional.empty();
  }

  private static Optional<String> asideCopyOf(final Path data, final String f, final byte[] bytes) throws IOException {
    for (final Path p : asideDirectories(data)) {
      final Path original = p.resolve(f);
      if (Files.isRegularFile(original) && Arrays.equals(Files.readAllBytes(original), bytes)) {
        return Optional.of(p.getFileName().toString());
      }
    }
    return Optional.empty();
  }

  private static void requireReadable(final Path directory, final List<String> files) {
    for (final String f : files) {
      final Path p = directory.resolve(f);
      try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ)) {
        ch.read(ByteBuffer.allocate(4096));
      } catch (final IOException | RuntimeException e) {
        throw refuse(
            CODE_UNREADABLE,
            "the rule-D state file "
                + p
                + " cannot be read by this process ("
                + e
                + "); it would be taken as absent and D started from the finalized tag. Give it to the node's user");
      }
    }
  }

  private static String keccak(final byte[] bytes) {
    return Hash.hash(Bytes.wrap(bytes)).toHexString();
  }

  private static String markerText(final Path state, final String aside, final Map<String, Path> sources)
      throws IOException {
    final StringBuilder sb = new StringBuilder(MARKER_MAGIC);
    sb.append("\ntarget ").append(state).append("\nat ").append(Instant.now()).append("\naside ").append(aside);
    sb.append('\n');
    for (final Map.Entry<String, Path> e : sources.entrySet()) {
      sb.append("file ").append(e.getKey()).append(' ').append(keccak(Files.readAllBytes(e.getValue()))).append('\n');
    }
    return sb.toString();
  }

  private static Map<String, String> recordedFiles(final List<String> lines) {
    final Map<String, String> out = new TreeMap<>();
    for (final String l : lines) {
      if (l.startsWith("file ")) {
        final String rest = l.substring("file ".length());
        final int space = rest.lastIndexOf(' ');
        if (space > 0) {
          out.put(rest.substring(0, space), rest.substring(space + 1));
        }
      }
    }
    return out;
  }

  private static void copyAndVerify(final Map<String, Path> sources, final Path state) throws IOException {
    for (final String f : sources.keySet()) {
      writeDurably(state.resolve(f), Files.readAllBytes(sources.get(f)));
    }
    for (final String f : sources.keySet()) {
      final byte[] a = Files.readAllBytes(sources.get(f));
      final byte[] b = Files.readAllBytes(state.resolve(f));
      if (!Arrays.equals(a, b)) {
        throw new IOException(f + " read back different (" + a.length + " -> " + b.length + " bytes)");
      }
      LOG.info("AERE D-587 moved {} ({} bytes, keccak256 {})", f, a.length, keccak(a));
    }
  }

  /** The originals out of the data directory, after the marker; a failure here does not stop the start. */
  private static void finishAside(final Path data, final String name, final List<String> files) {
    final Path aside = data.resolve(name);
    try {
      Files.createDirectories(aside.resolve(AereDecisionJournal.DIRECTORY));
      for (final String f : files) {
        Files.move(data.resolve(f), aside.resolve(f), StandardCopyOption.ATOMIC_MOVE);
      }
      forceIfExists(aside.resolve(AereDecisionJournal.DIRECTORY));
      forceIfExists(aside);
      forceIfExists(data.resolve(AereDecisionJournal.DIRECTORY));
      forceIfExists(data);
    } catch (final IOException | RuntimeException e) {
      // after the marker the state directory is authoritative and the marker names these originals by keccak256: the
      // next start finishes the move (a failed move-aside does not stop a node whose state is already safe)
      LOG.warn(
          "AERE D-587 the originals in {} could not all be put aside into {} ({}); {} names them, the next start finishes",
          data,
          aside,
          e.toString(),
          MARKER);
    }
  }

  private static void probe(final Path state) {
    try {
      Files.createDirectories(state);
      writeDurably(state.resolve(PROBE), "probe\n");
      Files.delete(state.resolve(PROBE));
      forceDirectory(state);
      final Path journal = state.resolve(AereDecisionJournal.DIRECTORY);
      if (Files.isDirectory(journal)) {
        writeDurably(journal.resolve(PROBE), "probe\n");
        Files.delete(journal.resolve(PROBE));
        forceDirectory(journal);
      }
    } catch (final IOException | RuntimeException e) {
      throw refuse(CODE_UNUSABLE, "the state directory " + state + " cannot be written and forced: " + e.getMessage());
    }
  }

  private static void writeDurably(final Path file, final String text) throws IOException {
    writeDurably(file, text.getBytes(StandardCharsets.US_ASCII));
  }

  private static void writeDurably(final Path file, final byte[] bytes) throws IOException {
    final Path dir = file.toAbsolutePath().getParent();
    Files.createDirectories(dir);
    final Path temp = dir.resolve(file.getFileName() + ".tmp");
    try (FileChannel ch =
        FileChannel.open(
            temp, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
      final ByteBuffer b = ByteBuffer.wrap(bytes);
      while (b.hasRemaining()) {
        ch.write(b);
      }
      ch.force(true);
    }
    Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    forceDirectory(dir);
  }

  private static void forceIfExists(final Path dir) throws IOException {
    if (!Files.isDirectory(dir)) {
      return;
    }
    forceDirectory(dir);
  }

  private static void forceDirectory(final Path dir) throws IOException {
    try (FileChannel ch = FileChannel.open(dir, StandardOpenOption.READ)) {
      ch.force(true);
    }
  }

  /** The lines of a file whose first line is {@code magic}; empty when the file does not exist; refuses a torn file. */
  private static Optional<List<String>> readLines(final Path file, final String magic) {
    if (!Files.exists(file)) {
      return Optional.empty();
    }
    final List<String> lines;
    try {
      lines = Files.readAllLines(file, StandardCharsets.US_ASCII);
    } catch (final IOException e) {
      throw refuse(CODE_UNUSABLE, "cannot read " + file + ": " + e.getMessage());
    }
    if (lines.isEmpty() || !magic.equals(lines.get(0))) {
      throw refuse(CODE_UNUSABLE, file + " is not a '" + magic + "' file");
    }
    return Optional.of(lines);
  }

  /** The value of the line starting with {@code key}; refuses a file without it. */
  private static String value(final List<String> lines, final String key, final Path file) {
    final String v = optionalValue(lines, key);
    if (v.isEmpty()) {
      throw refuse(CODE_UNUSABLE, file + " has no '" + key.trim() + "' line");
    }
    return v;
  }

  private static String optionalValue(final List<String> lines, final String key) {
    for (final String l : lines) {
      if (l.startsWith(key)) {
        return l.substring(key.length());
      }
    }
    return "";
  }

  private static IllegalStateException refuse(final String code, final String message) {
    LOG.error("AERE ALARM {}: {}", code, message);
    return new IllegalStateException(code + ": " + message);
  }
}
