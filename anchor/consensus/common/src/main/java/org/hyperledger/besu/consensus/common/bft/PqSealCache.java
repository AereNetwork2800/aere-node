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

import org.hyperledger.besu.datatypes.Hash;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE ANCHOR V2: the bounded store of Falcon seals this node HEARD for recent blocks, in memory and
 * - for the chain head only - on disk.
 *
 * <p>WHAT IT IS FOR. The proposer of block N must carry a certificate over block N-1. Under
 * V2 that certificate is chosen by the proposer out of what it heard, so the seals gossiped on
 * Commit messages have to survive from the height where they arrive to the height where the next
 * block is built. That is all this class does.
 *
 * <p>KEYED ON THE ON-CHAIN BLOCK HASH, NEVER ON THE COMMIT DIGEST. The digest carried by a Commit
 * message is the committed-seal hash, which INCLUDES the round number, so it differs between rounds
 * for one and the same block. The producer looks the certificate up by {@code
 * parentHeader.getHash()}, which is the round-independent on-chain hash. Storing under anything
 * else would silently produce empty certificates at every round change.
 *
 * <p>AERE PERSISTENTA-SIGILII (2026-08-05): PERSISTENT FOR THE CHAIN HEAD, AND THE OLD REASONING FOR
 * NOT BEING SO WAS MEASURED WRONG. This class used to say, in this exact place, that losing the map
 * on restart costs "at most one proposer turn per restart". That reasoning is correct for ONE node
 * restarted inside a LIVE fleet, which is the case it was written for. For a fleet restarted
 * ENTIRELY it is false, and the falsehood was measured on a seven-node network: with K&gt;0 every
 * node came back holding zero seals, no certificate could reach K, nobody could propose, so no
 * Commit was ever sent, so no node ever heard a seal again. The chain was dead, permanently, and no
 * amount of waiting healed it. The seals over M(head) exist nowhere else: they travel only on the
 * Commit messages of the head block, and those are never replayed.
 *
 * <p>AND IT IS NOT DEFECT A8 IN ANOTHER COAT. A8 was a registry of public keys read from a file and
 * BELIEVED. Every seal read back here is re-verified, cryptographically, against the anchored
 * registry over M rebuilt from the header this process just loaded - see {@link PqSealStore}. A
 * forged file cannot inject a seal without forging a Falcon-512 signature; the worst it achieves is
 * the empty cache an absent file already gives. Persistence is OFF unless a caller enables it, and
 * the only caller that does is the QBFT controller builder, only when the anchor is actually armed.
 *
 * <p>WHAT IT DOES NOT DO. The in-memory path verifies nothing. Whether a seal is valid, whether its
 * index maps to an eligible validator, and whether there are enough of them, are decided at
 * SELECTION time by the producer, against the message M of the specific parent. A seal that was
 * signed under the pre-fork message simply fails that check and is dropped, which is what makes the
 * height switch safe without any coordination beyond the shared activation height.
 */
public final class PqSealCache {

  private static final Logger LOG = LoggerFactory.getLogger(PqSealCache.class);

  /**
   * AIP-21 (AERE, 2026-09-18): how far below the highest seen height entries are kept, in blocks. The
   * consensus default stays 256 (what the producer needs is the parent); a node that serves
   * aere_getPqFinality may keep more through the system property, at ~7 kB per block for ten seals.
   * Read once, never below 256, never a consensus value: two nodes with different windows import
   * the same chain.
   */
  public static final String PROPERTY_FINALITY_WINDOW = "aere.pq.finality.window";

  private static final long DEFAULT_HEIGHT_WINDOW = 256L;

  /** How far below the highest seen height entries are kept, in blocks. */
  private static final long HEIGHT_WINDOW = readWindow();

  /** How many distinct block hashes are retained. Several rounds at one height each add one. */
  private static final int MAX_ENTRIES = (int) Math.max(1024L, Math.min(HEIGHT_WINDOW * 4L, 1 << 20));

  private static long readWindow() {
    final Long v = Long.getLong(PROPERTY_FINALITY_WINDOW);
    if (v == null) {
      return DEFAULT_HEIGHT_WINDOW;
    }
    return Math.max(DEFAULT_HEIGHT_WINDOW, Math.min(v, 1L << 18));
  }

  /**
   * The retention window in blocks, as this node runs it.
   *
   * @return the window
   */
  public long retentionBlocks() {
    return HEIGHT_WINDOW;
  }

  private static final PqSealCache INSTANCE = new PqSealCache();

  private final LinkedHashMap<Hash, Entry> byHash = new LinkedHashMap<>();
  private long highestSeen = -1L;

  /** Guards the file, never the map, so a slow disk cannot hold up the consensus thread's map. */
  private final Object writeLock = new Object();

  private volatile Path persistenceFile;
  private volatile long persistenceChainId;

  private long persistedBlock = -1L;
  private Hash persistedHash;
  private int persistedCount = -1;

  // AIP-21, SECOND HALF (2026-09-18): the finality window survives a restart. Heard heights are
  // appended to a segmented journal (PqSealWindowStore) when the NEXT height begins, and read back,
  // re-verified seal by seal against the canonical chain, at startup. Null = journal off.
  private volatile Path windowDirectory;
  private volatile long windowPrunedSegment = -1L;
  private long windowJournaledThrough = -1L;

  /** Heights restored at startup at most, newest first, whatever the configured window. */
  private static final long MAX_RESTORED_HEIGHTS = 4096L;

  private PqSealCache() {}

  /**
   * The process-wide cache.
   *
   * @return the singleton
   */
  public static PqSealCache instance() {
    return INSTANCE;
  }

  /**
   * Turn on writing the chain head's seals to the node's data directory.
   *
   * <p>The path is DERIVED from the data directory Besu was started with, never configured
   * separately: a second configurable path is a second thing that can be pointed at the wrong node's
   * state, and this file is per-node by construction.
   *
   * @param dataDirectory the node's data directory, or null to leave persistence off
   * @param chainId the chain id used in the M pre-image, which must be the SAME value the producer
   *     uses or every restored seal would fail verification
   */
  public void enablePersistence(final Path dataDirectory, final long chainId) {
    if (dataDirectory == null) {
      LOG.warn(
          "AERE PERSISTENTA-SIGILII: no data directory was supplied, so heard seals stay in memory "
              + "only. A simultaneous restart of the whole fleet with K>0 stops the chain.");
      return;
    }
    this.persistenceChainId = chainId;
    this.persistenceFile = PqSealStore.fileIn(dataDirectory);
    this.windowPrunedSegment = -1L;
    this.windowDirectory =
        PqSealWindowStore.enabled() ? PqSealWindowStore.directoryIn(dataDirectory) : null;
    LOG.info(
        "AERE PERSISTENTA-SIGILII: heard seals for the chain head are kept in {} (chainId={}). "
            + "Every seal read back is re-verified against the anchored registry before it is used.",
        this.persistenceFile,
        chainId);
  }

  /**
   * Turn persistence off again. For tests, and for an operator who wants the previous behaviour.
   */
  public void disablePersistence() {
    this.persistenceFile = null;
    this.windowDirectory = null;
    synchronized (writeLock) {
      persistedBlock = -1L;
      persistedHash = null;
      persistedCount = -1;
    }
  }

  /**
   * The file heard seals are written to, or null when persistence is off.
   *
   * @return the seal file, or null
   */
  public Path persistenceFile() {
    return persistenceFile;
  }

  /**
   * Refill the cache from disk for a specific block, normally this node's chain head at startup.
   *
   * <p>Call this AFTER the Falcon registry has been activated, or every seal will be rejected for
   * the entirely correct reason that the registry cannot resolve its index yet, and the restore will
   * silently do nothing.
   *
   * @param blockNumber the head block's height
   * @param onchainBlockHash the head block's ON-CHAIN hash
   * @param registry the anchored registry every restored seal is re-verified against
   * @return how many seals survived verification and entered the cache
   */
  public int restoreFromDisk(
      final long blockNumber, final Hash onchainBlockHash, final PqSignerRegistry registry) {
    final Path file = persistenceFile;
    if (file == null) {
      return 0;
    }
    List<FalconSeal> verified;
    try {
      verified =
          PqSealStore.readVerified(
              file, persistenceChainId, blockNumber, onchainBlockHash, registry);
      if (verified.isEmpty()) {
        // MAGAZIA TINE VARFUL (D-330): the main file may hold a later height that never imported;
        // the previous slot may hold exactly the head. Same verification, same registry.
        final Path previous = file.resolveSibling(PqSealStore.PREVIOUS_FILE_NAME);
        verified =
            PqSealStore.readVerified(
                previous, persistenceChainId, blockNumber, onchainBlockHash, registry);
        if (!verified.isEmpty()) {
          LOG.info(
              "AERE PERSISTENTA-SIGILII: {} seal(s) for the chain head {} restored from the PREVIOUS slot {}"
                  + " (the main file held a later height).",
              verified.size(),
              blockNumber,
              previous);
        }
      }
    } catch (final RuntimeException e) {
      // readVerified is written not to throw; this is the belt on top of the braces, because an
      // exception escaping here would turn a lost cache into a node that refuses to start.
      LOG.warn(
          "AERE PERSISTENTA-SIGILII: restoring seals from {} failed unexpectedly ({}); the cache "
              + "starts empty, which is exactly the behaviour before this file existed.",
          file,
          e.toString());
      return 0;
    }
    if (verified.isEmpty()) {
      return 0;
    }
    synchronized (this) {
      final Entry entry =
          byHash.computeIfAbsent(onchainBlockHash, unused -> new Entry(blockNumber));
      for (final FalconSeal seal : verified) {
        entry.seals.putIfAbsent(seal.getValidatorIndex(), seal);
      }
      if (blockNumber > highestSeen) {
        highestSeen = blockNumber;
      }
      prune();
    }
    return verified.size();
  }

  /**
   * Remember the seals heard for a block. Idempotent per validator index: the first seal seen for
   * an index wins, so a later duplicate cannot displace it.
   *
   * @param blockNumber the height of the block the seals attest
   * @param onchainBlockHash the ON-CHAIN hash of that block
   * @param seals the seals heard, possibly empty
   */
  public void record(
      final long blockNumber, final Hash onchainBlockHash, final Collection<FalconSeal> seals) {
    final List<FalconSeal> toPersist;
    List<PqSealWindowStore.Heard> windowToJournal = List.of();
    synchronized (this) {
      if (onchainBlockHash == null || seals == null || seals.isEmpty()) {
        return;
      }
      final Entry entry =
          byHash.computeIfAbsent(onchainBlockHash, unused -> new Entry(blockNumber));
      for (final FalconSeal seal : seals) {
        if (seal != null && seal.getValidatorIndex() >= 0 && seal.getSignature() != null) {
          entry.seals.putIfAbsent(seal.getValidatorIndex(), seal);
        }
      }
      if (blockNumber > highestSeen) {
        // AIP-21 second half: a NEW height begins, so what was heard for the heights below it is as
        // complete as this node will ever hold it. It goes to the window journal, outside this lock.
        windowToJournal = windowSnapshotBelow(blockNumber);
        highestSeen = blockNumber;
      }
      prune();
      if (persistenceFile == null || blockNumber < highestSeen) {
        // Only the HIGHEST block is worth a file: the producer of the next block asks for the head's
        // seals and nothing else, and writing older heights would just churn the disk.
        return;
      }
      toPersist = PqAnchor.sortedByIndex(new ArrayList<>(entry.seals.values()));
    }
    // Deliberately OUTSIDE the map lock: a file write must never be able to stall a caller that only
    // wants to read the cache.
    persist(blockNumber, onchainBlockHash, toPersist);
    // the head file first (liveness depends on it), the window journal after (best effort)
    persistWindow(windowToJournal);
  }

  private void persist(
      final long blockNumber, final Hash onchainBlockHash, final List<FalconSeal> seals) {
    final Path file = persistenceFile;
    if (file == null) {
      return;
    }
    synchronized (writeLock) {
      if (blockNumber < persistedBlock) {
        return;
      }
      if (blockNumber == persistedBlock
          && onchainBlockHash.equals(persistedHash)
          && seals.size() <= persistedCount) {
        return;
      }
      try {
        // MAGAZIA TINE VARFUL (D-330, 2026-09-03): before the main file moves to a HIGHER height, what it
        // held becomes the previous slot. The main file may hold a proposal that never imports; the
        // previous slot then still holds the head, and a restart can restore the head's seals from it.
        if (persistedBlock >= 0 && blockNumber > persistedBlock && java.nio.file.Files.isRegularFile(file)) {
          java.nio.file.Files.move(
              file,
              file.resolveSibling(PqSealStore.PREVIOUS_FILE_NAME),
              java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        PqSealStore.writeAtomically(
            file,
            PqSealStore.encode(
                persistenceChainId, blockNumber, onchainBlockHash.getBytes(), seals));
        persistedBlock = blockNumber;
        persistedHash = onchainBlockHash;
        persistedCount = seals.size();
      } catch (final Exception e) {
        // A disk fault must not be able to stop this node from taking part in consensus. It costs
        // the restart protection, which is what the log line says, and nothing else.
        LOG.warn(
            "AERE PERSISTENTA-SIGILII: could not write the {} heard seal(s) for block {} to {} "
                + "({}). This node keeps working; it just loses its seals if it restarts now.",
            seals.size(),
            blockNumber,
            file,
            e.toString());
      }
    }
  }

  /**
   * The seals heard for a block, in canonical order.
   *
   * @param blockNumber the height of the block the seals must attest
   * @param onchainBlockHash the ON-CHAIN hash of that block
   * @return the seals, sorted by strictly increasing validator index, possibly empty
   */
  /**
   * AERE ANCHOR V2: remember the extra (non-Falcon) scheme seals heard on the commits of a block.
   * Same key as {@link #record}, same window, same idempotence (first seal per validator and
   * scheme wins). NOT persisted across a restart: a node that restarts holds no extras until it
   * takes part in one commit, exactly the Falcon situation before PqSealStore, and the producer
   * then refuses the v2 certificate for one proposer turn rather than writing a short one.
   *
   * @param blockNumber the height of the block the seals are over
   * @param onchainBlockHash the round-independent on-chain hash of that block
   * @param extraSeals the heard scheme seals, unverified
   */
  public void recordExtras(
      final long blockNumber, final Hash onchainBlockHash, final Collection<SchemeSeal> extraSeals) {
    synchronized (this) {
      if (onchainBlockHash == null || extraSeals == null || extraSeals.isEmpty()) {
        return;
      }
      final Entry entry =
          byHash.computeIfAbsent(onchainBlockHash, unused -> new Entry(blockNumber));
      for (final SchemeSeal seal : extraSeals) {
        if (seal == null
            || seal.getValidatorIndex() < 0
            || seal.getSignature() == null
            || seal.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
          continue;
        }
        final long key = ((long) seal.getValidatorIndex() << 8) | (seal.getSchemeWireId() & 0xffL);
        entry.extras.putIfAbsent(key, seal);
      }
      if (blockNumber > highestSeen) {
        highestSeen = blockNumber;
      }
      prune();
    }
  }

  /**
   * AERE ANCHOR V2: the extra scheme seals heard for a block, canonical order, unverified.
   *
   * @param blockNumber the height
   * @param onchainBlockHash the round-independent on-chain hash
   * @return the seals, or empty when nothing was heard under that key
   */
  public synchronized List<SchemeSeal> extrasFor(
      final long blockNumber, final Hash onchainBlockHash) {
    final Entry entry = byHash.get(onchainBlockHash);
    if (entry == null || entry.blockNumber != blockNumber) {
      return List.of();
    }
    final List<SchemeSeal> out = new ArrayList<>(entry.extras.values());
    out.sort(PqAnchorV2.CANONICAL);
    return out;
  }

  public synchronized List<FalconSeal> sealsFor(
      final long blockNumber, final Hash onchainBlockHash) {
    final Entry entry = byHash.get(onchainBlockHash);
    if (entry == null || entry.blockNumber != blockNumber) {
      return List.of();
    }
    return PqAnchor.sortedByIndex(new ArrayList<>(entry.seals.values()));
  }

  /**
   * How many block hashes are currently retained.
   *
   * @return the number of entries
   */
  public synchronized int entryCount() {
    return byHash.size();
  }

  /**
   * How many seals are retained for a block hash.
   *
   * @param onchainBlockHash the ON-CHAIN hash
   * @return the seal count, 0 when nothing is retained
   */
  public synchronized int sealCount(final Hash onchainBlockHash) {
    final Entry entry = byHash.get(onchainBlockHash);
    return entry == null ? 0 : entry.seals.size();
  }

  /**
   * Drop everything held in memory. For tests, and for a deliberate operator reset. The file, if
   * one exists, is deliberately left alone: it is rewritten by the next commit this node hears.
   */
  public synchronized void clear() {
    byHash.clear();
    highestSeen = -1L;
    windowJournaledThrough = -1L; // what clear() forgets, the journal mark forgets too
    synchronized (writeLock) {
      persistedBlock = -1L;
      persistedHash = null;
      persistedCount = -1;
    }
  }

  /**
   * AIP-21, second half. Everything heard BELOW a height that has just begun and not yet handed to
   * the window journal. Caller holds the map lock.
   *
   * @param newHeight the height that has just begun
   * @return the heard blocks to journal, possibly empty
   */
  private List<PqSealWindowStore.Heard> windowSnapshotBelow(final long newHeight) {
    if (windowDirectory == null) {
      return List.of();
    }
    final List<PqSealWindowStore.Heard> out = new ArrayList<>();
    for (final Map.Entry<Hash, Entry> e : byHash.entrySet()) {
      final long n = e.getValue().blockNumber;
      if (n > windowJournaledThrough && n < newHeight && !e.getValue().seals.isEmpty()) {
        out.add(PqSealWindowStore.heard(n, e.getKey().getBytes(), e.getValue().seals.values()));
      }
    }
    windowJournaledThrough = Math.max(windowJournaledThrough, newHeight - 1L);
    return out;
  }

  private void persistWindow(final List<PqSealWindowStore.Heard> heard) {
    final Path directory = windowDirectory;
    if (directory == null || heard.isEmpty()) {
      return;
    }
    synchronized (writeLock) {
      try {
        long highest = -1L;
        for (final PqSealWindowStore.Heard h : heard) {
          PqSealWindowStore.append(directory, persistenceChainId, h);
          highest = Math.max(highest, h.blockNumber());
        }
        final long segment = highest / PqSealWindowStore.SEGMENT_BLOCKS;
        if (segment != windowPrunedSegment) {
          PqSealWindowStore.pruneSegments(directory, highest, HEIGHT_WINDOW);
          windowPrunedSegment = segment;
        }
      } catch (final Exception e) {
        // A disk fault must not be able to stop this node from taking part in consensus. It costs the
        // answer aere_getPqFinality gives for these blocks after a restart, and nothing else.
        LOG.warn(
            "AERE FEREASTRA-SIGILII: could not append {} heard block(s) to the window journal {} ({}). "
                + "This node keeps working; after a restart it answers 'unavailable' for them.",
            heard.size(),
            directory,
            e.toString());
      }
    }
  }

  /**
   * AIP-21, second half. Bring the finality window back after a restart. Nothing in the journal is
   * believed: a frame counts only if its hash is the CANONICAL hash this node's own chain holds at
   * that height, and each seal only if it verifies, against the registry epoch bound at that height,
   * over the commit message rebuilt from that canonical hash. Never throws.
   *
   * @param headNumber this node's chain head
   * @param canonicalHashAt the canonical on-chain hash at a height, empty when the chain holds none
   * @param registry the anchored registry seals are verified against
   * @return how many verified seals entered the window
   */
  public int restoreWindowFromDisk(
      final long headNumber,
      final java.util.function.LongFunction<java.util.Optional<Hash>> canonicalHashAt,
      final PqSignerRegistry registry) {
    final Path directory = windowDirectory;
    if (directory == null || canonicalHashAt == null || registry == null) {
      return 0;
    }
    int restored = 0;
    try {
      final long from = Math.max(0L, headNumber - Math.min(HEIGHT_WINDOW, MAX_RESTORED_HEIGHTS));
      final List<PqSealWindowStore.Heard> frames =
          PqSealWindowStore.readAll(directory, persistenceChainId, from, headNumber);
      long highestInJournal = -1L;
      int notCanonical = 0;
      int rejected = 0;
      final LinkedHashMap<Hash, Entry> verified = new LinkedHashMap<>();
      for (final PqSealWindowStore.Heard frame : frames) {
        final long n = frame.blockNumber();
        highestInJournal = Math.max(highestInJournal, n);
        final java.util.Optional<Hash> canonical = canonicalHashAt.apply(n);
        if (canonical == null
            || canonical.isEmpty()
            || !canonical.get().getBytes().equals(frame.blockHash())) {
          notCanonical++;
          continue;
        }
        final org.apache.tuweni.bytes.Bytes32 message =
            PqAnchor.commitMessage(persistenceChainId, n, frame.blockHash());
        for (final FalconSeal seal : frame.seals()) {
          if (seal == null
              || seal.getValidatorIndex() < 0
              || seal.getSignature() == null
              || !registry.verifyAtHistoric(
                  n, seal.getValidatorIndex(), message, seal.getSignature())) {
            rejected++;
            continue;
          }
          final Entry entry = verified.computeIfAbsent(canonical.get(), unused -> new Entry(n));
          if (entry.seals.putIfAbsent(seal.getValidatorIndex(), seal) == null) {
            restored++;
          }
        }
      }
      synchronized (this) {
        // Oldest first, so the size cap still evicts the oldest: the restored heights go in BEFORE
        // what this node already holds (its head, restored a moment ago from the head file).
        final LinkedHashMap<Hash, Entry> held = new LinkedHashMap<>(byHash);
        byHash.clear();
        byHash.putAll(verified);
        for (final Map.Entry<Hash, Entry> e : held.entrySet()) {
          final Entry target = byHash.get(e.getKey());
          if (target == null) {
            byHash.put(e.getKey(), e.getValue());
          } else {
            e.getValue().seals.forEach(target.seals::putIfAbsent);
            e.getValue().extras.forEach(target.extras::putIfAbsent);
          }
        }
        for (final Entry entry : verified.values()) {
          if (entry.blockNumber > highestSeen) {
            highestSeen = entry.blockNumber;
          }
        }
        windowJournaledThrough = Math.max(windowJournaledThrough, highestInJournal);
        prune();
      }
      LOG.info(
          "AERE FEREASTRA-SIGILII: {} verified seal(s) over {} block(s) restored into the finality "
              + "window from {} ({} frame(s) read, {} not canonical on this chain, {} seal(s) FAILED "
              + "verification and were dropped).",
          restored,
          verified.size(),
          directory,
          frames.size(),
          notCanonical,
          rejected);
    } catch (final RuntimeException e) {
      LOG.warn(
          "AERE FEREASTRA-SIGILII: restoring the finality window from {} failed unexpectedly ({}); "
              + "the window starts empty, exactly as before this journal existed.",
          directory,
          e.toString());
      return 0;
    }
    return restored;
  }

  private void prune() {
    final Iterator<Map.Entry<Hash, Entry>> it = byHash.entrySet().iterator();
    while (it.hasNext()) {
      final Map.Entry<Hash, Entry> e = it.next();
      if (highestSeen - e.getValue().blockNumber > HEIGHT_WINDOW) {
        it.remove();
      }
    }
    while (byHash.size() > MAX_ENTRIES) {
      final Iterator<Hash> oldest = byHash.keySet().iterator();
      oldest.next();
      oldest.remove();
    }
  }

  private static final class Entry {
    private final long blockNumber;
    private final Map<Integer, FalconSeal> seals = new LinkedHashMap<>();
    /** AERE ANCHOR V2: heard extra (non-Falcon) scheme seals, keyed (index << 8 | wire). */
    private final Map<Long, SchemeSeal> extras = new LinkedHashMap<>();

    private Entry(final long blockNumber) {
      this.blockNumber = blockNumber;
    }
  }
}
