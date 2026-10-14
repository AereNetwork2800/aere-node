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

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.IntFunction;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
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
 * <p>AERE 1(b), D-470 (2026-10-01), AERE-R1B-MAGAZIE: FROM H_r - 1 THE KEY IS (on-chain hash, ROUND). From the
 * height {@code aere.pq.commitRoundBlock} on, a commit seal signs M_r, the message of its own round, so seals of
 * different rounds verify over different messages and may never be added up into one "quorum" (the defect D-470
 * names). Below that height the round key is {@link #ANY_ROUND} for every record and this store is the store of
 * before, call by call: one record per block, the same window, the same first-seal and D-454 rules, the same
 * SEALSTORE-1 head file and SEALWINDOW-1 frames, byte for byte (L1). From it: one record per (hash, round), at most
 * {@link #MAX_ROUNDS_PER_BLOCK} rounds per block (the one with the fewest VERIFIED seals leaves, the larger round on
 * a tie: the round that decided holds Q seals that verify, at most f byzantine validators can sign a round of their
 * choosing, and garbage verifies nothing; at most {@link #MAX_SEALS_PER_ROUND} indices per record, the lowest kept;
 * a quota per author on the pending store; review of step 4, 2026-10-01); every
 * read and write names its round, and the forms without it were DELETED (decision H11: a form that would have to
 * throw at H_r cannot be reached); the D-454 judge verifies over M_r; the head file is SEALSTORE-2, with every
 * round and the extras; the window frames are SEALWINDOW-2, one per (n, r, hash); a Commit of a round r &gt; 0
 * heard WITHOUT the proposal (D-339) is held aside under its digest and moved under its round when the block is
 * imported ({@link #resolvePending}).
 *
 * <p>AERE PERSISTENTA-SIGILII (2026-08-05): PERSISTENT FOR THE CHAIN HEAD, AND THE OLD REASONING FOR
 * NOT BEING SO WAS MEASURED WRONG. A fleet restarted ENTIRELY with K&gt;0 came back holding zero seals, no
 * certificate could reach K, nobody could propose, so no Commit was ever sent, so no node ever heard a seal again.
 * The seals over M(head) exist nowhere else. Every seal read back is re-verified against the anchored registry
 * over the message rebuilt from the header this process just loaded - see {@link PqSealStore}.
 *
 * <p>D-454 FAMILY (adversarial review of 2026-09-30): ONE SLOT PER INDEX, AND AN UNVERIFIED SEAL NEVER HOLDS IT
 * AGAINST A VERIFIED ONE, from H_fin ({@link AerePqFinality#PROPERTY}) and once the anchor is armed on this node
 * ({@link #enablePersistence}). Below H_fin (and on every node where H_fin is unset) the store is the one of
 * before, call by call: first seal per index wins, nothing is verified. The producer still re-verifies every
 * seal it carries; the judge decides only which seal is KEPT. From H_r the slot is per (hash, round, index).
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

  /** 1(b): the round key of every record below H_r - 1: one record per block, as before. */
  public static final int ANY_ROUND = -1;

  /** 1(b): a round that cannot be valid at a round-bound height (outside 0..MAX_ROUND): never stored. */
  private static final int INVALID_ROUND = -2;

  /** 1(b): at most this many rounds are held per (n, hash) from H_r - 1. */
  public static final int MAX_ROUNDS_PER_BLOCK = 8;

  /** 1(b): at most this many pending (D-339, r &gt; 0) Commits are held aside. */
  public static final int MAX_PENDING = 256;

  /**
   * 1(b), review of step 4 (2026-10-01): at most this many pending entries per AUTHOR. A Byzantine validator can name any
   * digest; without a quota per author it could push the honest late Commits of every other validator out of the
   * {@link #MAX_PENDING} first-in-first-out store. With it, f authors hold at most f * 16 entries.
   */
  public static final int MAX_PENDING_PER_AUTHOR = 16;

  /**
   * 1(b), review of step 4: at most this many distinct indices per record from H_r - 1 (and per pending entry). A full
   * record keeps the LOWEST indices: the registry's indices are dense from 0, so a flood of indices above the set can
   * never push an honest index out, and the cost of judging a record stays bounded.
   */
  public static final int MAX_SEALS_PER_ROUND = PqAnchorV3.MAX_SEALS;

  private static final long DEFAULT_HEIGHT_WINDOW = 256L;

  /** How far below the highest seen height entries are kept, in blocks. */
  private static final long HEIGHT_WINDOW = readWindow();

  /** How many records are retained. Several rounds at one height each add one. */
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

  /**
   * 1(b): the seals one round holds for a block, Falcon (index order) and extras (canonical order).
   *
   * @param falcon the Falcon-512 seals
   * @param extras the extra-scheme seals
   */
  public record RoundSeals(List<FalconSeal> falcon, List<SchemeSeal> extras) {}

  /** 1(b): the key of a record. Below H_r the round is always {@link #ANY_ROUND}. */
  private record Key(Hash hash, int round) {}

  /** 1(b): a Commit of round r &gt; 0 heard without the proposal (D-339), held under its own digest. */
  private record PendingKey(long blockNumber, Hash commitDigest, int round) {}

  private static final PqSealCache INSTANCE = new PqSealCache();

  private final LinkedHashMap<Key, Entry> byKey = new LinkedHashMap<>();
  private final LinkedHashMap<PendingKey, PendingEntry> pending = new LinkedHashMap<>();
  /** 1(b): the pending keys each author contributed to, oldest first (the quota {@link #MAX_PENDING_PER_AUTHOR}). */
  private final Map<Address, ArrayDeque<PendingKey>> pendingByAuthor = new HashMap<>();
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

  /** D-454 family: the seals last written to the head file (compared, not only counted). */
  private List<FalconSeal> persistedSeals = List.of();

  /** 1(b): the bytes last written to a SEALSTORE-2 head file, compared before a rewrite. */
  private Bytes persistedRoundsBytes = Bytes.EMPTY;

  /**
   * D-454 FAMILY (2026-09-30): whether a heard seal VERIFIES. Must never throw; false means "not
   * shown valid", never "shown invalid". 1(b): it takes the ROUND; below H_r the round is ignored.
   */
  @FunctionalInterface
  public interface SealJudge {
    /**
     * Judge one heard seal.
     *
     * @param blockNumber the height of the block the seal attests
     * @param onchainBlockHash the ON-CHAIN hash of that block
     * @param round the round of the Commit that carried it (ignored below H_r)
     * @param schemeWireId the certificate-v2 wire tag of the seal's scheme (Falcon-512 for the v1 list)
     * @param validatorIndex the registry index the seal names
     * @param signature the seal's signature bytes
     * @return true only when the signature verifies under the key the index names at that height
     */
    boolean verifies(
        long blockNumber,
        Hash onchainBlockHash,
        int round,
        byte schemeWireId,
        int validatorIndex,
        Bytes signature);

    /** Judges nothing: every seal is unverified, which is exactly the first-seal-wins store of before. */
    SealJudge NONE = (h, hash, r, wire, index, sig) -> false;
  }

  private volatile SealJudge judge = SealJudge.NONE;

  private PqSealCache() {}

  /**
   * D-454 FAMILY, BOUND TO H_FIN (second review, 2026-10-01): whether the judge of heard seals governs
   * a height. Only from H_fin; below it, and on every node where H_fin is unset, the store is the one
   * of before, call by call, and no seal is verified on hearing.
   *
   * @param blockNumber the height of the block the seals attest
   * @return true from H_fin
   */
  static boolean judgeGoverns(final long blockNumber) {
    return AerePqFinality.active(blockNumber);
  }

  /**
   * 1(b): the round key of round r at height n. {@link #ANY_ROUND} below H_r - 1 (whatever r); r from it, when r
   * is a valid round; {@link #INVALID_ROUND} otherwise (such a seal cannot verify over any message and is not kept).
   *
   * @param blockNumber n
   * @param round r
   * @return the round key
   */
  static int roundKey(final long blockNumber, final int round) {
    if (PqAnchorProducer.commitSealFormAt(PqAnchorProducer.config(), blockNumber)
        != PqAnchorProducer.CommitSealForm.ROUND_BOUND) {
      return ANY_ROUND;
    }
    return round < 0 || round > PqAnchorV3.MAX_ROUND ? INVALID_ROUND : round;
  }

  /**
   * Arms the judge of heard seals ({@link SealJudge#NONE} or null disarms it). The one way in:
   * production arms it from {@link #enablePersistence}; the cost measurement gives a counting judge.
   *
   * @param sealJudge the judge
   */
  void judgeWith(final SealJudge sealJudge) {
    this.judge = sealJudge == null ? SealJudge.NONE : sealJudge;
  }

  /**
   * D-454 FAMILY (2026-09-30): THE PRODUCER'S OWN CHECK, applied to a seal as it is heard. The message comes
   * from the one place ({@link PqAnchorProducer#anchorSealMessage}): COMMIT-1 below H_r (as before), M_r of the
   * Commit's round from H_r - 1 (1(b)); below the anchor form there is none and nothing is verified here. A
   * Falcon-512 seal is verified by the registry's own-head door at the seal's height, exactly as the producer
   * verifies it at the parent's height; an extra scheme seal under the key the producer resolves. Never throws.
   *
   * @param blockNumber the height of the block the seal attests
   * @param onchainBlockHash the ON-CHAIN hash of that block
   * @param round the round of the Commit that carried it
   * @param schemeWireId the wire tag of the seal's scheme
   * @param validatorIndex the registry index the seal names
   * @param signature the seal's signature bytes
   * @return true only when the seal verifies as the producer would verify it
   */
  static boolean verifiesAsTheProducerDoes(
      final long blockNumber,
      final Hash onchainBlockHash,
      final int round,
      final byte schemeWireId,
      final int validatorIndex,
      final Bytes signature) {
    try {
      final Optional<Bytes32> message =
          PqAnchorProducer.anchorSealMessage(
              PqAnchorProducer.config(), blockNumber, onchainBlockHash.getBytes(), round);
      if (message.isEmpty()) {
        return false;
      }
      if (schemeWireId == SealSchemes.FALCON_512.wireId()) {
        return PqSignerRegistry.falconSealSupport()
            .verifyAtOwnHead(blockNumber, validatorIndex, message.get(), signature);
      }
      final Optional<SealScheme> scheme = SealSchemes.byWireId(schemeWireId);
      if (scheme.isEmpty()) {
        return false;
      }
      final String schemeId = scheme.get().id();
      final Optional<byte[]> publicKey =
          AerePqIdentity.keysFromV3(blockNumber)
              ? AerePqIdentity.v3KeyAt(blockNumber, validatorIndex, schemeId)
              : HybridSealSupport.instance()
                  .registry()
                  .flatMap(r -> r.publicKey(validatorIndex, schemeId));
      return publicKey.isPresent()
          && scheme.get().verifyRaw(publicKey.get(), message.get().toArray(), signature.toArray());
    } catch (final RuntimeException e) {
      return false;
    }
  }

  /**
   * Whether the seal an index already holds for a block stays when another one arrives: always when it
   * was verified, and when the newcomer is not verified. One place, so no caller can half-apply it (the
   * second client's KeepsHeardSeal is the same rule).
   *
   * @param held whether the index holds a seal
   * @param heldVerified whether that seal was verified
   * @param newVerified whether the newcomer verified
   * @return true when the held seal stays
   */
  static boolean keepsHeldSeal(
      final boolean held, final boolean heldVerified, final boolean newVerified) {
    return held && (heldVerified || !newVerified);
  }

  /**
   * The process-wide cache.
   *
   * @return the singleton
   */
  public static PqSealCache instance() {
    return INSTANCE;
  }

  /**
   * Turn on writing the chain head's seals to the node's data directory, and arm the judge of heard seals
   * (D-454 family). The path is DERIVED from the data directory, never configured separately.
   *
   * @param dataDirectory the node's data directory, or null to leave persistence off
   * @param chainId the chain id used in the message pre-images, which must be the SAME value the producer uses
   */
  public void enablePersistence(final Path dataDirectory, final long chainId) {
    judgeWith(PqSealCache::verifiesAsTheProducerDoes);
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
   * Turn persistence off again. For tests, and for an operator who wants the previous behaviour. It
   * also disarms the judge of heard seals (D-454 family), back to the first-seal-wins store.
   */
  public void disablePersistence() {
    this.persistenceFile = null;
    this.judge = SealJudge.NONE;
    this.windowDirectory = null;
    synchronized (writeLock) {
      persistedBlock = -1L;
      persistedHash = null;
      persistedCount = -1;
      persistedRoundsBytes = Bytes.EMPTY;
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
   * Refill the cache from disk for a specific block, normally this node's chain head at startup. Below H_r - 1
   * the SEALSTORE-1 file, as before; from it the SEALSTORE-2 file, every round with its extras (1(b)). Call this
   * AFTER the Falcon registry has been activated.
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
    if (roundKey(blockNumber, 0) != ANY_ROUND) {
      return restoreRoundsFromDisk(file, blockNumber, onchainBlockHash, registry);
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
          byKey.computeIfAbsent(new Key(onchainBlockHash, ANY_ROUND), unused -> new Entry(blockNumber));
      for (final FalconSeal seal : verified) {
        if (!judgeGoverns(blockNumber)) {
          // below H_fin: the restore of before, call by call (D-454 family, bound to H_fin)
          entry.seals.putIfAbsent(seal.getValidatorIndex(), seal);
          continue;
        }
        // re-verified by readVerified: it displaces an unverified seal held for its index (D-454 family)
        final int index = seal.getValidatorIndex();
        if (!keepsHeldSeal(entry.seals.containsKey(index), entry.verified.contains(index), true)) {
          entry.seals.put(index, seal);
          entry.verified.add(index);
        }
      }
      if (blockNumber > highestSeen) {
        highestSeen = blockNumber;
      }
      prune();
    }
    return verified.size();
  }

  /** 1(b): the SEALSTORE-2 restore, main file then the previous slot; every row re-verified over M_r. */
  private int restoreRoundsFromDisk(
      final Path file, final long blockNumber, final Hash onchainBlockHash, final PqSignerRegistry registry) {
    NavigableMap<Integer, List<SchemeSeal>> rounds;
    try {
      rounds = PqSealStore.readVerifiedRounds(file, persistenceChainId, blockNumber, onchainBlockHash, registry);
      if (rounds.isEmpty()) {
        rounds =
            PqSealStore.readVerifiedRounds(
                file.resolveSibling(PqSealStore.PREVIOUS_FILE_NAME),
                persistenceChainId,
                blockNumber,
                onchainBlockHash,
                registry);
      }
    } catch (final RuntimeException e) {
      LOG.warn(
          "AERE PERSISTENTA-SIGILII: restoring the rounds of block {} from {} failed unexpectedly ({}); the cache"
              + " starts empty.",
          blockNumber,
          file,
          e.toString());
      return 0;
    }
    int restored = 0;
    synchronized (this) {
      for (final Map.Entry<Integer, List<SchemeSeal>> e : rounds.entrySet()) {
        final Entry entry =
            byKey.computeIfAbsent(new Key(onchainBlockHash, e.getKey()), unused -> new Entry(blockNumber));
        for (final SchemeSeal s : e.getValue()) {
          if (s.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
            final int index = s.getValidatorIndex();
            if (!keepsHeldSeal(entry.seals.containsKey(index), entry.verified.contains(index), true)) {
              entry.seals.put(index, new FalconSeal(index, s.getSignature()));
              entry.verified.add(index);
              restored++;
            }
          } else {
            final long key = extraKey(s);
            if (!keepsHeldSeal(entry.extras.containsKey(key), entry.extrasVerified.contains(key), true)) {
              entry.extras.put(key, s);
              entry.extrasVerified.add(key);
              restored++;
            }
          }
        }
      }
      enforceRoundCap(blockNumber, onchainBlockHash);
      if (blockNumber > highestSeen) {
        highestSeen = blockNumber;
      }
      prune();
    }
    return restored;
  }

  /**
   * Remember the Falcon seals heard for a block in a round (1(b): the round is mandatory; below H_r it is ignored
   * and the record is the block's one record, as before). One slot per validator index: a later duplicate cannot
   * displace the seal held, and from H_fin neither can any seal that does not verify; a seal that verifies
   * displaces one that did not ({@link #keepsHeldSeal}).
   *
   * @param blockNumber the height of the block the seals attest
   * @param onchainBlockHash the ON-CHAIN hash of that block
   * @param round the round of the Commit(s) that carried the seals
   * @param seals the seals heard, possibly empty
   */
  public void record(
      final long blockNumber,
      final Hash onchainBlockHash,
      final int round,
      final Collection<FalconSeal> seals) {
    final int rk = roundKey(blockNumber, round);
    if (rk == INVALID_ROUND) {
      return;
    }
    final List<FalconSeal> toPersist;
    NavigableMap<Integer, List<SchemeSeal>> roundsToPersist = null;
    List<PqSealWindowStore.Heard> windowToJournal = List.of();
    synchronized (this) {
      if (onchainBlockHash == null || seals == null || seals.isEmpty()) {
        return;
      }
      final Key key = new Key(onchainBlockHash, rk);
      final boolean created = !byKey.containsKey(key);
      final Entry entry = byKey.computeIfAbsent(key, unused -> new Entry(blockNumber));
      for (final FalconSeal seal : seals) {
        if (seal != null && seal.getValidatorIndex() >= 0 && seal.getSignature() != null) {
          // 1(b), review of step 4: from H_r - 1 a record holds at most MAX_SEALS_PER_ROUND indices, the lowest
          if (rk != ANY_ROUND && !admitIndex(entry.seals, seal.getValidatorIndex(), entry)) {
            continue;
          }
          if (!judgeGoverns(blockNumber)) {
            // below H_fin: the store of before, call by call (first seal per index wins, nothing judged)
            entry.seals.putIfAbsent(seal.getValidatorIndex(), seal);
            continue;
          }
          final int index = seal.getValidatorIndex();
          final FalconSeal held = entry.seals.get(index);
          // the same bytes again (every commit re-offers the round's seals), or a verified seal held:
          // nothing to judge, the held seal stays
          if (held != null
              && (entry.verified.contains(index) || held.getSignature().equals(seal.getSignature()))) {
            continue;
          }
          final boolean verified =
              judge.verifies(
                  blockNumber,
                  onchainBlockHash,
                  rk == ANY_ROUND ? 0 : rk,
                  SealSchemes.FALCON_512.wireId(),
                  index,
                  seal.getSignature());
          if (keepsHeldSeal(held != null, false, verified)) {
            continue;
          }
          entry.seals.put(index, seal);
          if (verified) {
            entry.verified.add(index);
          }
        }
      }
      if (created && rk != ANY_ROUND) {
        enforceRoundCap(blockNumber, onchainBlockHash);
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
      if (rk == ANY_ROUND) {
        toPersist = PqAnchor.sortedByIndex(new ArrayList<>(entry.seals.values()));
      } else {
        toPersist = null;
        roundsToPersist = roundsOf(blockNumber, onchainBlockHash);
      }
    }
    // Deliberately OUTSIDE the map lock: a file write must never be able to stall a caller that only
    // wants to read the cache.
    if (roundsToPersist != null) {
      persistRounds(blockNumber, onchainBlockHash, roundsToPersist);
    } else {
      persist(blockNumber, onchainBlockHash, toPersist);
    }
    // the head file first (liveness depends on it), the window journal after (best effort)
    persistWindow(windowToJournal);
  }

  /** Same indices and the same signature bytes, in the same (canonical) order. */
  private static boolean sameSeals(final List<FalconSeal> a, final List<FalconSeal> b) {
    if (a.size() != b.size()) {
      return false;
    }
    for (int i = 0; i < a.size(); i++) {
      if (a.get(i).getValidatorIndex() != b.get(i).getValidatorIndex()
          || !a.get(i).getSignature().equals(b.get(i).getSignature())) {
        return false;
      }
    }
    return true;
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
      // D-454 family (2026-09-30): from H_fin a verified seal can REPLACE an unverified one without
      // changing the count, so "no more seals than the file holds" is no longer "nothing new" there: the
      // file is kept only when it holds more seals, or the very same ones. Below H_fin nothing is ever
      // replaced and the rule of before stands, call by call (bound to H_fin, 2026-10-01).
      if (blockNumber == persistedBlock
          && onchainBlockHash.equals(persistedHash)
          && (judgeGoverns(blockNumber)
              ? (seals.size() < persistedCount
                  || (seals.size() == persistedCount && sameSeals(seals, persistedSeals)))
              : seals.size() <= persistedCount)) {
        return;
      }
      try {
        // MAGAZIA TINE VARFUL (D-330, 2026-09-03): before the main file moves to a HIGHER height, what it
        // held becomes the previous slot.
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
        if (judgeGoverns(blockNumber)) {
          persistedSeals = List.copyOf(seals);
        }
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
   * 1(b): the SEALSTORE-2 head file. Rewritten when the TOTAL over all rounds grows, or (from H_fin) when the
   * bytes change at the same total (a verified seal replaced an unverified one); otherwise kept. The same
   * previous-slot rotation as form 1 (D-330).
   */
  private void persistRounds(
      final long blockNumber,
      final Hash onchainBlockHash,
      final NavigableMap<Integer, List<SchemeSeal>> rounds) {
    final Path file = persistenceFile;
    if (file == null) {
      return;
    }
    int total = 0;
    for (final List<SchemeSeal> rows : rounds.values()) {
      total += rows.size();
    }
    synchronized (writeLock) {
      if (blockNumber < persistedBlock) {
        return;
      }
      final byte[] payload =
          PqSealStore.encodeRounds(persistenceChainId, blockNumber, onchainBlockHash.getBytes(), rounds);
      if (blockNumber == persistedBlock
          && onchainBlockHash.equals(persistedHash)
          && (total < persistedCount
              || (total == persistedCount
                  && (!judgeGoverns(blockNumber) || Bytes.wrap(payload).equals(persistedRoundsBytes))))) {
        return;
      }
      try {
        if (persistedBlock >= 0 && blockNumber > persistedBlock && java.nio.file.Files.isRegularFile(file)) {
          java.nio.file.Files.move(
              file,
              file.resolveSibling(PqSealStore.PREVIOUS_FILE_NAME),
              java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        PqSealStore.writeAtomically(file, payload);
        persistedBlock = blockNumber;
        persistedHash = onchainBlockHash;
        persistedCount = total;
        persistedRoundsBytes = Bytes.wrap(payload);
      } catch (final Exception e) {
        LOG.warn(
            "AERE PERSISTENTA-SIGILII: could not write the {} heard seal(s) of {} round(s) for block {} to {} ({}).",
            total,
            rounds.size(),
            blockNumber,
            file,
            e.toString());
      }
    }
  }

  /**
   * AERE ANCHOR V2: remember the extra (non-Falcon) scheme seals heard on the commits of a block in a round
   * (1(b): mandatory round, ignored below H_r). Same key as {@link #record}, same window, same slot rule per
   * validator and scheme (D-454 family). Below H_r NOT persisted, as before; from H_r - 1 they enter the
   * SEALSTORE-2 head file with the Falcon seals of their round (the gap of 2026-09-04).
   *
   * @param blockNumber the height of the block the seals are over
   * @param onchainBlockHash the round-independent on-chain hash of that block
   * @param round the round of the Commit(s) that carried them
   * @param extraSeals the heard scheme seals, unverified
   */
  public void recordExtras(
      final long blockNumber,
      final Hash onchainBlockHash,
      final int round,
      final Collection<SchemeSeal> extraSeals) {
    final int rk = roundKey(blockNumber, round);
    if (rk == INVALID_ROUND) {
      return;
    }
    NavigableMap<Integer, List<SchemeSeal>> roundsToPersist = null;
    synchronized (this) {
      if (onchainBlockHash == null || extraSeals == null || extraSeals.isEmpty()) {
        return;
      }
      final Key k = new Key(onchainBlockHash, rk);
      final boolean created = !byKey.containsKey(k);
      final Entry entry = byKey.computeIfAbsent(k, unused -> new Entry(blockNumber));
      for (final SchemeSeal seal : extraSeals) {
        if (seal == null
            || seal.getValidatorIndex() < 0
            || seal.getSignature() == null
            || seal.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
          continue;
        }
        final long key = extraKey(seal);
        // 1(b), review of step 4: the same bound per record for the extras, the lowest keys kept
        if (rk != ANY_ROUND && !admitExtra(entry, key)) {
          continue;
        }
        if (!judgeGoverns(blockNumber)) {
          // below H_fin: the store of before, call by call (first seal per index and scheme wins)
          entry.extras.putIfAbsent(key, seal);
          continue;
        }
        // D-454 family (2026-09-30): the same rule as the Falcon slot, per (index, scheme)
        final SchemeSeal held = entry.extras.get(key);
        if (held != null
            && (entry.extrasVerified.contains(key) || held.getSignature().equals(seal.getSignature()))) {
          continue;
        }
        final boolean verified =
            judge.verifies(
                blockNumber,
                onchainBlockHash,
                rk == ANY_ROUND ? 0 : rk,
                seal.getSchemeWireId(),
                seal.getValidatorIndex(),
                seal.getSignature());
        if (keepsHeldSeal(held != null, false, verified)) {
          continue;
        }
        entry.extras.put(key, seal);
        if (verified) {
          entry.extrasVerified.add(key);
        }
      }
      if (created && rk != ANY_ROUND) {
        enforceRoundCap(blockNumber, onchainBlockHash);
      }
      if (blockNumber > highestSeen) {
        highestSeen = blockNumber;
      }
      prune();
      if (rk != ANY_ROUND && persistenceFile != null && blockNumber >= highestSeen) {
        roundsToPersist = roundsOf(blockNumber, onchainBlockHash);
      }
    }
    if (roundsToPersist != null) {
      persistRounds(blockNumber, onchainBlockHash, roundsToPersist);
    }
  }

  private static long extraKey(final SchemeSeal seal) {
    return ((long) seal.getValidatorIndex() << 8) | (seal.getSchemeWireId() & 0xffL);
  }

  /**
   * 1(b): hold aside the seals of a Commit of round r &gt; 0 heard WITHOUT the proposal (D-339), under the commit
   * digest the Commit names, until the block is imported and its digest at round r can be compared
   * ({@link #resolvePending}). Below H_r, and at r = 0 (whose digest IS the on-chain hash), the caller records
   * directly, as before. Bounded (review of step 4, 2026-10-01): one slot per index (the first heard), at most {@link
   * #MAX_SEALS_PER_ROUND} indices per entry (the lowest), at most {@link #MAX_PENDING_PER_AUTHOR} entries per author
   * (a validator that names digests at will only ever displaces its OWN oldest entries), {@link #MAX_PENDING} in all,
   * and the height window. Nothing here is believed: what is moved under a round still goes through the store's
   * rules, and the producer verifies every seal it carries.
   *
   * @param blockNumber n
   * @param commitDigest the digest the Commit names (the commit hash of its round)
   * @param round r
   * @param author the validator that sent the Commit (its quota); null counts as one anonymous author
   * @param falcon the Falcon seal(s) it carried
   * @param extras the extra seals it carried
   */
  public synchronized void recordPendingRound(
      final long blockNumber,
      final Hash commitDigest,
      final int round,
      final Address author,
      final Collection<FalconSeal> falcon,
      final Collection<SchemeSeal> extras) {
    if (commitDigest == null || roundKey(blockNumber, round) <= 0) {
      return;
    }
    final PendingKey key = new PendingKey(blockNumber, commitDigest, round);
    final PendingEntry entry = pending.computeIfAbsent(key, unused -> new PendingEntry());
    final Address who = author == null ? Address.ZERO : author;
    // one slot per (index, AUTHOR), not per index (second review of step 4): a byzantine author that names an honest
    // index first must not drop that index's genuine seal before the store's judge (D-454, from H_fin) ever sees it.
    // Every variant is handed to record() at resolution, in arrival order, so the store applies its own rule.
    if (falcon != null) {
      for (final FalconSeal s : falcon) {
        if (s != null && s.getValidatorIndex() >= 0 && s.getSignature() != null
            && admitIndexKey(entry.falcon, (long) s.getValidatorIndex(), MAX_SEALS_PER_ROUND)) {
          entry.falcon.computeIfAbsent((long) s.getValidatorIndex(), unused -> new LinkedHashMap<>()).putIfAbsent(who, s);
        }
      }
    }
    if (extras != null) {
      for (final SchemeSeal s : extras) {
        if (s != null && s.getValidatorIndex() >= 0 && s.getSignature() != null
            && s.getSchemeWireId() != SealSchemes.FALCON_512.wireId()) {
          final long k = extraKey(s);
          if (admitIndexKey(entry.extras, k, 2 * MAX_SEALS_PER_ROUND)) {
            entry.extras.computeIfAbsent(k, unused -> new LinkedHashMap<>()).putIfAbsent(who, s);
          }
        }
      }
    }
    if (entry.authors.add(who)) {
      final ArrayDeque<PendingKey> mine = pendingByAuthor.computeIfAbsent(who, unused -> new ArrayDeque<>());
      mine.addLast(key);
      while (mine.size() > MAX_PENDING_PER_AUTHOR) {
        final PendingKey dropped = mine.pollFirst();
        final PendingEntry d = pending.get(dropped);
        if (d != null) {
          d.authors.remove(who);
          if (d.authors.isEmpty()) {
            pending.remove(dropped);
          }
        }
      }
    }
    final List<PendingKey> gone = new ArrayList<>();
    for (final PendingKey k : pending.keySet()) {
      if (highestSeen - k.blockNumber() > HEIGHT_WINDOW) {
        gone.add(k);
      }
    }
    final Iterator<PendingKey> oldest = pending.keySet().iterator();
    for (int extra = pending.size() - gone.size() - MAX_PENDING; extra > 0 && oldest.hasNext(); ) {
      final PendingKey k = oldest.next();
      if (!gone.contains(k)) {
        gone.add(k);
        extra--;
      }
    }
    gone.forEach(this::forgetPending);
  }

  /** Removes a pending entry and its place in every author's quota. Lock held. */
  private void forgetPending(final PendingKey key) {
    final PendingEntry e = pending.remove(key);
    if (e == null) {
      return;
    }
    for (final Address a : e.authors) {
      final ArrayDeque<PendingKey> mine = pendingByAuthor.get(a);
      if (mine != null) {
        mine.remove(key);
        if (mine.isEmpty()) {
          pendingByAuthor.remove(a);
        }
      }
    }
  }

  /**
   * 1(b): move the pending seals of block n under their round, once the block is known: a pending entry whose
   * digest is the block's commit digest at its round is recorded under (n, hash, r), through the same rules as a
   * heard seal; one whose digest is not (a losing proposal) stays until it falls out of the window.
   *
   * @param blockNumber n
   * @param onchainBlockHash hash(n)
   * @param commitDigestAtRound the block's commit digest at a round (the QBFT state machine computes it)
   * @return how many pending entries were moved
   */
  public int resolvePending(
      final long blockNumber, final Hash onchainBlockHash, final IntFunction<Hash> commitDigestAtRound) {
    final List<Map.Entry<PendingKey, PendingEntry>> matched = new ArrayList<>();
    synchronized (this) {
      final Map<Integer, Hash> digestOfRound = new HashMap<>();
      final List<PendingKey> keys = new ArrayList<>(pending.keySet());
      for (final PendingKey k : keys) {
        if (k.blockNumber() != blockNumber) {
          continue;
        }
        Hash digest = digestOfRound.get(k.round());
        if (digest == null) {
          try {
            digest = commitDigestAtRound.apply(k.round());
          } catch (final RuntimeException ex) {
            continue;
          }
          if (digest == null) {
            continue;
          }
          digestOfRound.put(k.round(), digest);
        }
        if (k.commitDigest().equals(digest)) {
          matched.add(Map.entry(k, pending.get(k)));
          forgetPending(k);
        }
      }
    }
    final List<PqSealWindowStore.Heard> lateFrames = new ArrayList<>();
    for (final Map.Entry<PendingKey, PendingEntry> e : matched) {
      final List<FalconSeal> f = new ArrayList<>();
      for (final Map<Address, FalconSeal> byAuthor : e.getValue().falcon.values()) {
        f.addAll(verifiedFirst(blockNumber, onchainBlockHash, e.getKey().round(), byAuthor.values()));
      }
      final List<SchemeSeal> x = new ArrayList<>();
      for (final Map<Address, SchemeSeal> byAuthor : e.getValue().extras.values()) {
        x.addAll(verifiedFirstExtras(blockNumber, onchainBlockHash, e.getKey().round(), byAuthor.values()));
      }
      record(blockNumber, onchainBlockHash, e.getKey().round(), f);
      recordExtras(blockNumber, onchainBlockHash, e.getKey().round(), x);
      lateFrames.addAll(lateWindowFrame(blockNumber, onchainBlockHash, e.getKey().round()));
    }
    // second review of step 4: a height already handed to the window journal does not reach it again on its own, so
    // seals resolved after that would be lost at a restart; the round's record goes to the journal now (the reader
    // merges frames of one (n, r, hash) slot by slot)
    persistWindow(lateFrames);
    return matched.size();
  }

  /**
   * 1(b): how many pending entries are held (for the probes).
   *
   * @return the count
   */
  public synchronized int pendingCount() {
    return pending.size();
  }

  /**
   * The extra scheme seals heard for a block in a round, canonical order, unverified (below H_r the round is
   * ignored: the block's one record).
   *
   * @param blockNumber the height
   * @param onchainBlockHash the round-independent on-chain hash
   * @param round the round
   * @return the seals, or empty when nothing was heard under that key
   */
  public synchronized List<SchemeSeal> extrasFor(
      final long blockNumber, final Hash onchainBlockHash, final int round) {
    final Entry entry = byKey.get(new Key(onchainBlockHash, roundKey(blockNumber, round)));
    if (entry == null || entry.blockNumber != blockNumber) {
      return List.of();
    }
    final List<SchemeSeal> out = new ArrayList<>(entry.extras.values());
    out.sort(PqAnchorV2.CANONICAL);
    return out;
  }

  /**
   * The Falcon seals heard for a block in a round, in canonical order (below H_r the round is ignored).
   *
   * @param blockNumber the height of the block the seals must attest
   * @param onchainBlockHash the ON-CHAIN hash of that block
   * @param round the round
   * @return the seals, sorted by strictly increasing validator index, possibly empty
   */
  public synchronized List<FalconSeal> sealsFor(
      final long blockNumber, final Hash onchainBlockHash, final int round) {
    final Entry entry = byKey.get(new Key(onchainBlockHash, roundKey(blockNumber, round)));
    if (entry == null || entry.blockNumber != blockNumber) {
      return List.of();
    }
    return PqAnchor.sortedByIndex(new ArrayList<>(entry.seals.values()));
  }

  /**
   * 1(b): every round held for a block, increasing. Below H_r one entry under {@link #ANY_ROUND} (the block's
   * one record), or none.
   *
   * @param blockNumber n
   * @param onchainBlockHash hash(n)
   * @return round to its seals
   */
  public synchronized NavigableMap<Integer, RoundSeals> roundsFor(
      final long blockNumber, final Hash onchainBlockHash) {
    final TreeMap<Integer, RoundSeals> out = new TreeMap<>();
    for (final Map.Entry<Key, Entry> e : byKey.entrySet()) {
      if (e.getKey().hash().equals(onchainBlockHash) && e.getValue().blockNumber == blockNumber) {
        final List<SchemeSeal> extras = new ArrayList<>(e.getValue().extras.values());
        extras.sort(PqAnchorV2.CANONICAL);
        out.put(
            e.getKey().round(),
            new RoundSeals(PqAnchor.sortedByIndex(new ArrayList<>(e.getValue().seals.values())), List.copyOf(extras)));
      }
    }
    return out;
  }

  /** 1(b): rows (Falcon tagged, plus extras) of every round of a block, for the SEALSTORE-2 file. Lock held. */
  private NavigableMap<Integer, List<SchemeSeal>> roundsOf(final long blockNumber, final Hash onchainBlockHash) {
    final TreeMap<Integer, List<SchemeSeal>> out = new TreeMap<>();
    for (final Map.Entry<Key, Entry> e : byKey.entrySet()) {
      if (e.getKey().round() >= 0
          && e.getKey().hash().equals(onchainBlockHash)
          && e.getValue().blockNumber == blockNumber) {
        // second review of step 4: the head file holds only Falcon rows that VERIFY over their round's message (the
        // store's judge, memoised) and the extras bound to them, each row bounded; garbage rounds never reach the file,
        // so they cannot push the round that decided out of its 1 MiB, and the reader re-verifies everything anyway
        final List<SchemeSeal> rows = new ArrayList<>();
        final Set<Integer> kept = new HashSet<>();
        for (final FalconSeal f : e.getValue().seals.values()) {
          if (heldSealVerifies(
              e.getValue(), blockNumber, onchainBlockHash, e.getKey().round(), f.getValidatorIndex(), f.getSignature())) {
            rows.add(new SchemeSeal(SealSchemes.FALCON_512.wireId(), f.getValidatorIndex(), f.getSignature()));
            kept.add(f.getValidatorIndex());
          }
        }
        rows.addAll(boundExtras(e.getValue(), kept));
        if (!rows.isEmpty()) {
          rows.sort(PqAnchorV2.CANONICAL);
          out.put(e.getKey().round(), rows);
        }
      }
    }
    return out;
  }

  /** A row longer than this is never written to the head file (the largest seal of any scheme is ~7.9 kB). */
  private static final int MAX_ROW_BYTES = 16 * 1024;

  /** The extras of a record whose index keeps a verified Falcon row, each within {@link #MAX_ROW_BYTES}. */
  private static List<SchemeSeal> boundExtras(final Entry entry, final Set<Integer> keptFalcon) {
    final List<SchemeSeal> out = new ArrayList<>();
    for (final SchemeSeal x : entry.extras.values()) {
      if (keptFalcon.contains(x.getValidatorIndex()) && x.getSignature().size() <= MAX_ROW_BYTES) {
        out.add(x);
      }
    }
    return out;
  }

  /**
   * 1(b): at most {@link #MAX_ROUNDS_PER_BLOCK} rounds per (n, hash). The round with the fewest VERIFIED Falcon seals
   * leaves, the LARGER round on a tie. Lock held.
   *
   * <p>Review of step 4 (2026-10-01, a blocker): the first form ranked by seals HEARD and removed the smaller round on
   * a tie, so one validator could send late Commits of eight rounds it chose, each with garbage seals of every index,
   * and push the deciding round out of every proposer's store: no anchor from H_r on. Ranked by seals that verify over
   * their own M_r (the store's judge, the producer's door; memoised per held seal, so each is judged once), a round
   * of garbage counts 0, at most f byzantine members can sign a round of their choosing, and the round that decided
   * holds a quorum. The larger round leaves on a tie because the attacker chooses round numbers and the honest round
   * is the one that came first. With no judge armed (SealJudge.NONE: tests, a node without persistence) every round
   * counts 0 and the tie rule alone decides.
   */
  private void enforceRoundCap(final long blockNumber, final Hash onchainBlockHash) {
    while (true) {
      // rank (and judge) only when the cap is exceeded: below it nothing leaves, and nothing is judged on the
      // consensus thread for nothing (second review of step 4)
      int held = 0;
      for (final Map.Entry<Key, Entry> e : byKey.entrySet()) {
        final Key k = e.getKey();
        if (k.round() >= 0 && k.hash().equals(onchainBlockHash) && e.getValue().blockNumber == blockNumber) {
          held++;
        }
      }
      if (held <= MAX_ROUNDS_PER_BLOCK) {
        return;
      }
      Key weakest = null;
      int weakestVerified = 0;
      int rounds = 0;
      for (final Map.Entry<Key, Entry> e : byKey.entrySet()) {
        final Key k = e.getKey();
        if (k.round() < 0 || !k.hash().equals(onchainBlockHash) || e.getValue().blockNumber != blockNumber) {
          continue;
        }
        rounds++;
        final int v = verifiedForRank(e.getValue(), blockNumber, onchainBlockHash, k.round());
        if (weakest == null || v < weakestVerified || (v == weakestVerified && k.round() > weakest.round())) {
          weakest = k;
          weakestVerified = v;
        }
      }
      if (rounds <= MAX_ROUNDS_PER_BLOCK || weakest == null) {
        return;
      }
      byKey.remove(weakest);
    }
  }

  /**
   * How many held Falcon seals of a record verify over the message of its round, for the round cap only. A seal already
   * known verified (D-454) counts without a new judgement; any other is judged once per held signature. Lock held.
   */
  private int verifiedForRank(final Entry entry, final long blockNumber, final Hash onchainBlockHash, final int round) {
    int count = 0;
    for (final Map.Entry<Integer, FalconSeal> s : entry.seals.entrySet()) {
      if (heldSealVerifies(entry, blockNumber, onchainBlockHash, round, s.getKey(), s.getValue().getSignature())) {
        count++;
      }
    }
    return count;
  }

  /**
   * Whether the Falcon seal a record holds for an index verifies over its round's message: known verified (D-454), or
   * judged by the store's judge, once per held signature (memoised in the record). Lock held.
   */
  private boolean heldSealVerifies(
      final Entry entry,
      final long blockNumber,
      final Hash onchainBlockHash,
      final int round,
      final int index,
      final Bytes signature) {
    if (entry.verified.contains(index)) {
      return true;
    }
    if (signature.equals(entry.rankJudgedSignature.get(index))) {
      return entry.rankVerified.contains(index);
    }
    boolean ok;
    try {
      ok = judge.verifies(blockNumber, onchainBlockHash, round, SealSchemes.FALCON_512.wireId(), index, signature);
    } catch (final RuntimeException e) {
      ok = false;
    }
    if (ok) {
      entry.rankJudgedSignature.put(index, signature);
      entry.rankVerified.add(index);
    } else if (registryCanJudge(blockNumber, index)) {
      // a NEGATIVE verdict is remembered only when the registry could judge it (bound and the index resolving): false
      // from a door that was not ready (registry PENDING, D-358) means "not shown valid", never "shown invalid", and a
      // genuine seal must be judged again once the door works (third review of step 4; the AereVoteCounts lesson of
      // 2026-09-30). Unbound indices are not remembered and cost no Falcon verification to judge again.
      entry.rankJudgedSignature.put(index, signature);
      entry.rankVerified.remove(index);
    } else {
      entry.rankJudgedSignature.remove(index);
      entry.rankVerified.remove(index);
    }
    return ok;
  }

  /** Whether the registry can give a FINAL negative verdict for this index at this height (bound and resolving). */
  private static boolean registryCanJudge(final long blockNumber, final int index) {
    try {
      return FalconSealSupport.instance().addressBound()
          && PqSignerRegistry.falconSealSupport().addressForIndexAtOwnHead(blockNumber, index) != null;
    } catch (final RuntimeException e) {
      return false;
    }
  }

  /**
   * Whether a record (or a pending entry) bounded to {@link #MAX_SEALS_PER_ROUND} indices takes a seal of this index:
   * yes when the index is held or there is room; when full, yes only if a HIGHER index is held, which then leaves (and
   * its judgements with it, when {@code entry} is given). The registry's indices are dense from 0, so a flood above them
   * cannot displace an honest seal. Lock held.
   */
  private static boolean admitIndex(final Map<Integer, FalconSeal> slots, final int index, final Entry entry) {
    if (slots.containsKey(index) || slots.size() < MAX_SEALS_PER_ROUND) {
      return true;
    }
    int highest = -1;
    for (final int i : slots.keySet()) {
      highest = Math.max(highest, i);
    }
    if (index >= highest) {
      return false;
    }
    slots.remove(highest);
    if (entry != null) {
      entry.verified.remove(highest);
      entry.rankVerified.remove(highest);
      entry.rankJudgedSignature.remove(highest);
    }
    return true;
  }

  /** The same bound for the extras of a record (keyed index << 8 | scheme), at twice the Falcon bound. Lock held. */
  private static boolean admitExtra(final Entry entry, final long key) {
    final boolean ok = admitIndexKey(entry.extras, key, 2 * MAX_SEALS_PER_ROUND);
    // a key that left takes its D-454 judgement with it
    entry.extrasVerified.retainAll(entry.extras.keySet());
    return ok;
  }

  private static <V> boolean admitIndexKey(final Map<Long, V> slots, final long key, final int bound) {
    if (slots.containsKey(key) || slots.size() < bound) {
      return true;
    }
    long highest = -1L;
    for (final long k : slots.keySet()) {
      highest = Math.max(highest, k);
    }
    if (key >= highest) {
      return false;
    }
    slots.remove(highest);
    return true;
  }

  /**
   * How many records are currently retained (below H_r: one per block hash, as before).
   *
   * @return the number of entries
   */
  public synchronized int entryCount() {
    return byKey.size();
  }

  /**
   * How many seals are retained for a block hash, over every round.
   *
   * @param onchainBlockHash the ON-CHAIN hash
   * @return the seal count, 0 when nothing is retained
   */
  public synchronized int sealCount(final Hash onchainBlockHash) {
    int count = 0;
    for (final Map.Entry<Key, Entry> e : byKey.entrySet()) {
      if (e.getKey().hash().equals(onchainBlockHash)) {
        count += e.getValue().seals.size();
      }
    }
    return count;
  }

  /**
   * Drop everything held in memory. For tests, and for a deliberate operator reset. The file, if
   * one exists, is deliberately left alone: it is rewritten by the next commit this node hears.
   */
  public synchronized void clear() {
    byKey.clear();
    pending.clear();
    pendingByAuthor.clear();
    highestSeen = -1L;
    windowJournaledThrough = -1L; // what clear() forgets, the journal mark forgets too
    synchronized (writeLock) {
      persistedBlock = -1L;
      persistedHash = null;
      persistedCount = -1;
      persistedRoundsBytes = Bytes.EMPTY;
    }
  }

  /**
   * AIP-21, second half. Everything heard BELOW a height that has just begun and not yet handed to
   * the window journal. Caller holds the map lock. 1(b): a record of a round-bound height becomes a
   * SEALWINDOW-2 frame, one per (n, r, hash); below H_r a SEALWINDOW-1 frame, as before.
   *
   * @param newHeight the height that has just begun
   * @return the heard blocks to journal, possibly empty
   */
  private List<PqSealWindowStore.Heard> windowSnapshotBelow(final long newHeight) {
    if (windowDirectory == null) {
      return List.of();
    }
    final List<PqSealWindowStore.Heard> out = new ArrayList<>();
    for (final Map.Entry<Key, Entry> e : byKey.entrySet()) {
      final long n = e.getValue().blockNumber;
      if (n > windowJournaledThrough && n < newHeight && !e.getValue().seals.isEmpty()) {
        out.add(
            e.getKey().round() == ANY_ROUND
                ? PqSealWindowStore.heard(n, e.getKey().hash().getBytes(), e.getValue().seals.values())
                : PqSealWindowStore.heardRound(
                    n, e.getKey().round(), e.getKey().hash().getBytes(), e.getValue().seals.values()));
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
   * that height, its FORM is the form of its height (1(b): a SEALWINDOW-1 frame at a round-bound height, or a
   * SEALWINDOW-2 frame below it, is dropped), and each seal only if it verifies, against the registry epoch bound
   * at that height, over the commit message rebuilt (through the one place) from that canonical hash and the
   * frame's round. Never throws.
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
      int wrongForm = 0;
      int rejected = 0;
      final LinkedHashMap<Key, Entry> verified = new LinkedHashMap<>();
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
        final boolean roundBound = roundKey(n, 0) != ANY_ROUND;
        final boolean form2 = frame.round() != PqSealWindowStore.NO_ROUND;
        if (roundBound != form2) {
          wrongForm++;
          continue;
        }
        final java.util.Optional<org.apache.tuweni.bytes.Bytes32> message =
            form2
                ? PqAnchorProducer.roundBoundMessage(persistenceChainId, n, frame.round(), frame.blockHash())
                : java.util.Optional.of(PqAnchorProducer.roundFreeMessage(persistenceChainId, n, frame.blockHash()));
        if (message.isEmpty()) {
          wrongForm++;
          continue;
        }
        final Key key = new Key(canonical.get(), form2 ? frame.round() : ANY_ROUND);
        for (final FalconSeal seal : frame.seals()) {
          if (seal == null
              || seal.getValidatorIndex() < 0
              || seal.getSignature() == null
              || !registry.verifyAtHistoric(
                  n, seal.getValidatorIndex(), message.get(), seal.getSignature())) {
            rejected++;
            continue;
          }
          final Entry entry = verified.computeIfAbsent(key, unused -> new Entry(n));
          if (entry.seals.putIfAbsent(seal.getValidatorIndex(), seal) == null) {
            restored++;
          }
        }
      }
      synchronized (this) {
        // Oldest first, so the size cap still evicts the oldest: the restored heights go in BEFORE
        // what this node already holds (its head, restored a moment ago from the head file).
        final LinkedHashMap<Key, Entry> held = new LinkedHashMap<>(byKey);
        byKey.clear();
        byKey.putAll(verified);
        for (final Map.Entry<Key, Entry> e : held.entrySet()) {
          final Entry target = byKey.get(e.getKey());
          if (target == null) {
            byKey.put(e.getKey(), e.getValue());
          } else {
            e.getValue().seals.forEach(target.seals::putIfAbsent);
            e.getValue().extras.forEach(target.extras::putIfAbsent);
          }
        }
        for (final Map.Entry<Key, Entry> e : verified.entrySet()) {
          if (e.getValue().blockNumber > highestSeen) {
            highestSeen = e.getValue().blockNumber;
          }
          if (e.getKey().round() >= 0) {
            enforceRoundCap(e.getValue().blockNumber, e.getKey().hash());
          }
        }
        windowJournaledThrough = Math.max(windowJournaledThrough, highestInJournal);
        prune();
      }
      LOG.info(
          "AERE FEREASTRA-SIGILII: {} verified seal(s) over {} record(s) restored into the finality "
              + "window from {} ({} frame(s) read, {} not canonical on this chain, {} in the wrong form for "
              + "their height, {} seal(s) FAILED verification and were dropped).",
          restored,
          verified.size(),
          directory,
          frames.size(),
          notCanonical,
          wrongForm,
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
    final Iterator<Map.Entry<Key, Entry>> it = byKey.entrySet().iterator();
    while (it.hasNext()) {
      final Map.Entry<Key, Entry> e = it.next();
      if (highestSeen - e.getValue().blockNumber > HEIGHT_WINDOW) {
        it.remove();
      }
    }
    while (byKey.size() > MAX_ENTRIES) {
      final Iterator<Key> oldest = byKey.keySet().iterator();
      oldest.next();
      oldest.remove();
    }
  }

  private static final class Entry {
    private final long blockNumber;
    private final Map<Integer, FalconSeal> seals = new LinkedHashMap<>();
    /** AERE ANCHOR V2: heard extra (non-Falcon) scheme seals, keyed (index << 8 | wire). */
    private final Map<Long, SchemeSeal> extras = new LinkedHashMap<>();
    /** D-454 family: the indices (and the extra-seal keys) whose held seal VERIFIED. */
    private final Set<Integer> verified = new HashSet<>();

    private final Set<Long> extrasVerified = new HashSet<>();

    /** 1(b): for the round cap, the indices whose held seal was judged and the signature that was judged. */
    private final Map<Integer, Bytes> rankJudgedSignature = new HashMap<>();

    /** 1(b): for the round cap, the indices whose judged seal verified. */
    private final Set<Integer> rankVerified = new HashSet<>();

    private Entry(final long blockNumber) {
      this.blockNumber = blockNumber;
    }
  }

  /**
   * 1(b): a pending entry (D-339 at r &gt; 0): per index (at most {@link #MAX_SEALS_PER_ROUND}, the lowest), one seal per
   * AUTHOR that named it; the same for the extras (keyed index &lt;&lt; 8 | scheme); the authors that contributed (their
   * quota).
   */
  private static final class PendingEntry {
    private final Map<Long, Map<Address, FalconSeal>> falcon = new LinkedHashMap<>();
    private final Map<Long, Map<Address, SchemeSeal>> extras = new LinkedHashMap<>();
    private final Set<Address> authors = new LinkedHashSet<>();
  }

  /**
   * The variants several authors gave for ONE index of a pending entry, the first that the store's judge verifies over
   * the round's message first (second review of step 4): a garbage seal named first by a byzantine author must not win
   * the slot over the genuine one, below H_fin either. One variant: returned as is, nothing judged.
   */
  private List<FalconSeal> verifiedFirst(
      final long blockNumber, final Hash onchainBlockHash, final int round, final Collection<FalconSeal> variants) {
    final List<FalconSeal> out = new ArrayList<>(variants);
    if (out.size() < 2) {
      return out;
    }
    final SealJudge j = judge;
    for (int i = 0; i < out.size(); i++) {
      final FalconSeal s = out.get(i);
      boolean ok;
      try {
        ok = j.verifies(blockNumber, onchainBlockHash, round, SealSchemes.FALCON_512.wireId(), s.getValidatorIndex(), s.getSignature());
      } catch (final RuntimeException e) {
        ok = false;
      }
      if (ok) {
        out.remove(i);
        out.add(0, s);
        break;
      }
    }
    return out;
  }

  /** The same ordering for the variants of one (index, scheme) of the extras (third review of step 4). */
  private List<SchemeSeal> verifiedFirstExtras(
      final long blockNumber, final Hash onchainBlockHash, final int round, final Collection<SchemeSeal> variants) {
    final List<SchemeSeal> out = new ArrayList<>(variants);
    if (out.size() < 2) {
      return out;
    }
    final SealJudge j = judge;
    for (int i = 0; i < out.size(); i++) {
      final SchemeSeal s = out.get(i);
      boolean ok;
      try {
        ok = j.verifies(blockNumber, onchainBlockHash, round, s.getSchemeWireId(), s.getValidatorIndex(), s.getSignature());
      } catch (final RuntimeException e) {
        ok = false;
      }
      if (ok) {
        out.remove(i);
        out.add(0, s);
        break;
      }
    }
    return out;
  }

  /**
   * The SEALWINDOW-2 frame of one round of a height ALREADY handed to the window journal (empty otherwise, and below
   * H_r, where nothing is resolved late).
   */
  private synchronized List<PqSealWindowStore.Heard> lateWindowFrame(
      final long blockNumber, final Hash onchainBlockHash, final int round) {
    final int rk = roundKey(blockNumber, round);
    if (windowDirectory == null || rk < 0 || blockNumber > windowJournaledThrough) {
      return List.of();
    }
    final Entry entry = byKey.get(new Key(onchainBlockHash, rk));
    if (entry == null || entry.seals.isEmpty()) {
      return List.of();
    }
    return List.of(PqSealWindowStore.heardRound(blockNumber, rk, onchainBlockHash.getBytes(), entry.seals.values()));
  }
}
