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
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Predicate;

import org.apache.tuweni.bytes.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 2 of PROIECT-CAP-DECIS-2026-09-29.md: the node's
 * decided head D and the only way it moves. Nothing wires it into the controller, the adaptor or the
 * builder yet (that is step 3); this class and {@link AereDecidedBlockChoiceRule} are the pieces.
 *
 * <p><b>What D is.</b> A stored block, on the canonical chain (invariant I: canonical(D.number) ==
 * D.hash), for which the node holds a proof one key cannot forge: a quorum of one round's commits
 * (Q1), f+1 commits of the child's set on a child (Q2), the block a certified anchor's certificate
 * decides ({@link AereCertifiedDecision}: the parent below H_hdr, the grandparent from H_hdr; teza Q3,
 * 2026-10-01) (Q3), ancestry of a decided block (Q4), or the restart evidence (Q6). The proofs themselves are
 * judged elsewhere ({@code AereDecisionEvidence} in qbft-core); this class is told "block h is decided
 * by proof p" and keeps D consistent with the chain.
 *
 * <p><b>Below the PROOF height nothing changes</b> (Q5): the canonical head, capped at H_ev - 2, is
 * D, nothing is written, and the block choice rule is the chain's own total difficulty. The proof
 * height is H_ev - 1, not H_ev (corrected 2026-10-01, review of step 3): rule D governs the consensus
 * of heights >= H_ev, so the PARENT of H_ev must be a proved block too. Below H_ev a single key can
 * still make honest nodes adopt a sibling (C1 is upstream behaviour there), so the canonical block at
 * H_ev - 1 is not the same block on every node; taken as D (Q5) it froze a split at H_ev for good.
 * A proof at or above the proof height that does not descend from a Q5 D moves D anyway: Q5 is not a
 * proof ({@link #advance}).
 *
 * <p><b>The durable floor</b> (2026-10-01, review of step 3): a D written durably whose block the
 * node does not hold at a restart (the tail of the chain database lost in a power cut) is not
 * dropped. It stays a FLOOR: the node neither proposes nor votes at any height up to it ({@link
 * #belowFloor}, read by the final state) until D reaches it, by the block stored again ({@link
 * #resolveFloor}) or by a proof on its line; a proof against it is a CONFLICT.
 *
 * <p><b>How D moves ({@link #advance}).</b> Only up, and only onto a block that descends from the
 * current D. The new D is written DURABLY first (temporary file, fsync, atomic rename, fsync of the
 * directory), then, holding the blockchain's own monitor (the one {@code appendBlock} holds), the
 * chain is rewound onto it when it is not canonical, and only then does D change in memory. A write
 * that fails leaves D and the chain exactly where they were. A block that is decided but does not
 * descend from D, or a second decided block at a decided height, is a CONFLICT: logged and alarmed
 * as {@code AERE-D412-DECIDED-CONFLICT} and D does not move (it takes more than f faulty
 * validators).
 *
 * <p><b>Reading D is lock-free</b> ({@link #decided}, {@link #compatible}, {@link #isDecided}):
 * the block choice rule calls them while {@code DefaultBlockchain.appendBlock} holds the chain's
 * monitor, and a writer holds this object's monitor before it takes the chain's, so a reader that
 * took this object's monitor could deadlock against it.
 *
 * <p>NOT measured here: that an fsync reaches the platter across a power cut, the latency of one
 * fsync per block on the fleet's disks, and the Bonsai world state after {@code rewindToBlock}
 * (which moves only the chain data).
 */
public final class AereDecidedHead {

  private static final Logger LOG = LoggerFactory.getLogger(AereDecidedHead.class);

  /** Two decided blocks at one height, or a decided block off the decided head's line. */
  public static final String CODE_CONFLICT = "AERE-D412-DECIDED-CONFLICT";

  /** The decided head could not be written durably; it did not move. */
  public static final String CODE_NOT_DURABLE = "AERE-D412-DECIDED-NOT-DURABLE";

  /** The chain could not be rewound onto a durable decided head; it did not move in memory. */
  public static final String CODE_REWIND = "AERE-D412-DECIDED-REWIND";

  /**
   * A durable D whose block the node does not hold: it neither proposes nor votes up to that height
   * until D reaches it. Repeated while it lasts; "RESOLVED" when D reaches it.
   */
  public static final String CODE_FLOOR = "AERE-D412-DECIDED-FLOOR";

  /** The floor alarm is repeated at most this often while the node stays below its floor. */
  public static final long FLOOR_ALARM_INTERVAL_MILLIS = 600_000L;

  /** The file name the builder is expected to use inside the node's data directory. */
  public static final String FILE_NAME = "aere-decided-head";

  /** 2 * I_max: how many NON-canonical ancestors a descent check may walk before it gives up. */
  public static final int DEFAULT_MAX_WALK = 256;

  /** First line of the file. The same form is meant for the Nethermind twin. */
  static final String MAGIC = "aere-decided-head v1";

  /** The proof that decided a block, written into the file. */
  public enum Proof {
    /** A quorum of commits of one round (own round included). */
    Q1,
    /** f+1 commits of the child's set on one child. */
    Q2,
    /** What a certified anchor's certificate decides ({@link AereCertifiedDecision}). */
    Q3,
    /** Ancestry of a decided block. */
    Q4,
    /** Restart evidence. */
    Q6
  }

  /** What {@link #advance} did. */
  public enum Outcome {
    /** D moved onto the block. */
    ADVANCED,
    /** The block is D or an ancestor of D: nothing to do. */
    UNCHANGED,
    /** The block is below the proof height (H_ev - 1): rule D does not apply there (Q5). */
    NOT_ACTIVE,
    /** The block is not stored on this node. */
    NOT_STORED,
    /** Two decided blocks at one height, or a decided block off D's line: D did not move. */
    CONFLICT,
    /** The durable write failed: D and the chain did not move. */
    NOT_DURABLE,
    /** Written durably, but the chain could not be rewound onto it: D did not move in memory. */
    REWIND_FAILED
  }

  /** A decided block: height and on-chain hash. */
  public static final class Decided {
    private final long number;
    private final Hash hash;

    /**
     * A decided block.
     *
     * @param number the height
     * @param hash the on-chain hash
     */
    public Decided(final long number, final Hash hash) {
      this.number = number;
      this.hash = Objects.requireNonNull(hash, "hash");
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
     * The on-chain hash.
     *
     * @return the hash
     */
    public Hash hash() {
      return hash;
    }

    @Override
    public boolean equals(final Object o) {
      if (!(o instanceof Decided)) {
        return false;
      }
      final Decided other = (Decided) o;
      return number == other.number && hash.equals(other.hash);
    }

    @Override
    public int hashCode() {
      return Objects.hash(number, hash);
    }

    @Override
    public String toString() {
      return number + " (" + hash + ")";
    }
  }

  /** What the file holds: the decided block and the proof that decided it. */
  public static final class Persisted {
    private final Decided decided;
    private final Proof proof;

    Persisted(final Decided decided, final Proof proof) {
      this.decided = decided;
      this.proof = proof;
    }

    /**
     * The decided block.
     *
     * @return the decided block
     */
    public Decided decided() {
      return decided;
    }

    /**
     * The proof.
     *
     * @return the proof
     */
    public Proof proof() {
      return proof;
    }
  }

  /** An ancestry that cannot be followed: a missing header, or more than maxWalk forked steps. */
  public static final class AncestryUnknownException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    AncestryUnknownException(final String message) {
      super(message);
    }
  }

  private final MutableBlockchain blockchain;
  private final long activationHeight;
  // max(1, H_ev - 1): the first height whose decided block needs a proof (genesis never does)
  private final long proofHeight;
  private final Path file;
  private final int maxWalk;
  private final Consumer<String> alarm;
  private final AtomicLong conflicts = new AtomicLong();
  private final AtomicLong notDurable = new AtomicLong();
  private final AtomicLong rewindFailures = new AtomicLong();

  // the highest D moved by a proof (always >= the proof height); null while only Q5 applies
  private volatile Decided advanced;
  private volatile Consumer<Decided> listener = d -> {};
  // a D this node wrote durably and could not take back at its restart (its block not stored, or off the line):
  // no proposal and no vote up to its height until D reaches it; null when there is none
  private volatile Decided floor;
  private volatile boolean floorConflict;
  private volatile long floorAlarmMillis;

  /**
   * The decided head of one node.
   *
   * @param blockchain the node's chain
   * @param activationHeight H_ev: rule D applies to heights >= this
   * @param file where D is written durably
   * @param maxWalk how many non-canonical ancestors a descent check may walk ({@link
   *     #DEFAULT_MAX_WALK})
   * @param alarm the path a human reads (CONFLICT, NOT_DURABLE, REWIND); it also goes to the log
   */
  public AereDecidedHead(
      final MutableBlockchain blockchain,
      final long activationHeight,
      final Path file,
      final int maxWalk,
      final Consumer<String> alarm) {
    this.blockchain = Objects.requireNonNull(blockchain, "blockchain");
    if (activationHeight < 0) {
      throw new IllegalArgumentException(
          "AERE-D412-DECIDED-CONF-01: the activation height must be >= 0, got " + activationHeight);
    }
    if (maxWalk < 1) {
      throw new IllegalArgumentException(
          "AERE-D412-DECIDED-CONF-02: maxWalk must be >= 1, got " + maxWalk);
    }
    this.activationHeight = activationHeight;
    this.proofHeight = Math.max(1L, activationHeight - 1L);
    this.file = Objects.requireNonNull(file, "file");
    this.maxWalk = maxWalk;
    this.alarm = Objects.requireNonNull(alarm, "alarm");
  }

  // ------------------------------------------------------------------------------------------
  // reading D (lock-free: called by the block choice rule under the chain's monitor)
  // ------------------------------------------------------------------------------------------

  /**
   * Whether rule D applies at a height.
   *
   * @param height the height
   * @return true when height >= H_ev
   */
  public boolean active(final long height) {
    return height >= activationHeight;
  }

  /**
   * Whether the decided block at a height needs a PROOF (2026-10-01, review of step 3: the
   * boundary). Rule D governs the consensus of heights >= H_ev, so the parent of H_ev, the block at
   * H_ev - 1, needs a proof as well: Q5 covers only the heights below it, and genesis never needs
   * one.
   *
   * @param height the height
   * @return true when height >= max(1, H_ev - 1)
   */
  public boolean provable(final long height) {
    return height >= proofHeight;
  }

  /**
   * The proof height, max(1, H_ev - 1).
   *
   * @return the first height whose decided block needs a proof
   */
  public long proofHeight() {
    return proofHeight;
  }

  /**
   * Whether this node is below its durable floor: it wrote a decision durably at a height whose
   * block it does not hold (or could not take back) since its restart, so it must neither propose
   * nor vote at any height up to it. Read by the QBFT final state ({@code isLocalNodeValidator}).
   *
   * @return true while D is below the floor
   */
  public boolean belowFloor() {
    final Decided f = floor;
    return f != null && decided().number() < f.number();
  }

  /**
   * The durable floor, if there is one.
   *
   * @return the floor
   */
  public Optional<Decided> floor() {
    return Optional.ofNullable(floor);
  }

  /**
   * H_ev.
   *
   * @return the activation height
   */
  public long activationHeight() {
    return activationHeight;
  }

  /**
   * Where D is written.
   *
   * @return the file
   */
  public Path file() {
    return file;
  }

  /**
   * The decided head D: the highest block moved by a proof, or, while there is none, the canonical
   * head capped below the proof height, at H_ev - 2 (Q5).
   *
   * @return D
   */
  public Decided decided() {
    final Decided proven = advanced;
    return proven != null ? proven : belowActivation();
  }

  /**
   * The header of D.
   *
   * @return the header, empty only if the chain lost it
   */
  public Optional<BlockHeader> decidedHeader() {
    return blockchain.getBlockHeader(decided().hash());
  }

  /**
   * Whether a block is compatible with D: it descends from D (or is D), or it is an ancestor of D.
   *
   * @param block a stored block, or the block being appended
   * @return true when compatible
   * @throws AncestryUnknownException when the ancestry cannot be followed within maxWalk
   */
  public boolean compatible(final BlockHeader block) {
    final Decided d = decided();
    if (block.getNumber() >= d.number()) {
      return onAncestry(block, d.number(), d.hash());
    }
    return onAncestry(headerOf(d), block.getNumber(), block.getHash());
  }

  /**
   * Q4: whether a block is decided, i.e. it is D or lies on D's own ancestry.
   *
   * @param block a block
   * @return true when decided
   * @throws AncestryUnknownException when the ancestry cannot be followed within maxWalk
   */
  public boolean isDecided(final BlockHeader block) {
    final Decided d = decided();
    return block.getNumber() <= d.number()
        && onAncestry(headerOf(d), block.getNumber(), block.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // moving D
  // ------------------------------------------------------------------------------------------

  /**
   * A listener told of every move of D, after it is durable and the chain is on it. Step 3 posts the
   * new chain head event from here.
   *
   * @param listener the listener
   */
  public void onAdvanced(final Consumer<Decided> listener) {
    this.listener = Objects.requireNonNull(listener, "listener");
  }

  /**
   * Block {@code hash} is decided by {@code proof}: move D onto it if it is above D and descends from
   * it. Durable write first, then the chain, then D.
   *
   * <p>While D is still the Q5 D (no proof has moved it yet), a proved block that does NOT descend
   * from it moves D all the same, rewinding the chain: below the proof height the canonical line is
   * upstream's and a single key can bend it (C1), so it is no proof (2026-10-01, review of step 3).
   * Once a proof has moved D, a block off D's line is a CONFLICT, as before. A block at or above the
   * durable floor must carry the floor's block on its line, otherwise it is a CONFLICT too.
   *
   * @param hash the on-chain hash of a stored block
   * @param proof the proof that decided it
   * @return what happened
   */
  public synchronized Outcome advance(final Hash hash, final Proof proof) {
    final Optional<BlockHeader> stored = blockchain.getBlockHeader(hash);
    if (stored.isEmpty()) {
      LOG.warn(
          "AERE D-412 decided head: proof {} names block {}, which is not stored; D stays at {}",
          proof,
          hash,
          decided());
      return Outcome.NOT_STORED;
    }
    final BlockHeader block = stored.get();
    if (!provable(block.getNumber())) {
      return Outcome.NOT_ACTIVE;
    }
    final Decided proven = advanced;
    final Decided current = proven != null ? proven : belowActivation();
    if (block.getNumber() <= current.number()) {
      boolean decidedAlready;
      try {
        decidedAlready = isDecided(block);
      } catch (final AncestryUnknownException e) {
        return conflict(block, proof, "the decided head's own ancestry is unreadable: " + e.getMessage());
      }
      if (decidedAlready) {
        return Outcome.UNCHANGED;
      }
      return conflict(block, proof, "another block is already decided at or above this height");
    }
    boolean descends;
    try {
      descends = onAncestry(block, current.number(), current.hash());
    } catch (final AncestryUnknownException e) {
      if (proven != null) {
        return conflict(
            block, proof, "its descent from the decided head cannot be proved: " + e.getMessage());
      }
      descends = false;
    }
    if (!descends) {
      if (proven != null) {
        return conflict(block, proof, "it does not descend from the decided head");
      }
      LOG.warn(
          "AERE D-412 decided head: proof {} decides block {} ({}) off the canonical line below the proof"
              + " height {}; that line is not a proof (Q5), so D moves onto the proved block",
          proof,
          block.getNumber(),
          block.getHash(),
          proofHeight);
    }
    final Decided f = floor;
    if (f != null && block.getNumber() >= f.number()) {
      boolean onFloorLine;
      try {
        onFloorLine = onAncestry(block, f.number(), f.hash());
      } catch (final AncestryUnknownException e) {
        onFloorLine = false;
      }
      if (!onFloorLine) {
        return conflict(
            block,
            proof,
            "it does not carry the block " + f + " this node wrote durably as decided before its restart");
      }
    }
    final Decided next = new Decided(block.getNumber(), block.getHash());
    if (!persist(next, proof)) {
      return notDurable(next, proof);
    }
    return moveChainTo(block, next, proof) ? Outcome.ADVANCED : Outcome.REWIND_FAILED;
  }

  /**
   * The durable floor's block is stored again (synchronization, propagation): move D onto it, with
   * this node's own durable record as the proof (Q6). Called by the wiring at every evaluation. While
   * the node stays below its floor the alarm is repeated every {@link #FLOOR_ALARM_INTERVAL_MILLIS};
   * when D reaches the floor the alarm path is told it is over.
   *
   * @return ADVANCED when D moved onto the floor's block, UNCHANGED when there is no floor (or D is at
   *     or above it), NOT_STORED while its block is missing, or what the advance answered
   */
  public synchronized Outcome resolveFloor() {
    final Decided f = floor;
    if (f == null) {
      return Outcome.UNCHANGED;
    }
    if (decided().number() >= f.number()) {
      floorReached(f, decided());
      return Outcome.UNCHANGED;
    }
    if (floorConflict || blockchain.getBlockHeader(f.hash()).isEmpty()) {
      final long now = System.currentTimeMillis();
      if (now - floorAlarmMillis >= FLOOR_ALARM_INTERVAL_MILLIS) {
        floorAlarmMillis = now;
        raise(CODE_FLOOR, floorText(f));
      }
      return floorConflict ? Outcome.CONFLICT : Outcome.NOT_STORED;
    }
    final Outcome moved = advance(f.hash(), Proof.Q6);
    if (moved == Outcome.CONFLICT) {
      floorConflict = true;
    }
    return moved;
  }

  /**
   * Q6, at startup. The persisted D comes FIRST (re-verified: its checksum, stored, same height): stored
   * and canonical it is D; stored but NOT canonical it is an advance that was written and stopped
   * before the chain moved, and it is completed (rewound onto) when it extends D (or when only Q5
   * stands below it, which is no proof), a CONFLICT otherwise. Only then the candidates: the finalized
   * tag (B1) and whatever the caller passes (since 2026-10-01 the node passes nothing: the head
   * proved by the restored post-quantum seals is gone, teza Q3, D-470). A candidate that does not
   * descend from the durable D (above it), or is not on its ancestry (below it), does not move D: it
   * is a CONFLICT and D stays the durable one (2026-10-01, teza Q3: until then the candidates came
   * first and a higher candidate off the durable line became D). A candidate below the proof height
   * is ignored (Q5 covers it). D never goes down.
   *
   * <p>A persisted D that cannot be taken back (its block is not stored, or it is off the line) is
   * not forgotten (2026-10-01, review of step 3): it becomes the durable FLOOR ({@link #belowFloor},
   * {@link #resolveFloor}), announced on the alarm path.
   *
   * <p>This form TRUSTS the finalized tag as it is (the step-2 proofs use it). A node takes the
   * guarded form, {@link #restore(Collection, Predicate)}: on a validator with rule D the canonical
   * head may be a provisional tail, and the tag is taken only when it is what its covering anchor's
   * certificate decides ({@link AereCertifiedDecision}).
   *
   * @param otherEvidence hashes of blocks the caller has proved decided
   * @return D after the restore
   */
  public synchronized Decided restore(final Collection<Hash> otherEvidence) {
    return restore(otherEvidence, finalizedHeader -> true);
  }

  /**
   * Q6 with the finalized tag taken only when {@code finalizedProves} says its covering anchor proves
   * it (the node's form: a canonical anchor above it whose certificate decides exactly this block,
   * {@link AereCertifiedDecision#decidedBy}; 2026-10-01, teza Q3); otherwise the tag is ignored with
   * one WARN and D comes from the durable file and the other evidence alone.
   *
   * @param otherEvidence hashes of blocks the caller has proved decided
   * @param finalizedProves whether the finalized tag's header is proved decided by its anchor
   * @return D after the restore
   */
  public synchronized Decided restore(
      final Collection<Hash> otherEvidence, final Predicate<BlockHeader> finalizedProves) {
    Objects.requireNonNull(finalizedProves, "finalizedProves");
    // 1. the durable D FIRST (2026-10-01, teza Q3, D-470: until then the candidates came first, and a
    // higher candidate off the durable line became D while the durable record only raised a CONFLICT)
    Decided durable = null;
    Decided pendingFloor = null;
    final Optional<Persisted> persisted = read(file);
    if (persisted.isPresent()) {
      final Decided p = persisted.get().decided();
      final Optional<BlockHeader> header = blockchain.getBlockHeader(p.hash());
      if (!provable(p.number())) {
        LOG.warn(
            "AERE D-412 decided head: the persisted D {} is below the proof height {}; ignored (Q5)",
            p,
            proofHeight);
      } else if (header.isEmpty()) {
        LOG.warn(
            "AERE D-412 decided head: the persisted D {} is not a stored block; it stays this node's"
                + " FLOOR (no proposal and no vote up to its height until D reaches it)",
            p);
        pendingFloor = p;
      } else if (header.get().getNumber() != p.number()) {
        LOG.warn(
            "AERE D-412 decided head: the persisted D {} names a block stored at another height ({});"
                + " ignored",
            p,
            header.get().getNumber());
      } else if (isCanonical(header.get())) {
        durable = p;
      } else {
        final Decided base = advanced;
        boolean completes;
        try {
          // over Q5 alone (no proof) the durable decision completes even off Q5's line: Q5 is no proof
          completes =
              base == null
                  || (p.number() > base.number()
                      && onAncestry(header.get(), base.number(), base.hash()));
        } catch (final AncestryUnknownException e) {
          completes = false;
        }
        if (!completes) {
          conflict(header.get(), Proof.Q6, "the persisted decided head is off the decided head's line");
          pendingFloor = p;
        } else if (moveChainTo(header.get(), p, Proof.Q6)) {
          durable = p;
          LOG.warn(
              "AERE D-412 decided head: completed an advance to {} that was written but not applied"
                  + " to the chain before the node stopped",
              p);
        } else {
          pendingFloor = p;
        }
      }
    }
    // 2. the candidates, each against the durable record (the durable D, or the floor when its block
    // is not held): one off that line does not move D, it is a CONFLICT
    final List<Hash> candidates = new ArrayList<>();
    final Optional<Hash> finalized = blockchain.getFinalized();
    if (finalized.isPresent()) {
      final Optional<BlockHeader> finalizedHeader = blockchain.getBlockHeader(finalized.get());
      if (finalizedHeader.isPresent() && finalizedProves.test(finalizedHeader.get())) {
        candidates.add(finalized.get());
      } else if (finalizedHeader.isPresent() && provable(finalizedHeader.get().getNumber())) {
        LOG.warn(
            "AERE D-412 decided head: the finalized tag {} ({}) is NOT taken as decided at startup: no"
                + " canonical anchor above it has a certificate that decides it (AereCertifiedDecision)."
                + " D comes from the durable file and the other evidence.",
            finalizedHeader.get().getNumber(),
            finalized.get());
      }
    }
    candidates.addAll(otherEvidence);
    if (durable != null && (advanced == null || durable.number() > advanced.number())) {
      advanced = durable;
    }
    final Decided line = durable != null ? durable : pendingFloor;
    Decided best = advanced;
    for (final Hash candidate : candidates) {
      final Optional<BlockHeader> header = blockchain.getBlockHeader(candidate);
      if (header.isEmpty() || !provable(header.get().getNumber())) {
        continue;
      }
      if (line != null && !onDurableLine(header.get(), line)) {
        conflict(
            header.get(),
            Proof.Q6,
            "it is not on the line of " + line + ", which this node wrote durably as decided");
        continue;
      }
      if (isCanonical(header.get())) {
        best = higher(best, new Decided(header.get().getNumber(), header.get().getHash()));
      }
    }
    if (best != null && (advanced == null || best.number() > advanced.number())) {
      advanced = best;
    }
    if (pendingFloor != null && pendingFloor.number() > decided().number()) {
      floor = pendingFloor;
      floorConflict = false;
      floorAlarmMillis = System.currentTimeMillis();
      raise(CODE_FLOOR, floorText(pendingFloor));
    }
    final Decided now = decided();
    LOG.info("AERE D-412 decided head: restored D = {} (activation height {})", now, activationHeight);
    return now;
  }

  // ------------------------------------------------------------------------------------------
  // measurements
  // ------------------------------------------------------------------------------------------

  /**
   * How many conflicts were raised.
   *
   * @return the count
   */
  public long conflicts() {
    return conflicts.get();
  }

  /**
   * How many durable writes failed.
   *
   * @return the count
   */
  public long notDurableCount() {
    return notDurable.get();
  }

  /**
   * How many rewinds onto a durable D failed.
   *
   * @return the count
   */
  public long rewindFailures() {
    return rewindFailures.get();
  }

  // ------------------------------------------------------------------------------------------
  // the file
  // ------------------------------------------------------------------------------------------

  /**
   * Write D durably: a temporary file in the same directory, fsync, atomic rename onto the target,
   * fsync of the directory. No fallback to a non-atomic move: a filesystem that cannot do it cannot
   * hold D.
   *
   * @param file the target
   * @param decided the decided block
   * @param proof the proof
   * @throws IOException when any step fails
   */
  public static void writeDurably(final Path file, final Decided decided, final Proof proof)
      throws IOException {
    final byte[] payload = encode(decided, proof);
    final Path absolute = file.toAbsolutePath();
    final Path directory = absolute.getParent();
    if (directory == null) {
      throw new IOException("no directory for " + absolute);
    }
    Files.createDirectories(directory);
    final Path temp = directory.resolve(absolute.getFileName().toString() + ".tmp");
    try (FileChannel channel =
        FileChannel.open(
            temp,
            StandardOpenOption.CREATE,
            StandardOpenOption.WRITE,
            StandardOpenOption.TRUNCATE_EXISTING)) {
      final ByteBuffer buffer = ByteBuffer.wrap(payload);
      while (buffer.hasRemaining()) {
        channel.write(buffer);
      }
      channel.force(true);
    }
    Files.move(temp, absolute, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    try (FileChannel dir = FileChannel.open(directory, StandardOpenOption.READ)) {
      dir.force(true);
    }
  }

  /**
   * Read the file: magic line, height, hash, proof, and the keccak256 of those four lines. Anything
   * else (missing, torn, wrong checksum, unparsable) is empty.
   *
   * @param file the file
   * @return what it holds, or empty
   */
  public static Optional<Persisted> read(final Path file) {
    final byte[] raw;
    try {
      if (!Files.isRegularFile(file)) {
        return Optional.empty();
      }
      raw = Files.readAllBytes(file);
    } catch (final IOException e) {
      LOG.warn("AERE D-412 decided head: cannot read {}: {}", file, e.getMessage());
      return Optional.empty();
    }
    final String text = new String(raw, StandardCharsets.US_ASCII);
    final List<String> lines = text.lines().toList();
    if (lines.size() != 5 || !text.endsWith("\n") || !MAGIC.equals(lines.get(0))) {
      LOG.warn("AERE D-412 decided head: {} is not a decided-head file; ignored", file);
      return Optional.empty();
    }
    final String expected = "keccak256 " + checksum(bodyOf(lines)).toHexString();
    if (!lines.get(4).equals(expected)) {
      LOG.warn("AERE D-412 decided head: {} fails its checksum; ignored", file);
      return Optional.empty();
    }
    try {
      final long number = Long.parseLong(field(lines.get(1), "number "));
      final Hash hash = Hash.fromHexString(field(lines.get(2), "hash "));
      final Proof proof = Proof.valueOf(field(lines.get(3), "proof "));
      return Optional.of(new Persisted(new Decided(number, hash), proof));
    } catch (final IllegalArgumentException e) {
      LOG.warn("AERE D-412 decided head: {} does not parse: {}; ignored", file, e.getMessage());
      return Optional.empty();
    }
  }

  static byte[] encode(final Decided decided, final Proof proof) {
    final String body =
        MAGIC
            + "\n"
            + "number "
            + decided.number()
            + "\n"
            + "hash "
            + decided.hash().toHexString()
            + "\n"
            + "proof "
            + proof.name()
            + "\n";
    return (body + "keccak256 " + checksum(body).toHexString() + "\n")
        .getBytes(StandardCharsets.US_ASCII);
  }

  private static String bodyOf(final List<String> lines) {
    return lines.get(0) + "\n" + lines.get(1) + "\n" + lines.get(2) + "\n" + lines.get(3) + "\n";
  }

  private static Hash checksum(final String body) {
    return Hash.hash(Bytes.wrap(body.getBytes(StandardCharsets.US_ASCII)));
  }

  private static String field(final String line, final String prefix) {
    if (!line.startsWith(prefix)) {
      throw new IllegalArgumentException("expected '" + prefix.trim() + "', got '" + line + "'");
    }
    return line.substring(prefix.length());
  }

  // ------------------------------------------------------------------------------------------
  // internals
  // ------------------------------------------------------------------------------------------

  /** The chain's own monitor: the one appendBlock, storeBlock and the block choice rule run under. */
  private Object monitor() {
    return blockchain;
  }

  private boolean persist(final Decided next, final Proof proof) {
    try {
      writeDurably(file, next, proof);
      final Optional<Persisted> back = read(file);
      if (back.isEmpty() || !back.get().decided().equals(next)) {
        throw new IOException("the file read back does not name " + next);
      }
      return true;
    } catch (final IOException | RuntimeException e) {
      LOG.error("AERE D-412 decided head: durable write of {} to {} failed: {}", next, file, e.getMessage());
      return false;
    }
  }

  /** Rewind the chain onto the block when needed and move D, all under the chain's monitor. */
  private boolean moveChainTo(final BlockHeader block, final Decided next, final Proof proof) {
    synchronized (monitor()) {
      try {
        if (!isCanonical(block)) {
          blockchain.rewindToBlock(block.getHash());
        }
      } catch (final RuntimeException e) {
        rewindFailures.incrementAndGet();
        raise(CODE_REWIND, "the chain could not be rewound onto the decided block " + next
            + " (proof " + proof + "): " + e.getMessage() + "; D stays at " + decided());
        return false;
      }
      if (!isCanonical(block)) {
        rewindFailures.incrementAndGet();
        raise(CODE_REWIND, "after the rewind the decided block " + next + " (proof " + proof
            + ") is still not canonical; D stays at " + decided());
        return false;
      }
      advanced = next;
    }
    LOG.info("AERE D-412 decided head: D = {} (proof {})", next, proof);
    final Decided f = floor;
    if (f != null && next.number() >= f.number()) {
      floorReached(f, next);
    }
    listener.accept(next);
    return true;
  }

  /** The floor is behind D: the node votes again, and the alarm path is told so. */
  private void floorReached(final Decided f, final Decided now) {
    floor = null;
    floorConflict = false;
    final String message =
        CODE_FLOOR
            + " RESOLVED: D = "
            + now
            + " reached the floor "
            + f
            + "; this node proposes and votes again";
    LOG.info("AERE D-412 decided head: {}", message);
    alarm.accept(message);
  }

  private String floorText(final Decided f) {
    return "this node wrote "
        + f
        + " durably as decided and "
        + (floorConflict ? "a proof contradicts it" : "does not hold that block since its restart")
        + "; D is "
        + decided()
        + ". It neither proposes nor votes at any height up to "
        + f.number()
        + " until D reaches it (the block stored again by synchronization, or a proof on its line), so"
        + " it can never decide those heights a second time. If no node holds the block any more, this"
        + " needs a human.";
  }

  private Outcome conflict(final BlockHeader block, final Proof proof, final String why) {
    conflicts.incrementAndGet();
    raise(
        CODE_CONFLICT,
        "block "
            + block.getNumber()
            + " ("
            + block.getHash()
            + ", proof "
            + proof
            + ") cannot become the decided head: "
            + why
            + ". D stays at "
            + decided()
            + ". Two decided blocks at one height need more than f faulty validators.");
    return Outcome.CONFLICT;
  }

  private Outcome notDurable(final Decided next, final Proof proof) {
    notDurable.incrementAndGet();
    raise(
        CODE_NOT_DURABLE,
        "the decided head "
            + next
            + " (proof "
            + proof
            + ") could not be written durably to "
            + file
            + "; D stays at "
            + decided()
            + " and the chain was not touched.");
    return Outcome.NOT_DURABLE;
  }

  private void raise(final String code, final String text) {
    final String message = "CRIT " + code + ": " + text;
    LOG.error(message);
    alarm.accept(message);
  }

  private static Decided higher(final Decided a, final Decided b) {
    if (a == null) {
      return b;
    }
    if (b == null) {
      return a;
    }
    return b.number() > a.number() ? b : a;
  }

  /**
   * Whether a restart candidate is on the line of the durable record: at or above it, it descends
   * from it; below it, it is on its ancestry (or the record's block is not held, and what is below a
   * floor is not judged by it, as in {@link #advance}). An ancestry that cannot be followed is NOT on
   * the line.
   */
  private boolean onDurableLine(final BlockHeader candidate, final Decided line) {
    try {
      if (candidate.getNumber() >= line.number()) {
        return onAncestry(candidate, line.number(), line.hash());
      }
      final Optional<BlockHeader> lineHeader = blockchain.getBlockHeader(line.hash());
      return lineHeader.isEmpty()
          || onAncestry(lineHeader.get(), candidate.getNumber(), candidate.getHash());
    } catch (final AncestryUnknownException e) {
      return false;
    }
  }

  private Decided belowActivation() {
    // Q5 stops BELOW the proof height (H_ev - 2): the canonical block at H_ev - 1 is not a proof
    final long top = Math.min(blockchain.getChainHeadBlockNumber(), proofHeight - 1L);
    final Hash hash =
        blockchain
            .getBlockHashByNumber(top)
            .orElseThrow(() -> new AncestryUnknownException("no canonical block at " + top));
    return new Decided(top, hash);
  }

  private BlockHeader headerOf(final Decided d) {
    return blockchain
        .getBlockHeader(d.hash())
        .orElseThrow(() -> new AncestryUnknownException("the decided block " + d + " is not stored"));
  }

  private boolean isCanonical(final BlockHeader block) {
    final Hash hash = block.getHash();
    return blockchain.getBlockHashByNumber(block.getNumber()).map(hash::equals).orElse(false);
  }

  /**
   * Whether the block at {@code height} on {@code from}'s parentHash path has {@code hash}. Walks
   * the non-canonical part only: once a canonical block is reached, its whole ancestry is the
   * canonical chain and one lookup answers.
   */
  private boolean onAncestry(final BlockHeader from, final long height, final Hash hash) {
    BlockHeader cur = from;
    int steps = 0;
    while (cur.getNumber() > height) {
      if (isCanonical(cur)) {
        return blockchain.getBlockHashByNumber(height).map(hash::equals).orElse(false);
      }
      steps++;
      if (steps > maxWalk) {
        throw new AncestryUnknownException(
            "more than "
                + maxWalk
                + " non-canonical ancestors between "
                + from.getNumber()
                + " and "
                + height);
      }
      final Hash parent = cur.getParentHash();
      cur =
          blockchain
              .getBlockHeader(parent)
              .orElseThrow(() -> new AncestryUnknownException("missing parent " + parent));
    }
    return cur.getNumber() == height && cur.getHash().equals(hash);
  }
}
