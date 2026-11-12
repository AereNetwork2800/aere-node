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

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.qbft.core.messagedata.CommitMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.ProposalMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import java.util.function.ToLongFunction;

import org.apache.tuweni.bytes.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 3: the wiring between the QBFT state machine, the
 * decision-evidence collector ({@link AereDecisionEvidence}, step 1) and the decided head D
 * ({@code AereDecidedHead}, step 2), for ONE validator.
 *
 * <p>What it does, per PROIECT-CAP-DECIS-2026-09-29.md sections 2-5:
 *
 * <ul>
 *   <li>{@link #observe}: every consensus message for a height in (D, D+W] is handed to the collector
 *       (commits; proposals and the blocks of round-change certificates) before any height guard or
 *       round filter sees it, and, when its author is a validator, kept raw for the replay; then an
 *       evaluation is scheduled;
 *   <li>the evaluation, on its OWN executor (never the QBFT thread): Q1 and Q2 on the stored blocks the
 *       node knows in the window (canonical, heard, stored as a fork), Q3 on stored certified anchors;
 *       a proof moves D through {@link Chain#advance} (durable write, then the chain, then D), and the
 *       collector retains the proof for the echo;
 *   <li>{@link #ownRoundDecided}: this node's own round committed (Q1 of the own round); the node's own
 *       commit, kept aside by {@link #ownCommit} until then, is fed to the collector only now, so an
 *       unsent commit of a node that never got prepared is never counted;
 *   <li>{@link #echoIfRoundChange}: a RoundChange for a height in [D-W, D] from a member of that height's
 *       set is answered with the raw messages of the retained proof, multicast to the validators, at
 *       most once per AUTHOR every {@link #ECHO_INTERVAL_MILLIS} ms whatever the height (an honest
 *       laggard asks for one height at a time; a key asking for every height of the window gets one
 *       echo per interval, not W);
 *   <li>{@link #ignoresNewHead}: while rule D governs the next height, only D starts a height;
 *   <li>{@link #replay}: the messages of the height just started that the future-message buffer did not
 *       keep (it only keeps futureMessagesMaxDistance heights).
 * </ul>
 *
 * <p>Bounded against one key: the raw store keeps messages of validators only, at most {@link
 * #MAX_RAW_PER_AUTHOR_HEIGHT} per (height, author) and {@link #MAX_RAW_BYTES_PER_AUTHOR} bytes per
 * author; the blocks heard (admitted by the collector's own quotas) and the blocks stored as forks are
 * remembered in two separate sets, so forged siblings stored by propagation cannot push out the blocks
 * the collector heard.
 *
 * <p>Corrected 2026-09-30 after the adversarial review of step 3 (each with its proof and plant in
 * QbftControllerDecidedHeadTest):
 *
 * <ul>
 *   <li>the collector's D comes from ONE source, the chain's, at every call ({@code syncCollector}):
 *       it was set once at construction, and a D moved below H_ev by the canonical head (Q5) left the
 *       collector refusing every message of H_ev on a node started more than W blocks before it;
 *   <li>besides (D, D+W], the LIVE heights around the canonical head are admitted and judged for Q1
 *       only, so a validator whose D fell more than W behind comes back on a full quorum of the
 *       height being decided now even when no certificate proves anything (Q3 silent);
 *   <li>at the own round's decision only the own commit of the round that COMMITTED, on the
 *       imported block, becomes a vote.
 * </ul>
 *
 * <p>Below the PROOF height (H_ev - 1, corrected 2026-10-01 after the second review of step 3: the
 * parent of H_ev must be a proved block, since below H_ev one key can still bend the canonical line)
 * every method returns at its first line: the collector is never fed, no new head is ignored, no
 * own commit is kept. The raw store and the replay start at H_ev itself, where rule D starts
 * heights. At every evaluation the durable floor is resolved first ({@link Chain#resolveFloor}).
 *
 * <p>No method throws into the state machine: a failure is logged at WARN, counted ({@link
 * #failures()}), and upstream processing continues as if the hook were {@link AereDecidedHook#INERT}.
 */
public final class AereDecidedConsensus extends AereDecidedHook {

  private static final Logger LOG = LoggerFactory.getLogger(AereDecidedConsensus.class);

  /** One echo per author at most this often. */
  public static final long ECHO_INTERVAL_MILLIS = 10_000L;

  /** At most this many raw messages kept per height for the replay. */
  public static final int MAX_RAW_PER_HEIGHT = 512;

  /** At most this many raw messages kept per (height, author). */
  public static final int MAX_RAW_PER_AUTHOR_HEIGHT = 16;

  /** At most this many bytes of raw messages kept per author, all heights together. */
  public static final long MAX_RAW_BYTES_PER_AUTHOR = 4L * 1024 * 1024;

  /** At most this many bytes of raw messages kept for the replay, all heights together. */
  public static final long MAX_RAW_BYTES = 48L * 1024 * 1024;

  /** At most this many heard blocks (and parents of heard blocks) remembered per height. */
  public static final int MAX_HEARD_CANDIDATES_PER_HEIGHT = 64;

  /** At most this many stored blocks (canonical or fork) remembered per height. */
  public static final int MAX_STORED_CANDIDATES_PER_HEIGHT = 32;

  /** At most this many own commits kept per height (one per round the node accepted a proposal in). */
  public static final int MAX_OWN_COMMITS_PER_HEIGHT = 8;

  /** At most this many echo marks (authors) remembered. */
  public static final int MAX_ECHO_MARKS = 4096;

  /**
   * What the wiring needs from the node: its chain, its decided head, its validator sets and its
   * network. Implemented over Besu types in {@code consensus/qbft} ({@code AereDecidedChainView}).
   */
  public interface Chain {
    /**
     * Whether rule D applies at a height (height >= H_ev).
     *
     * @param height the height
     * @return true from H_ev
     */
    boolean active(long height);

    /**
     * Whether the decided block at a height needs a proof (height >= max(1, H_ev - 1)): the evidence,
     * the own round, the echo and the new-head rule work from here, one height below H_ev, because
     * the parent of H_ev must be a proved block (2026-10-01, review of step 3).
     *
     * @param height the height
     * @return true from the proof height
     */
    boolean provable(long height);

    /**
     * Move D onto the durable floor's block when it is stored again (the decided head's own record).
     *
     * @return what the decided head did (UNCHANGED when there is no floor)
     */
    AereDecidedHead.Outcome resolveFloor();

    /**
     * The decided head D.
     *
     * @return D
     */
    AereDecidedHead.Decided decided();

    /**
     * A stored block by its on-chain hash.
     *
     * @param onchainHash the on-chain hash
     * @return the block, or empty when it is not stored
     */
    Optional<QbftBlock> storedBlock(Hash onchainHash);

    /**
     * The hash of the canonical block at a height.
     *
     * @param height the height
     * @return the hash, or empty
     */
    Optional<Hash> canonicalHash(long height);

    /**
     * The canonical head's height.
     *
     * @return the height
     */
    long canonicalHeadNumber();

    /**
     * The validators after the block with this on-chain hash (the set that decides its child).
     *
     * @param onchainHash the on-chain hash
     * @return the set, or empty when the block is unknown
     */
    Optional<Collection<Address>> validatorsAfter(Hash onchainHash);

    /**
     * The validators at the canonical head.
     *
     * @return the set
     */
    Collection<Address> validatorsAtHead();

    /**
     * The validators that decide the canonical block at a height (the set after its parent).
     *
     * @param height a height at or below D
     * @return the set, or empty when there is no canonical block there
     */
    Optional<Collection<Address>> validatorsDeciding(long height);

    /**
     * Move D onto a stored block decided by a proof.
     *
     * @param onchainHash the on-chain hash of the decided block
     * @param proof the kind of proof
     * @return what the decided head did
     */
    AereDecidedHead.Outcome advance(Hash onchainHash, AereDecidedHead.Proof proof);

    /**
     * Whether a height is an anchor height (a certificate belongs in its block).
     *
     * @param height the height
     * @return true at an anchor height
     */
    boolean anchorHeight(long height);

    /**
     * The block a stored anchor's certificate proves decided (AereCertifiedDecision, the one place;
     * teza Q3, 2026-10-01): below H_hdr its parent, from H_hdr its GRANDPARENT with f + 1 re-verified
     * seals of distinct members, empty when it proves nothing.
     *
     * @param onchainHash the on-chain hash of a stored block
     * @return the block its certificate proves decided, or empty
     */
    Optional<AereDecidedHead.Decided> certifiedDecision(Hash onchainHash);

    /**
     * Send a message to every validator, WITHOUT the send-once filter of the gossip multicaster (the
     * echo re-sends messages this node already gossiped).
     *
     * @param message the message
     */
    void multicast(MessageData message);

    /**
     * The clock of the echo rate limit.
     *
     * @return milliseconds
     */
    long nowMillis();
  }

  /** A raw message kept for the replay, with its author and the bytes charged for it. */
  private static final class Raw {
    private final QbftMessage message;
    private final Address author;
    private final long bytes;

    Raw(final QbftMessage message, final Address author, final long bytes) {
      this.message = message;
      this.author = author;
      this.bytes = bytes;
    }
  }

  private final Chain chain;
  private final QbftBlockInterface blockInterface;
  private final AereDecisionEvidence evidence;
  private final Executor executor;
  private final int window;

  // height -> fingerprint of the raw message data -> raw message, in the order heard
  private final TreeMap<Long, LinkedHashMap<Hash, Raw>> raw = new TreeMap<>();
  private final Map<Address, Long> rawBytesByAuthor = new HashMap<>();
  private long rawBytes;
  // height -> on-chain hashes of blocks heard (admitted by the collector) and parents of heard blocks
  private final NavigableMap<Long, Set<Hash>> heard = new TreeMap<>();
  // height -> on-chain hashes of blocks stored (canonical, fork, reorg) and parents of stored blocks
  private final NavigableMap<Long, Set<Hash>> stored = new TreeMap<>();
  // height -> this node's own commits, waiting for its own round to commit
  private final TreeMap<Long, List<Commit>> ownCommits = new TreeMap<>();
  // author -> last echo time
  private final LinkedHashMap<Address, Long> lastEcho = new LinkedHashMap<>();

  private final AtomicBoolean evaluationScheduled = new AtomicBoolean();
  private final AtomicLong evaluations = new AtomicLong();
  private final AtomicLong advances = new AtomicLong();
  private final AtomicLong echoes = new AtomicLong();
  private final AtomicLong echoesWithoutProof = new AtomicLong();
  // AERE D-609 (2026-11-07): the journaled decided heights of [D - W, D] judged, retained and refused as not canonical at startup,
  // by the window pass on its own thread
  private final AtomicLong echoJournalJudged = new AtomicLong();
  private final AtomicLong echoJournalRetained = new AtomicLong();
  private final AtomicLong echoJournalNotCanonical = new AtomicLong();
  private volatile Thread echoWindowRestore;
  private final AtomicLong replayed = new AtomicLong();
  private final AtomicLong rawRefused = new AtomicLong();
  private final AtomicLong ownCommitsNotCounted = new AtomicLong();
  private final AtomicLong failures = new AtomicLong();

  /**
   * AERE D-412, project 2(c): what the journal of decisions needs from the block layer. The production
   * implementation is the node's block codec and its block importer (full validation).
   */
  public interface JournalBlocks {
    /**
     * Encode a sealed block.
     *
     * @param block the block
     * @return its RLP
     */
    Bytes encode(QbftBlock block);

    /**
     * Decode a sealed block with the ON-CHAIN header functions: its {@code getHash()} must be the
     * block's hash on chain, the one the journal recorded (the QBFT codec's own reader uses the
     * committed-seal functions, whose hash differs).
     *
     * @param rlp the RLP
     * @return the block
     */
    QbftBlock decode(Bytes rlp);

    /**
     * Import a block through the node's importer (full validation).
     *
     * @param block the block
     * @return true when imported
     */
    boolean importBlock(QbftBlock block);
  }

  private volatile AereDecisionJournal journal;
  private volatile JournalBlocks journalBlocks;
  private volatile long journalChainId;
  private final AtomicLong journalWrites = new AtomicLong();
  private final AtomicLong journalFailures = new AtomicLong();
  private final AtomicLong journalRefused = new AtomicLong();

  /**
   * The wiring of one validator.
   *
   * @param chain the node's chain, decided head, sets and network
   * @param blockInterface replaces the round of a block (digest_r and the on-chain hash)
   * @param enforcement the node's PQ commit enforcement, or null for upstream behaviour
   * @param verifierGeneration changes whenever the registry the enforcement reads may have changed
   * @param sizeOf the bytes a proposed block is charged in the collector
   * @param executor where evaluations and advances run (a single thread, never the QBFT thread)
   * @param window W
   */
  public AereDecidedConsensus(
      final Chain chain,
      final QbftBlockInterface blockInterface,
      final PqCommitEnforcement enforcement,
      final LongSupplier verifierGeneration,
      final ToLongFunction<QbftBlock> sizeOf,
      final Executor executor,
      final int window) {
    this.chain = Objects.requireNonNull(chain, "chain");
    this.blockInterface = Objects.requireNonNull(blockInterface, "blockInterface");
    this.executor = Objects.requireNonNull(executor, "executor");
    if (window < 1) {
      throw new IllegalArgumentException("AERE-D412-WIRING-CONF-01: window must be >= 1");
    }
    this.window = window;
    this.evidence =
        new AereDecisionEvidence(
            blockInterface,
            new AereDecisionEvidence.ValidatorSets() {
              @Override
              public Optional<Collection<Address>> afterBlock(final Hash onchainHash) {
                return chain.validatorsAfter(onchainHash);
              }

              @Override
              public Collection<Address> admission(final long height) {
                return admissionSet();
              }
            },
            enforcement,
            verifierGeneration,
            sizeOf,
            chain.decided().number(),
            window);
  }

  // ------------------------------------------------------------------------------------------
  // the hook
  // ------------------------------------------------------------------------------------------

  @Override
  public void observe(final BftMessage<?> message, final QbftMessage rawMessage) {
    try {
      final long n = message.getRoundIdentifier().getSequenceNumber();
      if (!chain.provable(n)) {
        return;
      }
      final long d = syncCollector();
      if (!admits(n, d)) {
        return;
      }
      final Address author = message.getAuthor();
      // the raw store feeds only the replay, which runs from H_ev (where rule D starts heights); the
      // proof height H_ev - 1 is still started the upstream way and nothing is replayed into it
      if (chain.active(n) && admissionSet().contains(author)) {
        keepRaw(n, author, rawMessage);
      }
      if (message instanceof Commit commit) {
        evidence.observeCommit(commit);
      } else if (message instanceof Proposal proposal) {
        if (evidence.observeProposal(proposal)) {
          rememberHeard(proposal.getBlock());
        }
      } else if (message instanceof RoundChange roundChange) {
        final Optional<QbftBlock> prepared = roundChange.getProposedBlock();
        if (prepared.isPresent()
            && prepared.get().getHeader().getNumber() == n
            && evidence.observeProposedBlock(author, prepared.get(), Optional.empty())) {
          rememberHeard(prepared.get());
        }
      }
      scheduleEvaluation();
    } catch (final RuntimeException e) {
      failed("observe", e);
    }
  }

  @Override
  public void echoIfRoundChange(final BftMessage<?> message) {
    try {
      if (!(message instanceof RoundChange)) {
        return;
      }
      final long n = message.getRoundIdentifier().getSequenceNumber();
      if (!chain.provable(n)) {
        return;
      }
      final long d = syncCollector();
      if (n > d || n < d - window) {
        return;
      }
      final Address author = message.getAuthor();
      final Optional<Collection<Address>> set = chain.validatorsDeciding(n);
      if (set.isEmpty() || !set.get().contains(author)) {
        return;
      }
      final long now = chain.nowMillis();
      synchronized (lastEcho) {
        final Long last = lastEcho.get(author);
        if (last != null && now - last < ECHO_INTERVAL_MILLIS) {
          return;
        }
        lastEcho.remove(author);
        lastEcho.put(author, now);
        while (lastEcho.size() > MAX_ECHO_MARKS) {
          lastEcho.remove(lastEcho.keySet().iterator().next());
        }
      }
      final Optional<AereDecisionEvidence.Proof> proof = evidence.retainedProof(n);
      if (proof.isEmpty()) {
        echoesWithoutProof.incrementAndGet();
        LOG.debug("AERE D-412 echo: RoundChange at decided height {} from {}, no retained proof", n, author);
        return;
      }
      for (final Commit c : proof.get().commits()) {
        chain.multicast(CommitMessageData.create(c));
      }
      proof.get().childProposal().ifPresent(p -> chain.multicast(ProposalMessageData.create(p)));
      echoes.incrementAndGet();
      LOG.debug(
          "AERE D-412 echo: RoundChange at decided height {} from {}; re-sent {} commit(s) of the {} proof",
          n,
          author,
          proof.get().commits().size(),
          proof.get().kind());
    } catch (final RuntimeException e) {
      failed("echo", e);
    }
  }

  @Override
  public boolean ignoresNewHead(final QbftBlockHeader header) {
    try {
      final AereDecidedHead.Decided d = chain.decided();
      // from the proof height on, only D starts a height: a canonical block at H_ev - 1 that no proof
      // decided must not start H_ev (2026-10-01, review of step 3)
      if (!chain.provable(d.number() + 1)) {
        return false;
      }
      return !header.getHash().equals(d.hash());
    } catch (final RuntimeException e) {
      failed("new head", e);
      return false;
    }
  }

  @Override
  public List<QbftMessage> replay(final long height, final List<QbftMessage> alreadyReplayed) {
    try {
      if (!chain.active(height)) {
        return List.of();
      }
      final LinkedHashMap<Hash, Raw> kept;
      synchronized (raw) {
        kept = raw.remove(height);
        dropRawAtOrBelow(height - 1);
        recountRaw();
      }
      if (kept == null || kept.isEmpty()) {
        return List.of();
      }
      final Set<Hash> seen = new HashSet<>();
      for (final QbftMessage m : alreadyReplayed) {
        seen.add(fingerprint(m));
      }
      final List<QbftMessage> out = new ArrayList<>();
      for (final Map.Entry<Hash, Raw> e : kept.entrySet()) {
        if (!seen.contains(e.getKey())) {
          out.add(e.getValue().message);
        }
      }
      replayed.addAndGet(out.size());
      return out;
    } catch (final RuntimeException e) {
      failed("replay", e);
      return List.of();
    }
  }

  @Override
  public void ownCommit(final Commit localCommit) {
    try {
      final long n = localCommit.getRoundIdentifier().getSequenceNumber();
      if (!chain.provable(n) || n <= chain.decided().number()) {
        return;
      }
      synchronized (ownCommits) {
        final List<Commit> mine = ownCommits.computeIfAbsent(n, k -> new ArrayList<>());
        if (mine.size() < MAX_OWN_COMMITS_PER_HEIGHT) {
          mine.add(localCommit);
        }
        while (ownCommits.size() > window) {
          ownCommits.pollFirstEntry();
        }
      }
    } catch (final RuntimeException e) {
      failed("own commit", e);
    }
  }

  @Override
  public void ownRoundDecided(final QbftBlock imported, final int round) {
    try {
      final long n = imported.getHeader().getNumber();
      if (!chain.provable(n)) {
        return;
      }
      final Hash hash = imported.getHash();
      // only the own commit of the round that COMMITTED, on this very block (digest_r of the imported
      // block at that round), becomes a vote. The commits of earlier rounds in which the node accepted
      // a proposal were created at the proposal but sent only if the node got prepared; counting them
      // would give the collector a quorum that never existed on the network (2026-09-30, review).
      final List<Commit> mine = new ArrayList<>();
      synchronized (ownCommits) {
        final List<Commit> kept = ownCommits.remove(n);
        if (kept != null) {
          for (final Commit c : kept) {
            if (isVoteOfOwnDecision(blockInterface, c, imported, round)) {
              mine.add(c);
            } else {
              ownCommitsNotCounted.incrementAndGet();
            }
          }
        }
      }
      executor.execute(() -> decideOwnRound(n, hash, mine));
    } catch (final RuntimeException e) {
      failed("own round", e);
    }
  }

  /**
   * Whether an own commit, kept aside when the node accepted a proposal, is a vote of the decision
   * of the node's own round: it targets the imported block's height, it is of the round that
   * COMMITTED, and its digest is digest_r of the imported block at that round (the digest every
   * commit of that round carries). The ONE place this is decided (2026-10-01): {@link
   * #ownRoundDecided} keeps exactly the commits it accepts, and the proof that runs the REAL round
   * (AereD412RoundHookTest) asks it about the round's own commit, imported block and round, so the
   * filter is measured on production objects, not on a fixture built the way the filter presumes.
   *
   * @param blockInterface replaces the round of a block
   * @param ownCommit an own commit kept aside
   * @param imported the imported (sealed) block
   * @param round the round that committed it
   * @return true when the commit is a vote of this decision
   */
  public static boolean isVoteOfOwnDecision(
      final QbftBlockInterface blockInterface,
      final Commit ownCommit,
      final QbftBlock imported,
      final int round) {
    final long n = imported.getHeader().getNumber();
    return ownCommit.getRoundIdentifier().getSequenceNumber() == n
        && ownCommit.getRoundIdentifier().getRoundNumber() == round
        && ownCommit
            .getDigest()
            .equals(AereVoteCounts.Target.atRound(blockInterface, imported, n, round).digest());
  }

  // ------------------------------------------------------------------------------------------
  // the journal of decisions (project 2(c))
  // ------------------------------------------------------------------------------------------

  /**
   * Attach the journal of decisions: from now on every own decision is journaled before its import
   * ({@link #beforeOwnImport}), and {@link #restoreFromJournal} can read it back.
   *
   * @param journal the journal
   * @param blocks encode, decode and import a sealed block
   * @param chainId the chain id the records carry
   */
  public void attachJournal(
      final AereDecisionJournal journal, final JournalBlocks blocks, final long chainId) {
    this.journalChainId = chainId;
    this.journalBlocks = Objects.requireNonNull(blocks, "blocks");
    this.journal = Objects.requireNonNull(journal, "journal");
  }

  @Override
  public void beforeOwnImport(
      final QbftBlock sealed, final int round, final List<Commit> counted) {
    final AereDecisionJournal j = journal;
    final JournalBlocks b = journalBlocks;
    if (j == null || b == null) {
      return;
    }
    final long n = sealed.getHeader().getNumber();
    try {
      if (!chain.provable(n)) {
        return;
      }
      final List<Bytes> raw = new ArrayList<>(counted.size());
      for (final Commit c : counted) {
        raw.add(c.encode());
      }
      j.write(
          new AereDecisionJournal.JournalRecord(
              journalChainId, n, sealed.getHash(), round, raw, b.encode(sealed)));
      journalWrites.incrementAndGet();
    } catch (final IOException | RuntimeException e) {
      journalFailures.incrementAndGet();
      LOG.error(
          "AERE ALARM {}: the decision at {} (round {}) was NOT journaled ({}); the import goes on, and a restart before"
              + " D is durable would run this height again",
          AereDecisionJournal.CODE_WRITE,
          n,
          round,
          e.getMessage());
    }
  }

  /**
   * At startup, before the state machine runs: every journaled decision above D and within the window
   * is judged again by the LIVE collector (its commits through {@link AereDecisionEvidence#observeCommit},
   * the predicate of AereVoteCounts; nothing here re-implements a check), its block is taken from the
   * chain or, when the process died between the journal and the import, re-imported from the record
   * through the node's importer (full validation), and one evaluation then moves D exactly as live
   * (Q1). A record that does not decode, whose block hash does not match, or whose block the importer
   * refuses is skipped and counted; one that the collector does not accept simply proves nothing.
   * Runs on the calling thread and schedules nothing, so no evaluation runs concurrently with it.
   *
   * @return how many times D moved
   */
  public int restoreFromJournal() {
    final AereDecisionJournal j = journal;
    final JournalBlocks b = journalBlocks;
    if (j == null || b == null) {
      return 0;
    }
    try {
      final long d = syncCollector();
      final List<AereDecisionJournal.JournalRecord> records = new ArrayList<>(j.readAll());
      Collections.reverse(records); // lowest height first
      int fed = 0;
      for (final AereDecisionJournal.JournalRecord r : records) {
        final long n = r.number();
        if (n <= d || n > d + window || !chain.provable(n)) {
          continue;
        }
        try {
          for (final Bytes raw : r.commits()) {
            evidence.observeCommit(Commit.decode(raw));
          }
          Optional<QbftBlock> kept = chain.storedBlock(r.hash());
          if (kept.isEmpty()) {
            final QbftBlock block = b.decode(r.sealedBlock());
            if (!block.getHash().equals(r.hash()) || block.getHeader().getNumber() != n) {
              journalRefused.incrementAndGet();
              LOG.warn("AERE D-412 journal: the record at {} carries a block that is not {}; skipped", n, r.hash());
              continue;
            }
            if (!b.importBlock(block)) {
              journalRefused.incrementAndGet();
              LOG.warn("AERE D-412 journal: the importer refused the journaled block {} at {}; skipped", r.hash(), n);
              continue;
            }
            kept = chain.storedBlock(r.hash());
          }
          if (kept.isPresent()) {
            addCandidate(stored, MAX_STORED_CANDIDATES_PER_HEIGHT, n, r.hash());
            fed++;
          }
        } catch (final RuntimeException e) {
          journalRefused.incrementAndGet();
          LOG.warn("AERE D-412 journal: the record at {} could not be used: {}", n, e.getMessage());
        }
      }
      final int moved = evaluate();
      LOG.info(
          "AERE D-412 journal: {} record(s), {} fed above D={} (window {}); D moved {} time(s), now {}; {} skipped",
          records.size(),
          fed,
          d,
          window,
          moved,
          chain.decided(),
          journalRefused.get());
      // AERE D-609 (2026-11-07): the decided heights [D - W, D] of the journal are retained for the echo by a pass of their own,
      // OFF the startup path and highest first, from the D the loop above left (it uses nothing at or below D)
      startEchoWindowRestore(records, syncCollector());
      return moved;
    } catch (final RuntimeException e) {
      failed("journal restore", e);
      return 0;
    }
  }

  /**
   * AERE D-609 (2026-11-07): after the restore, the node's own journaled decisions of the decided heights [D - W, D] are retained
   * for the echo. The retained proofs the echo answers from live only in the collector's memory; after a COMMON restart the node
   * ahead of a laggard had nothing to answer its RoundChange with, and a quorum made of exactly the two of them stood still
   * (28099, 2026-11-05 and 2026-11-07: B0 at D - 1 or D - 2, B1 at D, "no retained proof", rounds up to 6). The pass runs on its
   * own daemon thread, highest height first (the laggard asks for D first), because judging the window is not cheap: measured
   * 2026-11-07 on 28099, 191 and 257 records of two commits each took 28 and 29 s, which on the startup thread delayed the state
   * machine by as much. Until a height is retained, a RoundChange for it is answered with nothing, exactly as before this pass.
   *
   * @param records the journal's records, lowest height first
   * @param d the decided head D after the restore
   */
  private void startEchoWindowRestore(
      final List<AereDecisionJournal.JournalRecord> records, final long d) {
    final List<AereDecisionJournal.JournalRecord> highestFirst = new ArrayList<>(records);
    Collections.reverse(highestFirst);
    final Thread t = new Thread(() -> restoreEchoWindow(highestFirst, d), "aere-d609-echo-window");
    t.setDaemon(true);
    echoWindowRestore = t;
    t.start();
  }

  /**
   * AERE D-609: one pass over the journaled decided heights [D - W, D]. A record is used only when its block is the CANONICAL
   * block at its height and is stored; its commits are judged by {@link AereDecisionEvidence#retainJournaledProof} with the
   * collector's own predicate. Nothing here moves D, imports a block, or touches a height above D (the loop of {@link
   * #restoreFromJournal} keeps those for the live path); at most W + 1 records are judged.
   *
   * @param records the journal's records, highest height first
   * @param d the decided head D
   */
  private void restoreEchoWindow(
      final List<AereDecisionJournal.JournalRecord> records, final long d) {
    final long t0 = System.nanoTime();
    int restored = 0;
    for (final AereDecisionJournal.JournalRecord r : records) {
      final long n = r.number();
      // form 3 (review of D-609): every read of a record is inside the try, the guard too (a provable() or retainedProof()
      // that throws would otherwise end the pass's thread with no line in the journal)
      try {
        if (n > d || n < d - window || !chain.provable(n) || evidence.retainedProof(n).isPresent()) {
          continue;
        }
        final Optional<Hash> canonical = chain.canonicalHash(n);
        if (canonical.isEmpty() || !canonical.get().equals(r.hash())) {
          echoJournalNotCanonical.incrementAndGet();
          continue;
        }
        final Optional<QbftBlock> block = chain.storedBlock(r.hash());
        if (block.isEmpty()) {
          continue;
        }
        // form 3 (review of D-609): the set that decides n is read the way the echo reads it, written in the canonical block
        // through the validator provider, NEVER from the vote tally: the tally caches about 100 heights, and below them every
        // lookup walked back to the epoch block and evicted the head's entries, which the QBFT thread reads (form 2 on 28099:
        // 11.2 s for 257 records with D near 4,600; the walk grows with the distance to the epoch block, 30,000 on 2800)
        final Optional<Collection<Address>> deciding = chain.validatorsDeciding(n);
        if (deciding.isEmpty()) {
          continue;
        }
        final List<Commit> commits = new ArrayList<>(r.commits().size());
        for (final Bytes raw : r.commits()) {
          commits.add(Commit.decode(raw));
        }
        echoJournalJudged.incrementAndGet();
        if (evidence.retainJournaledProof(block.get(), commits, deciding.get())) {
          restored++;
          echoJournalRetained.incrementAndGet();
        }
      } catch (final RuntimeException e) {
        LOG.warn(
            "AERE D-609 journal: the record at {} could not be retained for the echo: {}", n, e.getMessage());
      }
    }
    LOG.info(
        "AERE D-609 journal: {} decided height(s) of [{}, {}] retained for the echo ({} judged, {} not canonical) in {} ms,"
            + " off the startup path",
        restored,
        Math.max(0L, d - window),
        d,
        echoJournalJudged.get(),
        echoJournalNotCanonical.get(),
        (System.nanoTime() - t0) / 1_000_000L);
  }

  /**
   * AERE D-609: wait for the window pass started by {@link #restoreFromJournal} (for the proofs).
   *
   * @param millis how long to wait at most
   * @return true when there is no pass running any more
   * @throws InterruptedException when interrupted while waiting
   */
  public boolean awaitEchoWindowRestore(final long millis) throws InterruptedException {
    final Thread t = echoWindowRestore;
    if (t != null) {
      t.join(millis);
    }
    return t == null || !t.isAlive();
  }

  /**
   * AERE D-609: journaled decided heights of [D - W, D] judged for the echo after the restore.
   *
   * @return the count
   */
  public long echoJournalJudged() {
    return echoJournalJudged.get();
  }

  /**
   * AERE D-609: journaled decided heights of [D - W, D] retained for the echo after the restore.
   *
   * @return the count
   */
  public long echoJournalRetained() {
    return echoJournalRetained.get();
  }

  /**
   * AERE D-609: journaled records of [D - W, D] whose block is not the canonical block at their height.
   *
   * @return the count
   */
  public long echoJournalNotCanonical() {
    return echoJournalNotCanonical.get();
  }

  /**
   * Decisions journaled.
   *
   * @return the count
   */
  public long journalWrites() {
    return journalWrites.get();
  }

  /**
   * Decisions that could not be journaled (each alarmed).
   *
   * @return the count
   */
  public long journalFailures() {
    return journalFailures.get();
  }

  /**
   * Journal records skipped at a restore.
   *
   * @return the count
   */
  public long journalRefused() {
    return journalRefused.get();
  }

  // ------------------------------------------------------------------------------------------
  // the chain side
  // ------------------------------------------------------------------------------------------

  /**
   * A block was stored (canonical, a fork, or by a reorg): remember it and schedule an evaluation.
   *
   * @param onchainHash its on-chain hash
   * @param number its height
   * @param parentHash its parent's on-chain hash
   */
  public void blockStored(final Hash onchainHash, final long number, final Hash parentHash) {
    try {
      if (!chain.provable(number)) {
        return;
      }
      addCandidate(stored, MAX_STORED_CANDIDATES_PER_HEIGHT, number, onchainHash);
      if (parentHash != null) {
        addCandidate(stored, MAX_STORED_CANDIDATES_PER_HEIGHT, number - 1, parentHash);
      }
      scheduleEvaluation();
    } catch (final RuntimeException e) {
      failed("block stored", e);
    }
  }

  /**
   * Evaluate now, on the calling thread (the executor runs exactly this).
   *
   * @return how many times D moved
   */
  public int evaluate() {
    evaluationScheduled.set(false);
    evaluations.incrementAndGet();
    int moved = 0;
    try {
      for (int pass = 0; pass < 2 * window; pass++) {
        if (!advanceOnce()) {
          break;
        }
        moved++;
      }
    } catch (final RuntimeException e) {
      failed("evaluate", e);
    }
    return moved;
  }

  // ------------------------------------------------------------------------------------------
  // measurements
  // ------------------------------------------------------------------------------------------

  /**
   * The collector (for the proofs and the log).
   *
   * @return the collector
   */
  public AereDecisionEvidence evidence() {
    return evidence;
  }

  /**
   * How many evaluations ran.
   *
   * @return the count
   */
  public long evaluations() {
    return evaluations.get();
  }

  /**
   * How many times this wiring moved D.
   *
   * @return the count
   */
  public long advances() {
    return advances.get();
  }

  /**
   * How many echoes were sent.
   *
   * @return the count
   */
  public long echoes() {
    return echoes.get();
  }

  /**
   * How many echo requests found no retained proof.
   *
   * @return the count
   */
  public long echoesWithoutProof() {
    return echoesWithoutProof.get();
  }

  /**
   * How many messages were replayed from the raw store.
   *
   * @return the count
   */
  public long replayed() {
    return replayed.get();
  }

  /**
   * How many raw messages of validators were not kept because a bound was reached.
   *
   * @return the count
   */
  public long rawRefused() {
    return rawRefused.get();
  }

  /**
   * How many own commits were dropped at a decision because they were not of the committing round
   * on the imported block.
   *
   * @return the count
   */
  public long ownCommitsNotCounted() {
    return ownCommitsNotCounted.get();
  }

  /**
   * How many hook calls failed (and fell back to upstream behaviour).
   *
   * @return the count
   */
  public long failures() {
    return failures.get();
  }

  /**
   * The raw messages kept for a height.
   *
   * @param height the height
   * @return how many
   */
  public int rawAt(final long height) {
    synchronized (raw) {
      final LinkedHashMap<Hash, Raw> m = raw.get(height);
      return m == null ? 0 : m.size();
    }
  }

  /**
   * The bytes of raw messages kept for one author.
   *
   * @param author the author
   * @return the bytes
   */
  public long rawBytesOf(final Address author) {
    synchronized (raw) {
      return rawBytesByAuthor.getOrDefault(author, 0L);
    }
  }

  // ------------------------------------------------------------------------------------------
  // internals
  // ------------------------------------------------------------------------------------------

  /** The authors whose messages are kept at all: the set at the head and the set after D. */
  private Collection<Address> admissionSet() {
    final Set<Address> out = new LinkedHashSet<>(chain.validatorsAtHead());
    chain.validatorsAfter(chain.decided().hash()).ifPresent(out::addAll);
    return out;
  }

  private void scheduleEvaluation() {
    if (evaluationScheduled.compareAndSet(false, true)) {
      executor.execute(this::evaluate);
    }
  }

  private void decideOwnRound(final long n, final Hash hash, final List<Commit> mine) {
    try {
      syncCollector();
      for (final Commit c : mine) {
        evidence.observeCommit(c);
      }
      final Optional<QbftBlock> storedBlock = chain.storedBlock(hash);
      final Optional<AereDecisionEvidence.Proof> proof = storedBlock.flatMap(evidence::quorumFor);
      final AereDecidedHead.Outcome outcome = chain.advance(hash, AereDecidedHead.Proof.Q1);
      if (outcome == AereDecidedHead.Outcome.ADVANCED) {
        advances.incrementAndGet();
        if (proof.isPresent()) {
          evidence.markDecided(proof.get());
        } else {
          evidence.markDecidedHeight(n);
        }
        trim(n);
      }
      LOG.debug(
          "AERE D-412: own round decided {} ({}); D {} ({}, collector proof {})",
          n,
          hash,
          outcome == AereDecidedHead.Outcome.ADVANCED ? "moved" : "did not move",
          outcome,
          proof.isPresent() ? "retained" : "absent");
      scheduleEvaluation();
    } catch (final RuntimeException e) {
      failed("own round", e);
    }
  }

  /** One pass: the lowest block of the window that a proof decides moves D. */
  private boolean advanceOnce() {
    // the durable floor (a decision this node wrote and whose block it lost at a restart): D goes onto
    // it as soon as its block is stored again (2026-10-01, review of step 3)
    if (chain.resolveFloor() == AereDecidedHead.Outcome.ADVANCED) {
      advances.incrementAndGet();
      return true;
    }
    final long d = syncCollector();
    trim(d);
    final long top = Math.min(d + window, Math.max(chain.canonicalHeadNumber(), d));
    final TreeSet<Long> heights = new TreeSet<>();
    for (final long h : evidence.heights()) {
      if (h > d && h <= d + window) {
        heights.add(h);
        if (h - 1 > d) {
          heights.add(h - 1);
        }
      }
    }
    for (final NavigableMap<Long, Set<Hash>> known : List.of(heard, stored)) {
      synchronized (known) {
        for (final long h : known.keySet()) {
          if (h > d && h <= d + window) {
            heights.add(h);
          }
        }
      }
    }
    for (long h = d + 1; h <= top; h++) {
      if (chain.anchorHeight(h)) {
        heights.add(h);
      }
    }
    for (final long n : heights) {
      for (final Hash hash : blocksAt(n)) {
        final Optional<QbftBlock> b = chain.storedBlock(hash);
        if (b.isEmpty() || b.get().getHeader().getNumber() != n) {
          continue;
        }
        final Optional<AereDecisionEvidence.Proof> q1 = evidence.quorumFor(b.get());
        if (q1.isPresent() && moved(hash, AereDecidedHead.Proof.Q1, Optional.of(q1.get()), n)) {
          return true;
        }
        final Optional<AereDecisionEvidence.Proof> q2 =
            evidence.childProofFor(b.get(), storedChildren(b.get(), n));
        if (q2.isPresent() && moved(hash, AereDecidedHead.Proof.Q2, Optional.of(q2.get()), n)) {
          return true;
        }
        if (chain.anchorHeight(n)) {
          // AERE-Q3-BUNIC (teza Q3, D-470, 2026-10-01): the certificate's seals carry no round, so from H_hdr they prove the
          // anchor's GRANDPARENT, never its parent; the answer comes from ONE place (AereCertifiedDecision), shared with
          // the finalized tags (B1) and the restart
          final Optional<AereDecidedHead.Decided> byCertificate = chain.certifiedDecision(hash);
          if (byCertificate.isPresent()
              && byCertificate.get().number() > d
              && moved(
                  byCertificate.get().hash(),
                  AereDecidedHead.Proof.Q3,
                  Optional.empty(),
                  byCertificate.get().number())) {
            return true;
          }
        }
      }
    }
    // the LIVE heights beyond the window (D more than W behind the canonical head): a full quorum of
    // one round (Q1) only, the highest height first; the move still needs the block to descend from D
    final long cap = chain.canonicalHeadNumber();
    final long lowestLive = Math.max(d + window + 1, cap - AereDecisionEvidence.LIVE_BELOW);
    for (long n = cap + AereDecisionEvidence.LIVE_ABOVE; n >= lowestLive; n--) {
      for (final Hash hash : blocksAt(n)) {
        final Optional<QbftBlock> b = chain.storedBlock(hash);
        if (b.isEmpty() || b.get().getHeader().getNumber() != n) {
          continue;
        }
        final Optional<AereDecisionEvidence.Proof> q1 = evidence.quorumFor(b.get());
        if (q1.isPresent() && moved(hash, AereDecidedHead.Proof.Q1, Optional.of(q1.get()), n)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * The ONE source of D for the collector (2026-09-30, review of step 3): D is read from the chain at
   * every call and handed to the collector, so a D that moved without the wiring (below H_ev the
   * canonical head capped at H_ev - 1, Q5) is followed, and the live heights follow the canonical
   * head. What falls between the window and the live heights is dropped.
   *
   * @return D's height
   */
  private long syncCollector() {
    final long d = chain.decided().number();
    evidence.markDecidedHeight(d);
    final long cap = chain.canonicalHeadNumber();
    evidence.followLiveHead(cap);
    trimStaleLive(d, cap);
    return d;
  }

  /**
   * The heights the wiring admits: (D, D + W], and the LIVE heights around the canonical head beyond
   * it (judged for Q1 only).
   */
  private boolean admits(final long n, final long d) {
    if (n <= d) {
      return false;
    }
    if (n <= d + window) {
      return true;
    }
    final long cap = chain.canonicalHeadNumber();
    return n >= cap - AereDecisionEvidence.LIVE_BELOW && n <= cap + AereDecisionEvidence.LIVE_ABOVE;
  }

  /** Drop the raw messages and candidates of heights above the window and below the live heights. */
  private void trimStaleLive(final long d, final long cap) {
    final long from = d + window;
    final long to = cap - AereDecisionEvidence.LIVE_BELOW;
    if (to <= from + 1) {
      return;
    }
    synchronized (raw) {
      final NavigableMap<Long, LinkedHashMap<Hash, Raw>> stale = raw.subMap(from, false, to, false);
      if (!stale.isEmpty()) {
        stale.clear();
        recountRaw();
      }
    }
    for (final NavigableMap<Long, Set<Hash>> known : List.of(heard, stored)) {
      synchronized (known) {
        known.subMap(from, false, to, false).clear();
      }
    }
    synchronized (ownCommits) {
      ownCommits.subMap(from, false, to, false).clear();
    }
  }

  private boolean moved(
      final Hash hash,
      final AereDecidedHead.Proof kind,
      final Optional<AereDecisionEvidence.Proof> proof,
      final long height) {
    final AereDecidedHead.Outcome outcome = chain.advance(hash, kind);
    if (outcome != AereDecidedHead.Outcome.ADVANCED) {
      return false;
    }
    advances.incrementAndGet();
    if (proof.isPresent()) {
      evidence.markDecided(proof.get());
    } else {
      evidence.markDecidedHeight(height);
    }
    trim(height);
    return true;
  }

  private List<Hash> blocksAt(final long n) {
    final LinkedHashSet<Hash> out = new LinkedHashSet<>();
    chain.canonicalHash(n).ifPresent(out::add);
    for (final NavigableMap<Long, Set<Hash>> known : List.of(heard, stored)) {
      synchronized (known) {
        final Set<Hash> at = known.get(n);
        if (at != null) {
          out.addAll(at);
        }
      }
    }
    return new ArrayList<>(out);
  }

  private List<QbftBlock> storedChildren(final QbftBlock b, final long n) {
    final Hash onchainB = onchainOf(b);
    final List<QbftBlock> out = new ArrayList<>();
    for (final Hash h : blocksAt(n + 1)) {
      final Optional<QbftBlock> c = chain.storedBlock(h);
      if (c.isPresent() && onchainB.equals(c.get().getHeader().getParentHash())) {
        out.add(c.get());
      }
    }
    return out;
  }

  private void rememberHeard(final QbftBlock block) {
    final long n = block.getHeader().getNumber();
    addCandidate(heard, MAX_HEARD_CANDIDATES_PER_HEIGHT, n, onchainOf(block));
    final Hash parent = block.getHeader().getParentHash();
    if (parent != null) {
      addCandidate(heard, MAX_HEARD_CANDIDATES_PER_HEIGHT, n - 1, parent);
    }
  }

  private void addCandidate(
      final NavigableMap<Long, Set<Hash>> known, final int cap, final long n, final Hash hash) {
    if (!admits(n, chain.decided().number())) {
      return;
    }
    synchronized (known) {
      final Set<Hash> at = known.computeIfAbsent(n, k -> new LinkedHashSet<>());
      if (at.size() < cap) {
        at.add(hash);
      }
    }
  }

  private void keepRaw(final long n, final Address author, final QbftMessage message) {
    final Hash fp = fingerprint(message);
    final long size = message.getData().getSize();
    synchronized (raw) {
      final LinkedHashMap<Hash, Raw> at = raw.computeIfAbsent(n, k -> new LinkedHashMap<>());
      if (at.containsKey(fp)) {
        return;
      }
      int ofAuthor = 0;
      for (final Raw r : at.values()) {
        if (r.author.equals(author)) {
          ofAuthor++;
        }
      }
      if (at.size() >= MAX_RAW_PER_HEIGHT
          || ofAuthor >= MAX_RAW_PER_AUTHOR_HEIGHT
          || rawBytesByAuthor.getOrDefault(author, 0L) + size > MAX_RAW_BYTES_PER_AUTHOR
          || rawBytes + size > MAX_RAW_BYTES) {
        rawRefused.incrementAndGet();
        return;
      }
      at.put(fp, new Raw(message, author, size));
      rawBytesByAuthor.merge(author, size, Long::sum);
      rawBytes += size;
    }
  }

  private void trim(final long d) {
    synchronized (raw) {
      dropRawAtOrBelow(d);
      recountRaw();
    }
    for (final NavigableMap<Long, Set<Hash>> known : List.of(heard, stored)) {
      synchronized (known) {
        known.headMap(d, true).clear();
      }
    }
    synchronized (ownCommits) {
      ownCommits.headMap(d, true).clear();
    }
  }

  private void dropRawAtOrBelow(final long height) {
    raw.headMap(height, true).clear();
  }

  private void recountRaw() {
    long total = 0;
    rawBytesByAuthor.clear();
    for (final LinkedHashMap<Hash, Raw> m : raw.values()) {
      for (final Raw r : m.values()) {
        total += r.bytes;
        rawBytesByAuthor.merge(r.author, r.bytes, Long::sum);
      }
    }
    rawBytes = total;
  }

  private Hash onchainOf(final QbftBlock block) {
    return blockInterface.replaceRoundForCommitBlock(block, 0).getHash();
  }

  private static Hash fingerprint(final QbftMessage message) {
    final MessageData data = message.getData();
    return Hash.hash(Bytes.concatenate(Bytes.ofUnsignedInt(data.getCode()), data.getData()));
  }

  private void failed(final String where, final RuntimeException e) {
    final long n = failures.incrementAndGet();
    LOG.warn(
        "AERE D-412 wiring: {} failed ({}); upstream behaviour for this call (failure {})",
        where,
        e.toString(),
        n);
  }
}
