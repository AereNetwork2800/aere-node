/*
 * AERE D-412 / capul decis (regula D), pasul 1: the DECISION-EVIDENCE COLLECTOR, a pure piece
 * (nothing wires it into the controller yet; that is step 3 of PROIECT-CAP-DECIS-2026-09-29.md).
 *
 * WHAT IT DOES. It keeps, in memory and bounded, the Commit messages and the proposed blocks a
 * validator hears for the heights just above its decided head D, and answers two questions about
 * a stored block b at height n, each with the ONE counting predicate of the round
 * (AereVoteCounts.judge):
 *   Q1  is there a round r with >= Q(set(b)) counted commits on digest_r(b), the message digest of
 *       b at round r (round included), where set(b) = validators after parent(b)? One round: votes
 *       of different rounds are never added together.
 *   Q2  is there a child c (c.parentHash == onchain(b), known from a heard proposal or a stored
 *       block) with >= f(set(c)) + 1 distinct authors of set(c) = validators after b, each with a
 *       counted commit at n+1 on c at ANY round?
 * plus Q4 (an ancestor of a
 * decided block, on the parentHash path, is decided), and it retains the raw messages of each proof
 * over [D-W, D] for the echo. Q3 (what a certified anchor proves) is NOT judged here since 2026-10-01
 * (teza Q3, D-470): it is AereCertifiedDecision's, the one place, read by the wiring, the finalized
 * tags and the restart.
 *
 * STEP 3 CORRECTIONS (2026-09-30, adversarial review of the wiring): D is the one the wiring reads from
 * the chain (markDecidedHeight at every call, so D moved below H_ev by the canonical head, Q5, is
 * followed too), a proof is retained even when D already reached its height, and besides (D, D+W]
 * the LIVE heights around the canonical head are admitted (LIVE_BELOW, LIVE_ABOVE), for a validator
 * whose D fell more than W behind.
 *
 * WHAT IT MUST NOT DO, each one a property with its own proof and plant (AereDecisionEvidenceTest):
 *  - a commit takes a counted slot only AFTER it passed the predicate; the slot is the message's
 *    RECOVERED author, never the post-quantum index the message claims;
 *  - it never touches PqSealCache (no record, no disk, highestSeen untouched);
 *  - a message that has not been verified can never push out another one. From H_fin the author of
 *    a Commit is the id its seal index names when that id is the commit seal's signer, and the
 *    commit seal is recovered over the digest alone (AerePqFinality.authorFromSeal,
 *    CommitPayload.commitSealSigner): anybody holding a copy of A's commit seal can make messages
 *    "by A" with another round or a garbage post-quantum seal. So waiting messages are keyed by
 *    their FINGERPRINT (the hash of the signed message), never by (height, author, digest), and a
 *    message whose envelope is signed by the same ECDSA key as its commit seal (SELF, what Besu and
 *    Nethermind emit) has its own quota, which no FOREIGN-enveloped copy can fill;
 *  - it is bounded in work and in memory. Per (height, author, envelope class) at most
 *    MAX_PER_AUTHOR distinct (round, digest) pairs are admitted, and for each pair at most
 *    MAX_VARIANTS messages are EVER admitted: the count only grows, so a message refused for good
 *    keeps its place taken (2026-09-30, second review: counting only the messages still WAITING let
 *    a key buy one predicate run per fresh envelope on the same pair, since a refusal of the message
 *    removes it from waiting). Everything beyond is dropped BEFORE any round replacement or
 *    verification. So per (height, author) the predicate runs at most 2 * MAX_PER_AUTHOR *
 *    MAX_VARIANTS times per verifier generation, whatever the rounds and envelopes a key sends.
 *    What is NOT bounded by the collector is the cost of HEARING a message before its admission is
 *    decided: one encoding, one keccak, and, only while one of the two classes still has room for
 *    its (round, digest), the two ECDSA recoveries of the envelope class (counted by
 *    classifications()); that is a constant cost per message heard, bounded by the rate of the
 *    network, not by this class. Proposed blocks are kept whole (the echo re-sends the proposal)
 *    but charged in BYTES: per author over the window, in total, and per height in count;
 *  - each distinct message is verified once per registry state: the memo keeps a count and a
 *    refusal of the MESSAGE for good, but a refusal that depends on the registry (a late anchor
 *    still PENDING, D-358) only for the verifier generation it was made in, and such a message stays
 *    waiting (bounded) so a later generation can count it;
 *  - both digest keys are kept: the message digest (round included) under which the commit arrived,
 *    and the on-chain hash (round 0) of the block it was verified against, since Q1 looks up the
 *    first and Q2 the second.
 */
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.function.ToLongFunction;

import org.apache.tuweni.bytes.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Bounded in-memory evidence that a stored block is decided (AERE D-412, regula D). */
public final class AereDecisionEvidence {

  private static final Logger LOG = LoggerFactory.getLogger(AereDecisionEvidence.class);

  /** W = 2 * I_max: how far above the decided head evidence is kept, and below it for the echo. */
  public static final int DEFAULT_WINDOW = 256;

  /**
   * Per (height, author, envelope class): at most this many distinct (round, digest) pairs admitted
   * (everything beyond is dropped before any work). Per (height, author): at most this many counted
   * digests. An honest author signs one commit per round in which it prepared.
   */
  public static final int MAX_PER_AUTHOR = 4;

  /**
   * Messages EVER admitted per (height, author, envelope class, round, digest); a refused message
   * does not give its place back.
   */
  public static final int MAX_VARIANTS = 2;

  /** At most this many proposed blocks per (height, author). */
  public static final int MAX_PROPOSALS_PER_AUTHOR = 4;

  /** At most this many proposed blocks per height, all authors together. */
  public static final int MAX_PROPOSALS_PER_HEIGHT = 16;

  /** Bytes of proposed blocks one author may hold across the whole window. */
  public static final long MAX_PROPOSAL_BYTES_PER_AUTHOR = 16L * 1024 * 1024;

  /** Bytes of proposed blocks held in total. */
  public static final long MAX_PROPOSAL_BYTES = 64L * 1024 * 1024;

  /** Bytes of the retained echo proofs (commits and child proposals) held in total. */
  public static final long MAX_RETAINED_BYTES = 32L * 1024 * 1024;

  /** Hard cap on waiting plus counted entries at one height, whatever the admission set says. */
  public static final int MAX_PER_HEIGHT = 1024;

  /** Capacity of the verification memo (least recently used entries are dropped). */
  public static final int MEMO_CAPACITY = 8192;

  /**
   * The LIVE heights (2026-09-30, review of step 3): besides (D, D+W], the collector admits the
   * heights [head - LIVE_BELOW, head + LIVE_ABOVE] around the canonical head, so a validator whose D
   * fell more than W behind the chain (a stop longer than W blocks, a lost decided-head file, H_ev
   * set in the past) can come back on a full quorum of the height being decided now, even when no
   * certificate proves anything. The wiring judges those heights for Q1 only.
   */
  public static final int LIVE_BELOW = 2;

  /** See {@link #LIVE_BELOW}. */
  public static final int LIVE_ABOVE = 1;

  private static final int SELF = 0;
  private static final int FOREIGN = 1;
  private static final long NOT_REFUSED = Long.MIN_VALUE;

  /** The validator sets the collector judges with, supplied by the chain. */
  public interface ValidatorSets {
    /**
     * The validators after the block with this ON-CHAIN hash, i.e. the set that decides its
     * child. Empty while that block is not known to the node.
     *
     * @param onchainHash the on-chain hash (round 0) of a block
     * @return the set, or empty when the block is unknown
     */
    Optional<Collection<Address>> afterBlock(Hash onchainHash);

    /**
     * The authors whose messages at {@code height} may even be buffered. Only a MEMORY filter: it
     * never decides whether a vote counts (that is set(b), computed when the parent is known).
     *
     * @param height the height of the message
     * @return the admissible authors
     */
    Collection<Address> admission(long height);
  }

  /** One counted vote: the commit, and the on-chain hash of the block it was verified against. */
  public static final class Vote {
    private final Commit commit;
    private final Hash onchainHash;
    private final Hash fingerprint;

    Vote(final Commit commit, final Hash onchainHash, final Hash fingerprint) {
      this.commit = commit;
      this.onchainHash = onchainHash;
      this.fingerprint = fingerprint;
    }

    /**
     * The commit message.
     *
     * @return the commit
     */
    public Commit commit() {
      return commit;
    }

    /**
     * The on-chain hash (round 0) of the block this vote was verified against.
     *
     * @return the on-chain hash
     */
    public Hash onchainHash() {
      return onchainHash;
    }
  }

  /** A decision proof: which kind, for which block, and the raw messages that make it. */
  public static final class Proof {
    /** The kind of proof. */
    public enum Kind {
      /** Q1: a quorum of commits of one round on the block itself. */
      QUORUM_OF_ROUND,
      /** Q2: f+1 commits of the child's set on one child. */
      CHILD_F_PLUS_ONE
    }

    private final Kind kind;
    private final long height;
    private final Hash onchainHash;
    private final int round;
    private final Optional<Hash> childOnchainHash;
    private final List<Commit> commits;
    private final Optional<Proposal> childProposal;

    Proof(
        final Kind kind,
        final long height,
        final Hash onchainHash,
        final int round,
        final Optional<Hash> childOnchainHash,
        final List<Commit> commits,
        final Optional<Proposal> childProposal) {
      this.kind = kind;
      this.height = height;
      this.onchainHash = onchainHash;
      this.round = round;
      this.childOnchainHash = childOnchainHash;
      this.commits = List.copyOf(commits);
      this.childProposal = childProposal;
    }

    Proof withoutChildProposal() {
      return new Proof(kind, height, onchainHash, round, childOnchainHash, commits, Optional.empty());
    }

    /**
     * The kind.
     *
     * @return the kind
     */
    public Kind kind() {
      return kind;
    }

    /**
     * The height of the decided block.
     *
     * @return the height
     */
    public long height() {
      return height;
    }

    /**
     * The on-chain hash of the decided block.
     *
     * @return the hash
     */
    public Hash onchainHash() {
      return onchainHash;
    }

    /**
     * The round of a Q1 proof, -1 for Q2.
     *
     * @return the round
     */
    public int round() {
      return round;
    }

    /**
     * The on-chain hash of the child, for Q2.
     *
     * @return the child hash, or empty for Q1
     */
    public Optional<Hash> childOnchainHash() {
      return childOnchainHash;
    }

    /**
     * The commits that make the proof, one per author.
     *
     * @return the commits
     */
    public List<Commit> commits() {
      return commits;
    }

    /**
     * The heard proposal of the child, when Q2 found the child that way (and the retained bytes
     * allowed keeping it).
     *
     * @return the proposal, or empty
     */
    public Optional<Proposal> childProposal() {
      return childProposal;
    }

    /**
     * The distinct authors of the commits.
     *
     * @return the authors
     */
    public Set<Address> authors() {
      final Set<Address> out = new LinkedHashSet<>();
      for (final Commit c : commits) {
        out.add(c.getAuthor());
      }
      return out;
    }
  }

  /** A proposed block heard, with its message when there is one, and the bytes charged for it. */
  private static final class Heard {
    private final QbftBlock block;
    private final Optional<Proposal> message;
    private final long bytes;

    Heard(final QbftBlock block, final Optional<Proposal> message, final long bytes) {
      this.block = block;
      this.message = message;
      this.bytes = bytes;
    }
  }

  /** (round, digest): the unit an author's quota is counted in. */
  private static final class RoundDigest {
    private final int round;
    private final Hash digest;

    RoundDigest(final int round, final Hash digest) {
      this.round = round;
      this.digest = digest;
    }

    @Override
    public boolean equals(final Object o) {
      return o instanceof RoundDigest other && other.round == round && other.digest.equals(digest);
    }

    @Override
    public int hashCode() {
      return Objects.hash(round, digest);
    }
  }

  /** A message not yet counted: never verified, or refused for a reason of the registry state. */
  private static final class Waiting {
    private final Commit commit;
    private final Hash fingerprint;
    private final int envelope;
    private long refusedAt = NOT_REFUSED;

    Waiting(final Commit commit, final Hash fingerprint, final int envelope) {
      this.commit = commit;
      this.fingerprint = fingerprint;
      this.envelope = envelope;
    }
  }

  /** Everything the collector holds for one (height, author). */
  private static final class AuthorAt {
    // message digest -> counted vote
    private final LinkedHashMap<Hash, Vote> votes = new LinkedHashMap<>();
    // message fingerprint -> waiting message
    private final LinkedHashMap<Hash, Waiting> waiting = new LinkedHashMap<>();
    // per envelope class: (round, digest) admitted so far -> how many messages were EVER admitted for
    // it. Monotone: a message refused for good leaves its place taken (2026-09-30, second review).
    private final List<Map<RoundDigest, Integer>> admitted = List.of(new HashMap<>(), new HashMap<>());

    int size() {
      return votes.size() + waiting.size();
    }

    /** Whether one more message of this class may be admitted for this (round, digest). */
    boolean canAdmit(final int envelope, final RoundDigest key) {
      final Map<RoundDigest, Integer> quota = admitted.get(envelope);
      final Integer ever = quota.get(key);
      if (ever == null) {
        return quota.size() < MAX_PER_AUTHOR;
      }
      return ever < MAX_VARIANTS;
    }

    boolean holds(final Hash fingerprint, final Hash digest) {
      final Vote v = votes.get(digest);
      return waiting.containsKey(fingerprint) || (v != null && v.fingerprint.equals(fingerprint));
    }
  }

  private enum Outcome {
    MISMATCH,
    COUNTED,
    REFUSED,
    KEPT_REFUSED
  }

  /** A memoized verdict, and the verifier generation it was made in. */
  private static final class Memo {
    private final AereVoteCounts.Judgement judgement;
    private final long generation;

    Memo(final AereVoteCounts.Judgement judgement, final long generation) {
      this.judgement = judgement;
      this.generation = generation;
    }
  }

  private final QbftBlockInterface blockInterface;
  private final ValidatorSets sets;
  private final PqCommitEnforcement enforcement;
  private final LongSupplier verifierGeneration;
  private final ToLongFunction<QbftBlock> sizeOf;
  private final int window;

  private long decided;
  // the canonical head the live heights are counted around; Long.MIN_VALUE until the wiring says
  private long liveHead = Long.MIN_VALUE;
  // height -> author -> what is held for that author
  private final TreeMap<Long, Map<Address, AuthorAt>> byHeight = new TreeMap<>();
  // height -> author -> on-chain hash -> heard proposed block
  private final TreeMap<Long, Map<Address, LinkedHashMap<Hash, Heard>>> proposals = new TreeMap<>();
  private final Map<Address, Long> proposalBytesByAuthor = new HashMap<>();
  private long proposalBytes;
  // decided height -> the raw messages of its proof, for the echo
  private final TreeMap<Long, Proof> retained = new TreeMap<>();
  private final Map<Long, Long> retainedBytesByHeight = new HashMap<>();
  private long retainedBytes;
  private final LinkedHashMap<String, Memo> memo =
      new LinkedHashMap<>(256, 0.75f, true) {
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(final Map.Entry<String, Memo> eldest) {
          return size() > MEMO_CAPACITY;
        }
      };

  private long verifications;
  private long refused;
  private long dropped;
  private long classifications;

  /**
   * A collector above the decided head {@code decidedHeight}.
   *
   * @param blockInterface replaces the round of a block, to derive digest_r
   * @param sets the validator sets
   * @param enforcement the PQ commit enforcement of the node, or null for upstream behaviour
   * @param verifierGeneration changes whenever the registry the enforcement reads changes state
   *     (late-anchor activation, a new epoch); a registry-dependent refusal is remembered only for
   *     the generation it was made in
   * @param sizeOf the bytes a proposed block is charged (its encoded size in production)
   * @param decidedHeight the current decided height D
   * @param window W
   */
  public AereDecisionEvidence(
      final QbftBlockInterface blockInterface,
      final ValidatorSets sets,
      final PqCommitEnforcement enforcement,
      final LongSupplier verifierGeneration,
      final ToLongFunction<QbftBlock> sizeOf,
      final long decidedHeight,
      final int window) {
    this.blockInterface = Objects.requireNonNull(blockInterface, "blockInterface");
    this.sets = Objects.requireNonNull(sets, "sets");
    this.enforcement = enforcement;
    this.verifierGeneration = Objects.requireNonNull(verifierGeneration, "verifierGeneration");
    this.sizeOf = Objects.requireNonNull(sizeOf, "sizeOf");
    this.decided = decidedHeight;
    if (window < 1) {
      throw new IllegalArgumentException("AERE-D412-EVIDENCE-CONF-01: window must be >= 1");
    }
    this.window = window;
  }

  // ------------------------------------------------------------------------------------------
  // observing
  // ------------------------------------------------------------------------------------------

  /**
   * Observe a Commit heard for a height in (D, D+W]. Within the author's quota it is kept, keyed by
   * its fingerprint, and verified against every block already heard for its height; it takes the
   * counted slot of its recovered author only once the predicate passes. The quota is checked
   * twice: before the envelope class is recovered (dropped when neither class has room for the
   * message's (round, digest)), and for its class after; an admission is never given back.
   *
   * @param commit the commit
   * @return true when this very message is held (waiting, or as the counted vote of its author)
   */
  public synchronized boolean observeCommit(final Commit commit) {
    final long n = commit.getRoundIdentifier().getSequenceNumber();
    if (!inWindow(n)) {
      return false;
    }
    final Address author = commit.getAuthor();
    if (!sets.admission(n).contains(author)) {
      dropped++;
      return false;
    }
    final Hash digest = commit.getDigest();
    final Bytes signed = commit.getSignedPayload().encode();
    final Hash fingerprint = Hash.hash(signed);
    final AuthorAt existing = byHeight.getOrDefault(n, Map.of()).get(author);
    if (existing != null) {
      final Vote counted = existing.votes.get(digest);
      if (counted != null) {
        // the vote of this author on this digest is counted; nothing more to verify
        return counted.fingerprint.equals(fingerprint);
      }
      final Waiting known = existing.waiting.get(fingerprint);
      if (known != null) {
        if (known.refusedAt != NOT_REFUSED && known.refusedAt != verifierGeneration.getAsLong()) {
          judgeAgainstHeard(n, author, existing, known);
        }
        return existing.holds(fingerprint, digest);
      }
    }
    final RoundDigest key = new RoundDigest(commit.getRoundIdentifier().getRoundNumber(), digest);
    if (existing != null && !existing.canAdmit(SELF, key) && !existing.canAdmit(FOREIGN, key)) {
      // no class has room left for this (round, digest): dropped before the two ECDSA recoveries
      dropped++;
      return false;
    }
    final int envelope = envelopeOf(commit, signed);
    classifications++;
    if (existing != null && !existing.canAdmit(envelope, key)) {
      dropped++;
      return false;
    }
    if (entriesAt(n) >= MAX_PER_HEIGHT) {
      dropped++;
      return false;
    }
    final AuthorAt st = authorAt(n, author);
    st.admitted.get(envelope).merge(key, 1, Integer::sum);
    final Waiting w = new Waiting(commit, fingerprint, envelope);
    st.waiting.put(fingerprint, w);
    judgeAgainstHeard(n, author, st, w);
    return st.holds(fingerprint, digest);
  }

  /**
   * Observe a Proposal heard for a height in (D, D+W]. The author is the recovered author of the
   * signed message.
   *
   * @param proposal the proposal
   * @return true when the block was kept
   */
  public synchronized boolean observeProposal(final Proposal proposal) {
    return observeProposedBlock(proposal.getAuthor(), proposal.getBlock(), Optional.of(proposal));
  }

  /**
   * Observe a proposed block, by the recovered author of the message that carried it. It is kept
   * whole (the echo re-sends the proposal), charged {@code sizeOf(block)} plus the encoded size of
   * the carrying message, and refused when the author's bytes, the total bytes, the author's count
   * at the height or the height's count would be exceeded; nothing already held is evicted for it.
   *
   * @param author the recovered author of the carrying message
   * @param block the proposed block
   * @param message the carrying proposal, retained for the echo, when there is one
   * @return true when the block is held
   */
  synchronized boolean observeProposedBlock(
      final Address author, final QbftBlock block, final Optional<Proposal> message) {
    final long n = block.getHeader().getNumber();
    if (!inWindow(n) || !sets.admission(n).contains(author)) {
      dropped++;
      return false;
    }
    final Hash onchain = onchainOf(block);
    final LinkedHashMap<Hash, Heard> mine =
        proposals.getOrDefault(n, Map.of()).get(author);
    // AERE E04 (2026-11-04, AIP-22 10.6 entry 16 and "The key and the bounds"): the places of a height are counted by DISTINCT
    // block (the on-chain hash), not by pair (author, block): a block already held under ANY carrier takes no other place and is
    // charged once (B, not (1 + k) x B for k carriers). Until this date, once f authors held 12 places, a block X of round 0 carried
    // by the RoundChanges of three validators other than its proposer filled the other 4, and the block Y of round 1 was not held.
    // A Proposal carrying a block already held WITHOUT a message (carried by a RoundChange) leaves its message there, for
    // Proof.childProposal (needed with no attacker: the re-proposal of round r arrives after the RoundChanges carrying its block).
    for (final Map.Entry<Address, LinkedHashMap<Hash, Heard>> e :
        proposals.getOrDefault(n, Map.of()).entrySet()) {
      final Heard held = e.getValue().get(onchain);
      if (held == null) {
        continue;
      }
      if (message.isPresent() && held.message.isEmpty()) {
        final long extra = message.get().encode().size();
        if (proposalBytes + extra <= MAX_PROPOSAL_BYTES) {
          e.getValue().put(onchain, new Heard(held.block, message, held.bytes + extra));
          proposalBytesByAuthor.merge(e.getKey(), extra, Long::sum);
          proposalBytes += extra;
        }
      }
      promote(n, block);
      return true;
    }
    if (mine != null && mine.containsKey(onchain)) {
      promote(n, block);
      return true;
    }
    final long bytes =
        Math.max(0L, sizeOf.applyAsLong(block))
            + message.map(m -> (long) m.encode().size()).orElse(0L);
    if ((mine != null && mine.size() >= MAX_PROPOSALS_PER_AUTHOR)
        || heardCountAt(n) >= MAX_PROPOSALS_PER_HEIGHT
        || proposalBytesByAuthor.getOrDefault(author, 0L) + bytes > MAX_PROPOSAL_BYTES_PER_AUTHOR
        || proposalBytes + bytes > MAX_PROPOSAL_BYTES) {
      dropped++;
      return false;
    }
    proposals
        .computeIfAbsent(n, k -> new LinkedHashMap<>())
        .computeIfAbsent(author, k -> new LinkedHashMap<>())
        .put(onchain, new Heard(block, message, bytes));
    proposalBytesByAuthor.merge(author, bytes, Long::sum);
    proposalBytes += bytes;
    promote(n, block);
    return true;
  }

  // ------------------------------------------------------------------------------------------
  // judging
  // ------------------------------------------------------------------------------------------

  /**
   * Q1: is the stored block {@code b} decided by a quorum of one round's commits?
   *
   * @param b a stored block (any round form)
   * @return the proof, or empty
   */
  public synchronized Optional<Proof> quorumFor(final QbftBlock b) {
    final long n = b.getHeader().getNumber();
    final Optional<Collection<Address>> set = setOf(b);
    if (set.isEmpty()) {
      return Optional.empty();
    }
    promoteWithSet(n, b, set.get());
    final int quorum = quorum(set.get().size());
    final Hash onchain = onchainOf(b);
    final Map<Address, AuthorAt> atN = byHeight.getOrDefault(n, Map.of());
    for (final int r : roundsCountedAt(n)) {
      final Hash digestR =
          AereVoteCounts.Target.atRound(blockInterface, b, n, r)
              .digest();
      final List<Commit> votes = new ArrayList<>();
      for (final Map.Entry<Address, AuthorAt> e : atN.entrySet()) {
        final Vote v = e.getValue().votes.get(digestR);
        if (v != null && set.get().contains(e.getKey())) {
          votes.add(v.commit());
        }
      }
      if (votes.size() >= quorum) {
        return Optional.of(
            new Proof(
                Proof.Kind.QUORUM_OF_ROUND, n, onchain, r, Optional.empty(), votes, Optional.empty()));
      }
    }
    return Optional.empty();
  }

  /**
   * Q2: is the stored block {@code b} decided by f+1 commits, of the child's set, on one child?
   *
   * @param b a stored block
   * @param storedChildren children of {@code b} the node has stored, besides the heard proposals
   * @return the proof, or empty
   */
  public synchronized Optional<Proof> childProofFor(
      final QbftBlock b, final Collection<QbftBlock> storedChildren) {
    final long n = b.getHeader().getNumber();
    final Hash onchainB = onchainOf(b);
    // set(c) = validators AFTER b: the set that decides the child, not the one written in b
    final Optional<Collection<Address>> childSet =
        sets.afterBlock(onchainB);
    if (childSet.isEmpty()) {
      return Optional.empty();
    }
    final int f = (childSet.get().size() - 1) / 3;
    final int threshold = f + 1;
    final List<Heard> children = new ArrayList<>();
    for (final QbftBlock c : storedChildren) {
      if (onchainB.equals(c.getHeader().getParentHash()) && c.getHeader().getNumber() == n + 1) {
        children.add(new Heard(c, Optional.empty(), 0L));
      }
    }
    for (final Heard h : heardAt(n + 1)) {
      if (onchainB.equals(h.block.getHeader().getParentHash())) {
        children.add(h);
      }
    }
    for (final Heard child : children) {
      promoteWithSet(n + 1, child.block, childSet.get());
      final Hash onchainC = onchainOf(child.block);
      final List<Commit> votes = new ArrayList<>();
      for (final Map.Entry<Address, AuthorAt> e :
          byHeight.getOrDefault(n + 1, Map.of()).entrySet()) {
        if (!childSet.get().contains(e.getKey())) {
          continue;
        }
        for (final Vote v : e.getValue().votes.values()) {
          if (v.onchainHash().equals(onchainC)) {
            votes.add(v.commit());
            break;
          }
        }
      }
      if (votes.size() >= threshold) {
        return Optional.of(
            new Proof(
                Proof.Kind.CHILD_F_PLUS_ONE,
                n,
                onchainB,
                -1,
                Optional.of(onchainC),
                votes,
                child.message));
      }
    }
    return Optional.empty();
  }

  /**
   * Q4: is {@code candidate} an ancestor (or the block itself) of the decided block, on the
   * parentHash path, within {@code limit} steps?
   *
   * @param decided the header of a decided block
   * @param candidate the header asked about
   * @param headerByHash stored headers by on-chain hash
   * @param limit how many parent steps at most
   * @return true when the candidate lies on the decided block's own ancestry
   */
  public static boolean decidedByAncestry(
      final QbftBlockHeader decided,
      final QbftBlockHeader candidate,
      final Function<Hash, Optional<QbftBlockHeader>> headerByHash,
      final int limit) {
    if (candidate.getNumber() > decided.getNumber()
        || decided.getNumber() - candidate.getNumber() > limit) {
      return false;
    }
    QbftBlockHeader cur = decided;
    while (cur.getNumber() > candidate.getNumber()) {
      final Hash parent = cur.getParentHash();
      if (parent == null) {
        return false;
      }
      final Optional<QbftBlockHeader> next = headerByHash.apply(parent);
      if (next.isEmpty()) {
        return false;
      }
      cur = next.get();
    }
    return cur.getNumber() == candidate.getNumber()
        && cur.getHash().equals(candidate.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // the decided head moves, and the echo
  // ------------------------------------------------------------------------------------------

  /**
   * The decided head advanced to the block the proof names: keep the proof's raw messages for the
   * echo (the child proposal only while MAX_RETAINED_BYTES allows, oldest stripped first), drop
   * everything at or below it that is not retained, and drop retained proofs below D-W.
   *
   * <p>The proof is retained even when this collector already follows D at or above its height
   * (2026-09-30, review of step 3): the wiring moves D on the chain first and tells this collector
   * after, and in between the QBFT thread may already have brought the collector up to the chain's
   * D ({@link #markDecidedHeight}); refusing the proof then would leave that decided height without
   * an echo. A proof below D - W, or of a height already retained, changes nothing.
   *
   * @param proof the proof of the new decided head
   */
  public synchronized void markDecided(final Proof proof) {
    final long h = proof.height();
    if (h > decided) {
      decided = h;
    } else if (h < decided - window || retained.containsKey(h)) {
      return;
    }
    retain(h, proof);
    dropAtOrBelow(decided);
  }

  /**
   * AERE D-609 (2026-11-07): retain for the echo the proof of a decided height in [D - W, D] that this node journaled before a
   * restart (its own decision; {@code AereDecidedConsensus.restoreFromJournal}). The commits are judged by a FRESH collector
   * over (n - 1, n], built from this one's block interface, enforcement, verifier generation and sizes (all final), so the
   * predicate is that of {@link #observeCommit} and {@link #quorumFor}, nothing re-implemented; the judging runs OUTSIDE this
   * collector's lock (it is not cheap, and the QBFT thread uses this collector meanwhile), and a Q1 found there is retained
   * through {@link #markDecided}, which at or below D only retains. D does not move and nothing is held at any other height.
   *
   * <p>Form 3 (2026-11-07, review of D-609): the judge's set is the one the caller read for n (the set written in the canonical
   * block, as the echo reads it), not this collector's sets: those ask the vote tally, which for a height below the ~100 it
   * caches walked back to the epoch block and evicted the head's entries. The judge knows that set for n's parent only, so it
   * can decide n and nothing else; the receiver of an echo judges the commits again with its own sets.
   *
   * @param b the stored canonical block at a height in [D - W, D]
   * @param commits the journaled commits of that decision
   * @param deciding the set that decides b
   * @return true when a proof of that height is now retained
   */
  public boolean retainJournaledProof(
      final QbftBlock b, final List<Commit> commits, final Collection<Address> deciding) {
    final long n = b.getHeader().getNumber();
    if (!retainable(n)) {
      return false;
    }
    final JournaledSet own = new JournaledSet(n, parentOf(b), deciding);
    final AereDecisionEvidence judge =
        new AereDecisionEvidence(
            blockInterface, own, enforcement, verifierGeneration, sizeOf, n - 1, 1);
    for (final Commit c : commits) {
      judge.observeCommit(c);
    }
    final Optional<Proof> proof = judge.quorumFor(b);
    if (proof.isEmpty() || proof.get().height() != n) {
      return false;
    }
    synchronized (this) {
      if (!retainable(n)) {
        return false;
      }
      markDecided(proof.get());
      return retained.containsKey(n);
    }
  }

  /** AERE D-609: a decided height in [D - W, D] whose proof is not retained yet. */
  private synchronized boolean retainable(final long n) {
    return n <= decided && n >= decided - window && !retained.containsKey(n);
  }

  /**
   * AERE D-609 form 3: the sets of a judge of ONE journaled height n: the set that decides n after n's parent, and the same set
   * as the admission at n; nothing for any other block or height.
   */
  private static final class JournaledSet implements ValidatorSets {
    private final long height;
    private final Hash parent;
    private final Collection<Address> set;

    JournaledSet(final long height, final Hash parent, final Collection<Address> set) {
      this.height = height;
      this.parent = parent;
      this.set = List.copyOf(set);
    }

    @Override
    public Optional<Collection<Address>> afterBlock(final Hash onchainHash) {
      return parent != null && parent.equals(onchainHash) ? Optional.of(set) : Optional.empty();
    }

    @Override
    public Collection<Address> admission(final long h) {
      return h == height ? set : List.of();
    }
  }

  /**
   * The canonical head the LIVE heights are counted around ({@link #LIVE_BELOW}, {@link
   * #LIVE_ABOVE}). Heights above D + W that fall below the live heights are dropped.
   *
   * @param head the canonical head's height
   */
  public synchronized void followLiveHead(final long head) {
    if (head == liveHead) {
      return;
    }
    liveHead = head;
    final long from = decided + window;
    final long to = head - LIVE_BELOW;
    if (to > from + 1) {
      dropBetween(from, to);
    }
  }

  /**
   * The decided head advanced by a proof this collector does not hold (Q3, Q4, Q5, Q6): drop what
   * is at or below it, keep what is retained.
   *
   * @param height the new decided height
   */
  public synchronized void markDecidedHeight(final long height) {
    if (height <= decided) {
      return;
    }
    decided = height;
    dropAtOrBelow(decided);
  }

  /**
   * The decided height D this collector works above.
   *
   * @return D
   */
  public synchronized long decidedHeight() {
    return decided;
  }

  /**
   * The raw messages of the proof of a decided height in [D-W, D], for the echo.
   *
   * @param height the decided height
   * @return the retained proof, or empty
   */
  public synchronized Optional<Proof> retainedProof(final long height) {
    return Optional.ofNullable(retained.get(height));
  }

  // ------------------------------------------------------------------------------------------
  // measurements, for the proofs and the log
  // ------------------------------------------------------------------------------------------

  /**
   * How many times the shared predicate was actually run (memo misses).
   *
   * @return the count
   */
  public synchronized long verifications() {
    return verifications;
  }

  /**
   * How many predicate runs refused.
   *
   * @return the count
   */
  public synchronized long refused() {
    return refused;
  }

  /**
   * How many messages were dropped by the bounds or the admission filter.
   *
   * @return the count
   */
  public synchronized long dropped() {
    return dropped;
  }

  /**
   * How many heard messages had their envelope class recovered (two ECDSA recoveries each): only
   * those whose (round, digest) still had room in at least one class.
   *
   * @return the count
   */
  public synchronized long classifications() {
    return classifications;
  }

  /**
   * Waiting plus counted entries across all heights.
   *
   * @return the count
   */
  public synchronized int entries() {
    int total = 0;
    for (final long n : new TreeSet<>(byHeight.keySet())) {
      total += entriesAt(n);
    }
    return total;
  }

  /**
   * Waiting plus counted entries of one author across all heights.
   *
   * @param author the author
   * @return the count
   */
  public synchronized int entriesOf(final Address author) {
    int total = 0;
    for (final Map<Address, AuthorAt> m : byHeight.values()) {
      final AuthorAt st = m.get(author);
      if (st != null) {
        total += st.size();
      }
    }
    return total;
  }

  /**
   * The bytes charged for the proposed blocks of one author.
   *
   * @param author the author
   * @return the bytes
   */
  public synchronized long proposalBytesOf(final Address author) {
    return proposalBytesByAuthor.getOrDefault(author, 0L);
  }

  /**
   * The bytes charged for all proposed blocks held.
   *
   * @return the bytes
   */
  public synchronized long proposalBytes() {
    return proposalBytes;
  }

  /**
   * The bytes charged for the retained echo proofs.
   *
   * @return the bytes
   */
  public synchronized long retainedBytes() {
    return retainedBytes;
  }

  /**
   * The heights the collector holds entries or proposals for.
   *
   * @return the heights
   */
  public synchronized Set<Long> heights() {
    final Set<Long> out = new TreeSet<>(byHeight.keySet());
    out.addAll(proposals.keySet());
    return out;
  }

  /**
   * The counted voters at a height (any digest).
   *
   * @param height the height
   * @return the authors with at least one counted vote
   */
  public synchronized Set<Address> countedAuthors(final long height) {
    final Set<Address> out = new LinkedHashSet<>();
    for (final Map.Entry<Address, AuthorAt> e : byHeight.getOrDefault(height, Map.of()).entrySet()) {
      if (!e.getValue().votes.isEmpty()) {
        out.add(e.getKey());
      }
    }
    return out;
  }

  // ------------------------------------------------------------------------------------------
  // internals
  // ------------------------------------------------------------------------------------------

  private boolean inWindow(final long n) {
    return (n > decided && n <= decided + window) || live(n);
  }

  /** A LIVE height beyond the window: around the canonical head, above D + W. */
  private boolean live(final long n) {
    return liveHead != Long.MIN_VALUE
        && n > decided + window
        && n >= liveHead - LIVE_BELOW
        && n <= liveHead + LIVE_ABOVE;
  }

  /** Drop what is held for the heights strictly between {@code from} and {@code to}. */
  private void dropBetween(final long from, final long to) {
    byHeight.subMap(from, false, to, false).clear();
    final Map<Long, Map<Address, LinkedHashMap<Hash, Heard>>> gone =
        proposals.subMap(from, false, to, false);
    for (final Map<Address, LinkedHashMap<Hash, Heard>> m : gone.values()) {
      for (final Map.Entry<Address, LinkedHashMap<Hash, Heard>> e : m.entrySet()) {
        for (final Heard h : e.getValue().values()) {
          proposalBytesByAuthor.merge(e.getKey(), -h.bytes, Long::sum);
          proposalBytes -= h.bytes;
        }
      }
    }
    gone.clear();
    proposalBytesByAuthor.values().removeIf(v -> v <= 0L);
  }

  private AuthorAt authorAt(final long n, final Address author) {
    return byHeight.computeIfAbsent(n, k -> new LinkedHashMap<>()).computeIfAbsent(author, k -> new AuthorAt());
  }

  private List<Heard> heardAt(final long n) {
    final List<Heard> out = new ArrayList<>();
    for (final LinkedHashMap<Hash, Heard> m : proposals.getOrDefault(n, Map.of()).values()) {
      out.addAll(m.values());
    }
    return out;
  }

  /**
   * E04 (2026-11-04, AIP-22 10.6 entry 16): the carrying Proposal held for a block, if any (proofs and diagnostics).
   *
   * @param n the height
   * @param onchain the block's on-chain hash
   * @return the message, or empty when the block is held without one or not held
   */
  synchronized Optional<Proposal> heardMessage(final long n, final Hash onchain) {
    for (final LinkedHashMap<Hash, Heard> m : proposals.getOrDefault(n, Map.of()).values()) {
      final Heard h = m.get(onchain);
      if (h != null) {
        return h.message;
      }
    }
    return Optional.empty();
  }

  /**
   * E04: the places held at a height (distinct blocks), for the proofs.
   *
   * @param n the height
   * @return the count
   */
  synchronized int heardPlacesAt(final long n) {
    return heardCountAt(n);
  }

  private int heardCountAt(final long n) {
    int total = 0;
    for (final LinkedHashMap<Hash, Heard> m : proposals.getOrDefault(n, Map.of()).values()) {
      total += m.size();
    }
    return total;
  }

  private int entriesAt(final long n) {
    int total = 0;
    for (final AuthorAt st : byHeight.getOrDefault(n, Map.of()).values()) {
      total += st.size();
    }
    return total;
  }

  private Set<Integer> roundsCountedAt(final long n) {
    final Set<Integer> rounds = new TreeSet<>();
    for (final AuthorAt st : byHeight.getOrDefault(n, Map.of()).values()) {
      for (final Vote v : st.votes.values()) {
        rounds.add(v.commit().getRoundIdentifier().getRoundNumber());
      }
    }
    return rounds;
  }

  private Hash onchainOf(final QbftBlock block) {
    return blockInterface.replaceRoundForCommitBlock(block, 0).getHash();
  }

  private static Hash parentOf(final QbftBlock block) {
    return block.getHeader().getParentHash();
  }

  private Optional<Collection<Address>> setOf(final QbftBlock block) {
    final Hash parent = parentOf(block);
    return parent == null ? Optional.empty() : sets.afterBlock(parent);
  }

  /**
   * The envelope class of a commit: the ONE class function of the client, {@link AereEnvelopeClass#of} (AERE stage E (b), package
   * E04, 2026-11-04, AIP-22 10.6 entry 9). Until this date this method held a second, identical copy of a commit-only predicate
   * (the envelope signer equal to the commit seal's signer). From H_fin the envelope does not decide the author, so a FOREIGN
   * message may still be an honest vote; it only has its own, separate quota. Below H_fin the class is now always SELF (the author
   * is the envelope's), where the old copy gave FOREIGN to a commit whose seal was another key's: written in AIP-22 10.6 entry 9.
   */
  private static int envelopeOf(final Commit commit, final Bytes signed) {
    return AereEnvelopeClass.of(commit, signed);
  }

  private void promote(final long n, final QbftBlock block) {
    final Optional<Collection<Address>> set = setOf(block);
    if (set.isPresent()) {
      promoteWithSet(n, block, set.get());
    }
  }

  /** Judge the waiting commits of height n against {@code block}, SELF-enveloped first. */
  private void promoteWithSet(final long n, final QbftBlock block, final Collection<Address> set) {
    final Map<Address, AuthorAt> atN = byHeight.get(n);
    if (atN == null) {
      return;
    }
    for (final Map.Entry<Address, AuthorAt> e : new ArrayList<>(atN.entrySet())) {
      final AuthorAt st = e.getValue();
      final List<Waiting> order = new ArrayList<>();
      for (final Waiting w : st.waiting.values()) {
        if (w.envelope == SELF) {
          order.add(w);
        }
      }
      for (final Waiting w : st.waiting.values()) {
        if (w.envelope != SELF) {
          order.add(w);
        }
      }
      for (final Waiting w : order) {
        if (st.waiting.containsKey(w.fingerprint)) {
          judge(n, e.getKey(), st, w, block, set);
        }
      }
    }
  }

  private void judgeAgainstHeard(final long n, final Address author, final AuthorAt st, final Waiting w) {
    for (final Heard h : heardAt(n)) {
      final Optional<Collection<Address>> set = setOf(h.block);
      if (set.isEmpty()) {
        continue;
      }
      if (judge(n, author, st, w, h.block, set.get()) != Outcome.MISMATCH) {
        return;
      }
    }
  }

  /**
   * Judge one waiting commit against one block, when the commit's digest is that block's digest at
   * the commit's round. A count takes the author's slot and makes every other waiting message of
   * that author on that digest redundant; a refusal of the message drops only this message (its
   * admitted place stays taken: the admission count never goes down); a refusal of the registry
   * state keeps it waiting for another generation.
   */
  private Outcome judge(
      final long n,
      final Address author,
      final AuthorAt st,
      final Waiting w,
      final QbftBlock block,
      final Collection<Address> set) {
    final Commit c = w.commit;
    if (block.getHeader().getNumber() != n) {
      return Outcome.MISMATCH;
    }
    final int r = c.getRoundIdentifier().getRoundNumber();
    final AereVoteCounts.Target target =
        AereVoteCounts.Target.atRound(blockInterface, block, n, r);
    if (!target.digest().equals(c.getDigest())) {
      return Outcome.MISMATCH;
    }
    final AereVoteCounts.Judgement j = verdict(w, author, target, set);
    if (j.counts()) {
      final AuthorAt slot = st;
      slot.votes.put(c.getDigest(), new Vote(c, onchainOf(block), w.fingerprint));
      st.waiting.values().removeIf(x -> x.commit.getDigest().equals(c.getDigest()));
      trimVotes(slot);
      return Outcome.COUNTED;
    }
    LOG.debug("AERE D-412 evidence: commit of {} at {} not counted: {}", author, n, j.refusal().orElse(""));
    if (!j.dependsOnRegistryState()) {
      st.waiting.remove(w.fingerprint);
      return Outcome.REFUSED;
    }
    w.refusedAt = verifierGeneration.getAsLong();
    return Outcome.KEPT_REFUSED;
  }

  /**
   * The shared predicate, memoized per (message, target, set membership of its author). A count and
   * a refusal of the message are remembered for good; a registry-dependent refusal only for the
   * verifier generation it was made in.
   */
  private AereVoteCounts.Judgement verdict(
      final Waiting w,
      final Address author,
      final AereVoteCounts.Target target,
      final Collection<Address> set) {
    final String key =
        w.fingerprint.toHexString()
            + "|"
            + target.commitDigest().toHexString()
            + "|"
            // 1(b): the round-bound message differs per round, so the memo key does too; "none" only at
            // a round outside 0..1024 (a refusal that depends on the message, the same forever)
            + target.pqSealMessage().map(Hash::toHexString).orElse("none")
            + "|"
            + set.contains(author);
    final long generation = verifierGeneration.getAsLong();
    final Memo known = memo.get(key);
    if (known != null
        && (!known.judgement.dependsOnRegistryState()
            || known.generation == generation)) {
      return known.judgement;
    }
    verifications++;
    final AereVoteCounts.Judgement j =
        AereVoteCounts.judge(w.commit.getSignedPayload(), set, target, enforcement);
    if (!j.counts()) {
      refused++;
    }
    memo.put(key, new Memo(j, generation));
    return j;
  }

  /** Keep the MAX_PER_AUTHOR highest rounds of counted votes (their rounds are verified). */
  private void trimVotes(final AuthorAt st) {
    while (st.votes.size() > MAX_PER_AUTHOR) {
      Hash lowest = null;
      int lowestRound = Integer.MAX_VALUE;
      for (final Map.Entry<Hash, Vote> e : st.votes.entrySet()) {
        final int r = e.getValue().commit().getRoundIdentifier().getRoundNumber();
        if (r < lowestRound) {
          lowestRound = r;
          lowest = e.getKey();
        }
      }
      st.votes.remove(lowest);
      dropped++;
    }
  }

  private void dropAtOrBelow(final long height) {
    byHeight.headMap(height, true).clear();
    final Map<Long, Map<Address, LinkedHashMap<Hash, Heard>>> gone = proposals.headMap(height, true);
    for (final Map<Address, LinkedHashMap<Hash, Heard>> m : gone.values()) {
      for (final Map.Entry<Address, LinkedHashMap<Hash, Heard>> e : m.entrySet()) {
        for (final Heard h : e.getValue().values()) {
          proposalBytesByAuthor.merge(e.getKey(), -h.bytes, Long::sum);
          proposalBytes -= h.bytes;
        }
      }
    }
    gone.clear();
    proposalBytesByAuthor.values().removeIf(v -> v <= 0L);
    for (final Long h : new ArrayList<>(retained.headMap(height - window).keySet())) {
      retained.remove(h);
      retainedBytes -= retainedBytesByHeight.getOrDefault(h, 0L);
      retainedBytesByHeight.remove(h);
    }
  }

  /** Retain a proof for the echo, stripping child proposals oldest first while over the byte cap. */
  private void retain(final long height, final Proof proof) {
    long bytes = 0;
    for (final Commit c : proof.commits()) {
      bytes += c.getSignedPayload().encode().size();
    }
    Proof kept = proof;
    if (proof.childProposal().isPresent()) {
      final long child = proof.childProposal().get().encode().size();
      if (bytes + child <= MAX_RETAINED_BYTES) {
        bytes += child;
      } else {
        kept = proof.withoutChildProposal();
      }
    }
    retained.put(height, kept);
    retainedBytesByHeight.put(height, bytes);
    retainedBytes += bytes;
    for (final Long h : new ArrayList<>(retained.keySet())) {
      if (retainedBytes <= MAX_RETAINED_BYTES) {
        break;
      }
      final Proof p = retained.get(h);
      if (p.childProposal().isPresent()) {
        final long child = p.childProposal().get().encode().size();
        retained.put(h, p.withoutChildProposal());
        retainedBytesByHeight.merge(h, -child, Long::sum);
        retainedBytes -= child;
      }
    }
  }

  private static int quorum(final int setSize) {
    return org.hyperledger.besu.consensus.common.bft.BftHelpers.calculateRequiredValidatorQuorum(
        setSize);
  }
}
