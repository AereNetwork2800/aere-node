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

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.connections.PeerConnection;

import java.util.EnumSet;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * AERE stage E (b), package E13 (written 2026-11-22; AIP-22 draft 33, 10.8 "A per-peer rate bound", "Charged to the author",
 * "Before H_e"): the bound on what one peer, and from H_e one author, may cost this node per interval. New code: until it, a peer
 * was bounded only by the event queue, the future buffers and the frame size, and nothing bounded its refused messages.
 *
 * <p>It counts every frame of a peer (refused, duplicate, accepted) and keeps, per CONNECTION and per interval:
 *
 * <ul>
 *   <li>the <b>garbage threshold</b>: the refusals at the gate that depend only on the bytes and on parameters fixed for the life
 *       of the process ({@link #garbage}), a seal that does not verify under the active key of its row ({@link #falseSeal}, a
 *       counter tied to the verifier generation), and, from H_e only, the repetitions of one byte string on one connection beyond a
 *       margin ({@link #copy}). Once over it, the peer's frames are dropped before any lookup, decoding or verification for the
 *       rest of the interval ({@link #arrive}); nothing else happens to the peer (no disconnection: a disconnection would be a
 *       lever to isolate a validator);
 *   <li>the <b>allowance of state refusals</b>, apart from the garbage threshold: the refusals this node's state decides before
 *       any verification ({@link #stateRefusal}); its only effect when exceeded is the same drop for the rest of the interval, so a
 *       peer that floods frames outside every window still costs a bounded decoding. It is consumed only by frames of height H_e
 *       or above, and only while this node itself judges (10.8: a PENDING registry, a node far behind: counted, charged to nobody);
 *   <li>the <b>echo allowance</b>: the rule-D echo re-sends, on request, what a peer already relayed; a repeated Commit or Proposal
 *       is counted in it first, at most {@code (|set| + 1) * |set|} frames per interval, never as a repetition;
 *   <li>the <b>state (peer, message)</b>: the exact bytes this connection already brought, so a first copy is told from a
 *       repetition. It lives per connection, is bounded, pruned with the windows of 10.8 step 1 ({@link #prune}) and deleted when the
 *       connection is gone: a peer that reconnects, with the same node key or a new one, is a new peer.
 * </ul>
 *
 * <p>From H_e only, per verified AUTHOR and per interval: each distinct admitted message is charged once, at its first admission,
 * however many peers bring it ({@link #admitted}; the charge rests on a record held per author, evicted only by the same author's
 * entries, never emptied whole nor at a disconnection); when an author's budget is consumed, frames that name its index are
 * dropped before verification ({@link #authorExhausted}), a drop-only filter that holds nothing under the claimed index. Only the
 * author can make a new message for its row from H_e (10.3), so nobody else can consume its budget.
 *
 * <p><b>Before H_e</b> the author's part and the repetitions are not charged at all (below H_e anyone makes admitted variants of
 * A's messages, which would mute A), the allowance of state refusals is not consumed, and a peer is charged only for the byte
 * refusals that EVERY client of the set makes at its gate: {@link #CHARGED_BELOW_HE}, a list derived from the conformance corpus
 * run through both gates and compared by a comparison tool of ours, never written by hand (a list
 * charged on the refusals of one client would let a peer with no key have one client cut the other).
 *
 * <p>Sizes (the arithmetic, chain 2800 on 2026-11-22: N = 10, f = 3, one block every ~0.56 s, interval 10 s = the echo interval;
 * every figure is a default a system property replaces, to be confirmed by the measurement of 10.12 (2)):
 *
 * <ul>
 *   <li>an honest author emits at most a Proposal, a Prepare and a Commit per height at round 0, about 4 messages a second, 40
 *       per interval; its budget is {@link #AUTHOR_BUDGET} = 1,024 distinct admitted messages per interval (a node that returns W =
 *       256 heights behind receives about 2 x 256 = 512 of each author at once);
 *   <li>an honest peer relays the messages of N authors, about 30 frames per height, 540 per interval. One height behind this
 *       node, all of them are state refusals here. So is what it relays for f Byzantine authors: the peer applies the same author
 *       budget, so it relays at most 1,024 of each per interval of ITS clock, 2 x 1,024 in one interval of this node when the two
 *       clocks' intervals do not line up, and a frame it brings under a budget consumed here is a state refusal of that peer too
 *       (a Byzantine author that sends other streams to every node): the allowance of state refusals is {@link #STATE_ALLOWANCE} =
 *       8,192 > 2 x 540 + 2 x f x 1,024 = 7,224. A set with f > 3 needs a larger allowance (or a smaller budget): the figure is
 *       written for the set of 2026-11-22 and is read again whenever the set grows;
 *   <li>an honest peer sends no garbage and, from H_e, repeats nothing on one connection but the echo (10.8): the garbage threshold
 *       is {@link #GARBAGE_PER_INTERVAL} = 64 and the margin of repetitions {@link #REPEATS_MARGIN} = 64, so a peer with false seals
 *       costs at most 64 Falcon-512 verifications per interval, 6.4 a second;
 *   <li>per interval the verifications of this node are bounded by N x 1,024 (admitted) + peers x 64 (false seals).
 * </ul>
 *
 * <p>With {@code aere.pq.peerBound.enforce=false} it counts and drops nothing (the brake, and the way to measure the honest rates on
 * a live network before it is armed). Not a consensus rule: a local policy, with no activation height of its own.
 */
public final class AerePeerBound {

  /** The interval of every counter, in milliseconds (the echo interval of rule D). */
  public static final long INTERVAL_MILLIS = 10_000L;

  /** The garbage threshold of a peer per interval. */
  public static final int GARBAGE_PER_INTERVAL = 64;

  /** The repetitions of one connection tolerated per interval before they are charged (from H_e). */
  public static final int REPEATS_MARGIN = 64;

  /** The allowance of state refusals of a peer per interval (from H_e). */
  public static final int STATE_ALLOWANCE = 8_192;

  /** The distinct admitted messages of one author per interval (from H_e). */
  public static final int AUTHOR_BUDGET = 1_024;

  /** The connections that hold a state at most. */
  public static final int MAX_PEERS = 1_024;

  /** The exact byte strings remembered per connection at most (the state (peer, message)). */
  public static final int PER_PEER_MESSAGES = 16_384;

  /** The charged messages remembered per author at most (the record of the author's charge). */
  public static final int CHARGED_PER_AUTHOR = AereAdmittedRecord.PER_AUTHOR_LIMIT;

  /**
   * The byte refusals charged to a peer below H_e: those every client of the set makes at its gate (10.8 "Before H_e"). DERIVED
   * from the conformance corpus run through both gates (a comparison tool of ours compares this list
   * with the derivation, in both directions); empty until that derivation names a reason, so below H_e the bound counts and charges
   * nothing it cannot prove common.
   */
  public static final Set<AereRelayGate.Reason> CHARGED_BELOW_HE = Set.copyOf(EnumSet.noneOf(AereRelayGate.Reason.class));

  /** A connection that is not a {@link PeerConnection} and can say it is gone (the proofs). */
  public interface Liveness {
    /**
     * Whether the connection is closed.
     *
     * @return true once it is gone
     */
    boolean aereGone();
  }

  /** A frame that knows the connection it came on (the adaptor of the p2p message implements it). */
  public interface Framed {
    /**
     * The connection of the frame: its identity is the peer of this bound.
     *
     * @return the connection, or null when the frame came on none
     */
    Object aereConnection();
  }

  /**
   * The sizes of the bound.
   *
   * @param intervalMillis the interval of every counter, in milliseconds
   * @param garbage the garbage threshold of a peer per interval
   * @param repeatsMargin the repetitions of one connection tolerated per interval before they are charged
   * @param stateAllowance the allowance of state refusals of a peer per interval
   * @param authorBudget the distinct admitted messages of one author per interval
   * @param maxPeers the connections that hold a state at most
   * @param perPeerMessages the exact byte strings remembered per connection at most
   * @param chargedPerAuthor the charged messages remembered per author at most
   * @param enforce false to count only and drop nothing
   */
  public record Limits(
      long intervalMillis,
      int garbage,
      int repeatsMargin,
      int stateAllowance,
      int authorBudget,
      int maxPeers,
      int perPeerMessages,
      int chargedPerAuthor,
      boolean enforce) {

    /** The property prefix of every size. */
    public static final String PROPERTY = "aere.pq.peerBound.";

    /**
     * The defaults of this class.
     *
     * @return the limits
     */
    public static Limits defaults() {
      return new Limits(
          INTERVAL_MILLIS,
          GARBAGE_PER_INTERVAL,
          REPEATS_MARGIN,
          STATE_ALLOWANCE,
          AUTHOR_BUDGET,
          MAX_PEERS,
          PER_PEER_MESSAGES,
          CHARGED_PER_AUTHOR,
          true);
    }

    /**
     * The limits of this process: the defaults, each replaced by its system property when set ({@code aere.pq.peerBound.garbage},
     * {@code .repeatsMargin}, {@code .stateAllowance}, {@code .authorBudget}, {@code .enforce}). Read once, at startup; a value
     * that is not a positive number refuses the start ({@code AERE-PQC-E13-01}) rather than arming a bound of another size.
     *
     * @return the limits
     */
    public static Limits fromSystem() {
      final Limits d = defaults();
      final String enforce = System.getProperty(PROPERTY + "enforce");
      if (enforce != null && !enforce.equals("true") && !enforce.equals("false")) {
        throw new IllegalStateException("AERE-PQC-E13-01: " + PROPERTY + "enforce=" + enforce + " is neither true nor false");
      }
      return new Limits(
          d.intervalMillis(),
          positive("garbage", d.garbage()),
          positive("repeatsMargin", d.repeatsMargin()),
          positive("stateAllowance", d.stateAllowance()),
          positive("authorBudget", d.authorBudget()),
          d.maxPeers(),
          d.perPeerMessages(),
          d.chargedPerAuthor(),
          enforce == null || enforce.equals("true"));
    }

    private static int positive(final String name, final int otherwise) {
      final String raw = System.getProperty(PROPERTY + name);
      if (raw == null) {
        return otherwise;
      }
      final int value;
      try {
        value = Integer.parseInt(raw.trim());
      } catch (final NumberFormatException e) {
        throw new IllegalStateException("AERE-PQC-E13-01: " + PROPERTY + name + "=" + raw + " is not a number", e);
      }
      if (value < 1) {
        throw new IllegalStateException("AERE-PQC-E13-01: " + PROPERTY + name + "=" + raw + " is not a positive number");
      }
      return value;
    }
  }

  /** What the bound does with an arriving frame. */
  public enum Arrival {
    /** Judged as every frame is. */
    PASS,
    /** Dropped before any lookup: the peer is over its garbage threshold for this interval. */
    DROP_GARBAGE,
    /** Dropped before any lookup: the peer is over its allowance of state refusals for this interval. */
    DROP_STATE
  }

  /** What a copy of the exact bytes of an admitted message is, on the connection that brought it. */
  public enum Copy {
    /** The first copy on this connection: charged to nobody. */
    FIRST,
    /** A repetition counted in the echo allowance: charged to nobody. */
    ECHO,
    /** A repetition within the margin. */
    REPEAT,
    /** A repetition beyond the margin: charged to the peer, in its garbage threshold, as "duplicate". */
    CHARGED
  }

  private static final class OfPeer {
    private long epoch = Long.MIN_VALUE;
    private long lastSeen;
    private long frames;
    private long garbage;
    private long sealFails;
    private long repeats;
    private long repeatsCharged;
    private long echo;
    private long state;
    private long dropped;
    // the state (peer, message): exact bytes -> height, in arrival order (eviction of this connection's oldest)
    private final LinkedHashMap<Hash, Long> seen = new LinkedHashMap<>();

    private long charged() {
      return garbage + sealFails + repeatsCharged;
    }
  }

  private static final class OfAuthor {
    private long epoch = Long.MIN_VALUE;
    private long spent;
    // the record of the charge: exact bytes -> height, in arrival order (eviction of this author's oldest)
    private final LinkedHashMap<Hash, Long> charged = new LinkedHashMap<>();
  }

  private final Limits limits;
  // keyed on the IDENTITY of the connection: a reconnection of the same node key is another connection, so another peer
  private final IdentityHashMap<Object, OfPeer> peers = new IdentityHashMap<>();
  private final Map<Address, OfAuthor> authors = new HashMap<>();
  private final long[] garbageByReason = new long[AereRelayGate.Reason.values().length];
  private final long[] stateByReason = new long[AereRelayGate.Reason.values().length];
  private long generation = Long.MIN_VALUE;
  private long transitionEpoch = Long.MIN_VALUE;
  private long frames;
  private long droppedGarbage;
  private long droppedState;
  private long droppedAuthor;
  private long sealFailsCharged;
  private long sealFailsInTransition;
  private long chargedToNobody;
  private long repeatsCharged;
  private long echoes;
  private long authorCharges;
  private long peakFrames;
  private long peakState;
  private long peakGarbage;
  private long peakAuthor;
  private long gone;

  /** A bound with the limits of this process ({@link Limits#fromSystem}). */
  public AerePeerBound() {
    this(Limits.fromSystem());
  }

  /**
   * A bound with given limits.
   *
   * @param limits the sizes
   */
  public AerePeerBound(final Limits limits) {
    this.limits = limits;
  }

  /**
   * The limits of this bound.
   *
   * @return the sizes
   */
  public Limits limits() {
    return limits;
  }

  /**
   * Counts an arriving frame, before any lookup, and says whether its peer is over a limit of this interval. Also the place the
   * verifier generation is observed: a change resets every peer's counter of seal refusals and opens a transition of two
   * intervals, in which a seal that does not verify goes to the allowance of state refusals (10.8).
   *
   * @param connection the connection of the frame (null: a frame of no peer, never bounded)
   * @param now the time in milliseconds
   * @param verifierGeneration the verifier generation of now (it also carries the key epoch of the height in progress)
   * @return what to do with the frame
   */
  public synchronized Arrival arrive(final Object connection, final long now, final long verifierGeneration) {
    observeGeneration(verifierGeneration, now);
    if (connection == null) {
      return Arrival.PASS;
    }
    final OfPeer p = peer(connection, now);
    frames++;
    p.frames++;
    peakFrames = Math.max(peakFrames, p.frames);
    if (!limits.enforce()) {
      return Arrival.PASS;
    }
    if (p.charged() > limits.garbage()) {
      p.dropped++;
      droppedGarbage++;
      return Arrival.DROP_GARBAGE;
    }
    if (p.state > limits.stateAllowance()) {
      p.dropped++;
      droppedState++;
      return Arrival.DROP_STATE;
    }
    return Arrival.PASS;
  }

  /**
   * A refusal at the gate that depends only on the bytes and on parameters fixed for the life of the process: charged to the peer
   * that sent the frame, in its garbage threshold. Below H_e only a reason of {@link #CHARGED_BELOW_HE} is charged.
   *
   * @param connection the connection of the frame
   * @param reason the named reason
   * @param fromHe whether the frame is of height H_e or above
   * @param now the time in milliseconds
   * @return true when the peer was charged
   */
  public synchronized boolean garbage(
      final Object connection, final AereRelayGate.Reason reason, final boolean fromHe, final long now) {
    if (connection == null || (!fromHe && !CHARGED_BELOW_HE.contains(reason))) {
      chargedToNobody++;
      return false;
    }
    final OfPeer p = peer(connection, now);
    p.garbage++;
    garbageByReason[reason.ordinal()]++;
    peakGarbage = Math.max(peakGarbage, p.charged());
    return true;
  }

  /**
   * A seal that does not verify under the key this node holds active for its row (from H_e): charged to the peer, in its garbage
   * threshold, under a counter tied to the verifier generation. While the registry is PENDING nothing is verified and nothing is
   * charged; in a generation in transition (a change in this interval or the last) the failure goes to the allowance of state
   * refusals, so honest messages sealed for the other generation do not cut their relayers.
   *
   * @param connection the connection of the frame
   * @param registryPending whether the registry of this node is PENDING (D-358)
   * @param now the time in milliseconds
   */
  public synchronized void falseSeal(final Object connection, final boolean registryPending, final long now) {
    if (connection == null || registryPending) {
      chargedToNobody++;
      return;
    }
    final OfPeer p = peer(connection, now);
    if (inTransition(now)) {
      sealFailsInTransition++;
      p.state++;
      stateByReason[AereRelayGate.Reason.SEAL.ordinal()]++;
      peakState = Math.max(peakState, p.state);
      return;
    }
    p.sealFails++;
    sealFailsCharged++;
    garbageByReason[AereRelayGate.Reason.SEAL.ordinal()]++;
    peakGarbage = Math.max(peakGarbage, p.charged());
  }

  /**
   * A refusal this node's state decides before any verification (outside the windows or the head, not in the admission set, no
   * active key for the epoch, a nested list longer than the bound N, an author whose budget is consumed, a copy of a frame refused
   * in the same state): counted under its name in the peer's allowance of state refusals, never in its garbage threshold. Below
   * H_e, and while this node itself judges nothing, it is counted and charged to nobody.
   *
   * @param connection the connection of the frame
   * @param reason the named reason
   * @param fromHe whether the frame is of height H_e or above
   * @param nodeJudges false while this node judges nothing (a PENDING registry, a node far behind)
   * @param now the time in milliseconds
   * @return true when the peer's allowance was consumed
   */
  public synchronized boolean stateRefusal(
      final Object connection,
      final AereRelayGate.Reason reason,
      final boolean fromHe,
      final boolean nodeJudges,
      final long now) {
    stateByReason[reason.ordinal()]++;
    // 10.8: while the node itself judges nothing (a PENDING registry, a verifier generation in transition, a node far behind)
    // these refusals are counted and charged to nobody; they cost no verification (a seal that fails in a transition does, and is
    // counted in the allowance by falseSeal)
    if (connection == null || !fromHe || !nodeJudges || inTransition(now)) {
      chargedToNobody++;
      return false;
    }
    final OfPeer p = peer(connection, now);
    p.state++;
    peakState = Math.max(peakState, p.state);
    return true;
  }

  /**
   * A copy of the exact bytes of an admitted message arrived on a connection (the lookup at arrival hit). The first copy on a
   * connection is charged to nobody; from H_e a repetition on the same connection is counted in the echo allowance when it may be
   * the rule-D echo (a Commit or a Proposal), else in the margin of repetitions, and beyond the margin it is charged to the peer.
   * Below H_e no repetition is charged and no state is kept.
   *
   * @param connection the connection of the frame
   * @param bytes the hash of the frame's exact bytes
   * @param height the height of the admitted message
   * @param fromHe whether that height is H_e or above
   * @param echoCandidate whether the frame may be the rule-D echo (a Commit or a Proposal)
   * @param echoAllowance the echo frames admitted per interval ((|set| + 1) x |set|)
   * @param now the time in milliseconds
   * @return what the copy is
   */
  public synchronized Copy copy(
      final Object connection,
      final Hash bytes,
      final long height,
      final boolean fromHe,
      final boolean echoCandidate,
      final int echoAllowance,
      final long now) {
    if (connection == null || !fromHe) {
      return Copy.FIRST;
    }
    final OfPeer p = peer(connection, now);
    if (!p.seen.containsKey(bytes)) {
      remember(p, bytes, height);
      return Copy.FIRST;
    }
    if (echoCandidate && p.echo < echoAllowance) {
      p.echo++;
      echoes++;
      return Copy.ECHO;
    }
    p.repeats++;
    if (p.repeats <= limits.repeatsMargin()) {
      return Copy.REPEAT;
    }
    p.repeatsCharged++;
    repeatsCharged++;
    garbageByReason[AereRelayGate.Reason.DUPLICATE.ordinal()]++;
    peakGarbage = Math.max(peakGarbage, p.charged());
    return Copy.CHARGED;
  }

  /**
   * A message that met 10.3 (its seals checkable at arrival verified) was handed to its consumers, or refused by a quota of one of
   * them, or failed at validation: an admitted message. Its bytes become a first copy of the connection that brought it, and from
   * H_e its author is charged once, at its first admission, however many peers bring it and whatever the suppression of copies
   * remembers: the charge rests on this record, per author, which a disconnection never empties.
   *
   * @param connection the connection of the frame (null at a replay: the copy was counted at arrival)
   * @param bytes the hash of the frame's exact bytes
   * @param height its height
   * @param author its verified author
   * @param fromHe whether that height is H_e or above
   * @param now the time in milliseconds
   * @return true when the author was charged now
   */
  public synchronized boolean admitted(
      final Object connection,
      final Hash bytes,
      final long height,
      final Address author,
      final boolean fromHe,
      final long now) {
    if (!fromHe) {
      return false;
    }
    if (connection != null) {
      final OfPeer p = peer(connection, now);
      if (!p.seen.containsKey(bytes)) {
        remember(p, bytes, height);
      }
    }
    final OfAuthor a = authors.computeIfAbsent(author, k -> new OfAuthor());
    if (a.charged.containsKey(bytes)) {
      return false;
    }
    a.charged.put(bytes, height);
    if (a.charged.size() > limits.chargedPerAuthor()) {
      // only this author's oldest entry leaves; its new messages are still charged to it
      final Iterator<Hash> eldest = a.charged.keySet().iterator();
      eldest.next();
      eldest.remove();
    }
    roll(a, now);
    a.spent++;
    authorCharges++;
    peakAuthor = Math.max(peakAuthor, a.spent);
    return true;
  }

  /**
   * Whether the budget of an author is consumed for this interval (from H_e): frames that name its index are then dropped before
   * verification. The budget is counted only on its verified messages, so a frame that merely names it consumes nothing.
   *
   * @param author the row's id the frame names (not verified yet)
   * @param now the time in milliseconds
   * @return true when such a frame is dropped
   */
  public synchronized boolean authorExhausted(final Address author, final long now) {
    final OfAuthor a = authors.get(author);
    if (a == null || !limits.enforce()) {
      return false;
    }
    roll(a, now);
    if (a.spent < limits.authorBudget()) {
      return false;
    }
    droppedAuthor++;
    return true;
  }

  /**
   * Drops what left every window of 10.8 step 1: the states (peer, message) and the charge records of heights below {@code
   * minHeight}. The connections that are gone leave too.
   *
   * @param minHeight the lowest height still in a window
   */
  public synchronized void prune(final long minHeight) {
    sweep();
    for (final OfPeer p : peers.values()) {
      p.seen.values().removeIf(h -> h < minHeight);
    }
    final Iterator<Map.Entry<Address, OfAuthor>> it = authors.entrySet().iterator();
    while (it.hasNext()) {
      final OfAuthor a = it.next().getValue();
      a.charged.values().removeIf(h -> h < minHeight);
      if (a.charged.isEmpty() && a.spent == 0) {
        it.remove();
      }
    }
  }

  private void observeGeneration(final long verifierGeneration, final long now) {
    if (verifierGeneration == generation) {
      return;
    }
    final boolean first = generation == Long.MIN_VALUE;
    generation = verifierGeneration;
    if (first) {
      return;
    }
    transitionEpoch = now / limits.intervalMillis();
    for (final OfPeer p : peers.values()) {
      p.sealFails = 0;
    }
  }

  private boolean inTransition(final long now) {
    return transitionEpoch != Long.MIN_VALUE && now / limits.intervalMillis() - transitionEpoch <= 1;
  }

  private OfPeer peer(final Object connection, final long now) {
    OfPeer p = peers.get(connection);
    if (p == null) {
      sweep();
      if (peers.size() >= limits.maxPeers()) {
        evictIdlest();
      }
      p = new OfPeer();
      peers.put(connection, p);
    }
    final long epoch = now / limits.intervalMillis();
    if (p.epoch != epoch) {
      p.epoch = epoch;
      p.frames = 0;
      p.garbage = 0;
      p.sealFails = 0;
      p.repeats = 0;
      p.repeatsCharged = 0;
      p.echo = 0;
      p.state = 0;
      p.dropped = 0;
    }
    p.lastSeen = now;
    return p;
  }

  private void roll(final OfAuthor a, final long now) {
    final long epoch = now / limits.intervalMillis();
    if (a.epoch != epoch) {
      a.epoch = epoch;
      a.spent = 0;
    }
  }

  private void remember(final OfPeer p, final Hash bytes, final long height) {
    p.seen.put(bytes, height);
    if (p.seen.size() > limits.perPeerMessages()) {
      final Iterator<Hash> eldest = p.seen.keySet().iterator();
      eldest.next();
      eldest.remove();
    }
  }

  /** The state of a connection ends with the connection (10.8): kept, it would grow with the node keys seen, which cost nothing. */
  private void sweep() {
    final Iterator<Object> it = peers.keySet().iterator();
    while (it.hasNext()) {
      if (isGone(it.next())) {
        it.remove();
        gone++;
      }
    }
  }

  private void evictIdlest() {
    Object idlest = null;
    long least = Long.MAX_VALUE;
    for (final Map.Entry<Object, OfPeer> e : peers.entrySet()) {
      if (e.getValue().lastSeen < least) {
        least = e.getValue().lastSeen;
        idlest = e.getKey();
      }
    }
    if (idlest != null) {
      peers.remove(idlest);
    }
  }

  private static boolean isGone(final Object connection) {
    if (connection instanceof PeerConnection pc) {
      return pc.isDisconnected();
    }
    return connection instanceof Liveness l && l.aereGone();
  }

  /**
   * The connections that hold a state.
   *
   * @return the count
   */
  public synchronized int peersHeld() {
    return peers.size();
  }

  /**
   * The states (peer, message) held in all.
   *
   * @return the count
   */
  public synchronized long statesHeld() {
    long n = 0;
    for (final OfPeer p : peers.values()) {
      n += p.seen.size();
    }
    return n;
  }

  /**
   * The frames of a connection in the interval of its last frame.
   *
   * @param connection the connection
   * @return the count
   */
  public synchronized long framesOf(final Object connection) {
    final OfPeer p = peers.get(connection);
    return p == null ? 0 : p.frames;
  }

  /**
   * What a connection is charged in its garbage threshold in the interval of its last frame.
   *
   * @param connection the connection
   * @return the count
   */
  public synchronized long chargedOf(final Object connection) {
    final OfPeer p = peers.get(connection);
    return p == null ? 0 : p.charged();
  }

  /**
   * The state refusals of a connection in the interval of its last frame.
   *
   * @param connection the connection
   * @return the count
   */
  public synchronized long stateOf(final Object connection) {
    final OfPeer p = peers.get(connection);
    return p == null ? 0 : p.state;
  }

  /**
   * The frames of a connection dropped before any lookup in the interval of its last frame.
   *
   * @param connection the connection
   * @return the count
   */
  public synchronized long droppedOf(final Object connection) {
    final OfPeer p = peers.get(connection);
    return p == null ? 0 : p.dropped;
  }

  /**
   * The distinct admitted messages charged to an author in the interval of its last charge.
   *
   * @param author the author
   * @return the count
   */
  public synchronized long spentBy(final Address author) {
    final OfAuthor a = authors.get(author);
    return a == null ? 0 : a.spent;
  }

  /**
   * The charge records held for an author.
   *
   * @param author the author
   * @return the count
   */
  public synchronized int chargedHeldBy(final Address author) {
    final OfAuthor a = authors.get(author);
    return a == null ? 0 : a.charged.size();
  }

  /**
   * The charges made to authors since the start.
   *
   * @return the count
   */
  public synchronized long authorCharges() {
    return authorCharges;
  }

  /**
   * The frames dropped before any lookup since the start, by the garbage threshold.
   *
   * @return the count
   */
  public synchronized long droppedGarbage() {
    return droppedGarbage;
  }

  /**
   * The frames dropped before any lookup since the start, by the allowance of state refusals.
   *
   * @return the count
   */
  public synchronized long droppedState() {
    return droppedState;
  }

  /**
   * The frames dropped before verification since the start, under an author whose budget was consumed.
   *
   * @return the count
   */
  public synchronized long droppedAuthor() {
    return droppedAuthor;
  }

  /**
   * The repetitions charged to peers since the start.
   *
   * @return the count
   */
  public synchronized long repeatsCharged() {
    return repeatsCharged;
  }

  /**
   * The repetitions counted in the echo allowance since the start.
   *
   * @return the count
   */
  public synchronized long echoes() {
    return echoes;
  }

  /**
   * The seal refusals charged to peers since the start (outside a transition).
   *
   * @return the count
   */
  public synchronized long sealFailsCharged() {
    return sealFailsCharged;
  }

  /**
   * The seal refusals of a generation in transition, counted in the allowance of state refusals, since the start.
   *
   * @return the count
   */
  public synchronized long sealFailsInTransition() {
    return sealFailsInTransition;
  }

  /**
   * The refusals counted and charged to nobody since the start.
   *
   * @return the count
   */
  public synchronized long chargedToNobody() {
    return chargedToNobody;
  }

  /**
   * The connections whose state was deleted because they were gone, since the start.
   *
   * @return the count
   */
  public synchronized long connectionsGone() {
    return gone;
  }

  /**
   * The garbage charged under one named reason since the start.
   *
   * @param reason the reason
   * @return the count
   */
  public synchronized long garbageUnder(final AereRelayGate.Reason reason) {
    return garbageByReason[reason.ordinal()];
  }

  /**
   * The state refusals counted under one named reason since the start (charged or not).
   *
   * @param reason the reason
   * @return the count
   */
  public synchronized long stateUnder(final AereRelayGate.Reason reason) {
    return stateByReason[reason.ordinal()];
  }

  /**
   * What the bound did since the start: the frames it dropped and the charges it made to peers. The caller logs a line only when
   * this moved (never one line per message).
   *
   * @return the count
   */
  public synchronized long activity() {
    return droppedGarbage + droppedState + droppedAuthor + sealFailsCharged + sealFailsInTransition + repeatsCharged;
  }

  /**
   * One line for the log (once per interval of the caller, only when a counter moved): the totals since the start and the peaks
   * of one peer and one author in one interval, which are what the sizes above are compared with on a live network.
   *
   * @return the line
   */
  public synchronized String summary() {
    return "frames "
        + frames
        + ", peers "
        + peers.size()
        + " (gone "
        + gone
        + "), states (peer, message) "
        + statesHeldUnlocked()
        + ", dropped: garbage "
        + droppedGarbage
        + " state "
        + droppedState
        + " author "
        + droppedAuthor
        + ", charged: seals "
        + sealFailsCharged
        + " (in transition "
        + sealFailsInTransition
        + ") repeats "
        + repeatsCharged
        + ", echoes "
        + echoes
        + ", author charges "
        + authorCharges
        + ", to nobody "
        + chargedToNobody
        + ", peaks per interval: frames/peer "
        + peakFrames
        + " state/peer "
        + peakState
        + " garbage/peer "
        + peakGarbage
        + " admitted/author "
        + peakAuthor
        + (limits.enforce() ? "" : " [NOT ENFORCED]");
  }

  private long statesHeldUnlocked() {
    long n = 0;
    for (final OfPeer p : peers.values()) {
      n += p.seen.size();
    }
    return n;
  }
}
