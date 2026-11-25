/*
 * Copyright contributors to the Aere Network.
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

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.statemachine.FutureMessageBuffer;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import java.util.function.Supplier;

import org.apache.tuweni.bytes.Bytes;

/**
 * AERE stage E (b), package E04 (2026-11-04; AIP-22 10.6 entry 9 and the note dated 2026-11-02): the future-message buffer of the
 * QBFT controller, in place of upstream's {@link FutureMessageBuffer} (which is generic and stays as it is for IBFT; this class is
 * bound only for QBFT, in {@code QbftBesuControllerBuilder}).
 *
 * <p>Upstream's buffer has one bound, the total, filled with no membership check, and evicts the farthest height (or the OLDEST
 * message when one height is held), so any peer could evict the honest messages for head + 1: A's message at head + 1 followed by
 * 1,000 of B's at the same height left the buffer without A's. The rule here, the one of the Nethermind-derived {@code
 * BufferMessage} (D-444, D-454, E05), for all four types and with a local policy that needs no activation height:
 *
 * <ol>
 *   <li>the height must be within {@code maxDistance} above the chain height (upstream's window);
 *   <li>the author must be in the set given by the controller (the validators of the height in progress), checked BEFORE any place
 *       is taken: a non-member never takes a member's place or pool; from the repair of R1-3 (2026-11-04) it waits in the outsiders
 *       place, bounded on its own, and is judged at the replay with the set of its height;
 *   <li>a SELF Proposal or RoundChange whose envelope-signed part equals that of a message of the same author already held is a
 *       VARIANT (its other bytes, which no signature covers, differ): it goes to a place of its own (AIP-22 10.6 entry 13 (d)), at
 *       most {@link #VARIANTS_PER_PAYLOAD} per signed part, with its own bounds per author and in total, never to the author's
 *       places or the SELF pool, and is replayed after the held messages, in arrival order;
 *   <li>at most {@link #PER_AUTHOR} messages and {@link #BYTES_PER_AUTHOR} bytes per (author, envelope class), the class from the
 *       ONE function {@link AereEnvelopeClass#of};
 *   <li>the totals per pool (one pool per class): SELF the configured limit and {@link #BYTES_TOTAL}, FOREIGN half of each; when a
 *       pool is full the farthest height of THAT pool goes, and a new message at or above the farthest height held is refused.
 * </ol>
 *
 * <p>The note dated 2026-11-02 (finding F1 of the TLA+ model QBFTStageE.tla, traces cs-s-aq-impartit and cs-s-aq-bazin): while
 * the window crosses H_e, the messages of heights {@code >= H_e} wait in lists of their OWN, with their own places, pools, totals and
 * variants place, the same rule applied to each side (a message is accounted by the rule of its own height, OneRulePerHeight).
 * Below H_e the class closes nothing against an adversary who forges ECDSA, so with shared lists a forged message of H_e - 1 in A's
 * name took A's place and A's honest Commit of H_e was refused, or filled the pool so the farthest-height rule evicted the honest
 * Commits of H_e. With H_e unset every height is below it and the second side stays empty. From H_e the class is not computed
 * ({@link AereEnvelopeClass#computedAt}): such a message is SELF of its verified author.
 *
 * <p>R1-3 (review of 2026-11-04): the set the controller gives is the set of the height IN PROGRESS, and the set of a future height
 * is not known yet (a validator voted in at h is a member from h + 1). Until this repair a non-member was refused at arrival, so a
 * node still at h refused the honest messages of the member voted in for h + 1 (the moment of D-450). A message of an author outside
 * that set now waits in a place of its OWN ({@link #OUTSIDERS_PER_AUTHOR} per author, {@link #OUTSIDERS_TOTAL} and {@link
 * #OUTSIDER_BYTES_TOTAL} per side, refused when full, never taking a member's place or pool), its class not computed; membership is
 * judged at the replay, by the controller, with the set of the message's own height.
 *
 * <p>D-606 (verification of the E04 repairs, 2026-11-05): the outsiders place took anyone outside the set, and an ECDSA signature
 * with any key is enough to be an outsider, so 64 frames of authors with no validator key (H2c: random keys) filled it and the
 * honest Commit of the member voted in for the next height was refused at arrival (H2a), which upstream's buffer did not do. Two
 * changes, both local and bounded: (1) the JOINERS place: an author outside the set of the height in progress that the controller
 * names as joining (a member of the set after a block of that height it knows, a validated proposal: {@link #offer(BftMessage,
 * QbftMessage, Collection, Supplier)}) waits there, never in the outsiders place, {@link #JOINERS_PER_AUTHOR} per author and {@link
 * #JOINERS_TOTAL} and {@link #JOINER_BYTES_TOTAL} per side; a set after a block is the vote tally's, so no author without the votes
 * of the set can be named by it, whoever proposed the block; (2) both places keep the NEAREST heights: when a bound is reached, a
 * message below the farthest height held takes the place of that height (per author, then in total), as the pools do, so a flood
 * at N + 9 no longer refuses a message of N + 1. What stays possible is written in the proof (AereD606Test): with no block of the
 * height in progress known, a flood of random keys AT N + 1 still refuses an outsider of N + 1.
 *
 * <p>What the bounds bound (R2-3, review of 2026-11-04): the byte limits count the PAYLOAD bytes of the frames, not the heap. A
 * frame larger than half a G1 region is a humongous object and occupies whole regions, so the heap held can reach about twice the
 * count: measured by the reviewer on 2026-11-04 (JVM -Xmx1536m, 1 MiB regions), this buffer full on both sides of H_e counted 222.0
 * MiB and held 444.0 MiB after GC (SELF 174, FOREIGN 32, variants 64 MiB held), and the rule-D raw store full counted 130.2 MiB and
 * held 164.7 MiB. The region size of the validators (deduced 2 MiB from -Xmx4g) was not read on the fleet: NEMASURAT. Payload
 * bounds per side: the SELF and FOREIGN totals (64 + 32 MiB), the variants place (32 MiB) and the outsiders place (16 MiB), on each
 * side of H_e while the window crosses it; upstream's buffer had no byte bound at all (1,000 messages of any size).
 */
public final class AereFutureMessageBuffer extends FutureMessageBuffer<QbftMessage> {

  /** Messages per (author, envelope class): one author cannot fill the buffer and evict what the others sent. */
  public static final int PER_AUTHOR = 64;

  /** Bytes per (author, envelope class); a single message of the transport's size still fits. */
  public static final long BYTES_PER_AUTHOR = 16L * 1024 * 1024;

  /** Bytes in the SELF pool; FOREIGN gets half. */
  public static final long BYTES_TOTAL = 64L * 1024 * 1024;

  /** Variants of one envelope-signed payload (MAX_VARIANTS of AIP-22 10.6 entry 13 (d)). */
  public static final int VARIANTS_PER_PAYLOAD = 2;

  /** Variants per author, all its payloads together. */
  public static final int VARIANTS_PER_AUTHOR = 8;

  /** Bytes of variants per author. */
  public static final long VARIANT_BYTES_PER_AUTHOR = 8L * 1024 * 1024;

  /** Variants in total (f x 8 = 24 at N = 10 cannot exhaust it). */
  public static final int VARIANTS_TOTAL = 128;

  /** Bytes of variants in total. */
  public static final long VARIANT_BYTES_TOTAL = 32L * 1024 * 1024;

  /** R1-3: messages of authors outside the set of the height in progress, per author, all heights of a side. */
  public static final int OUTSIDERS_PER_AUTHOR = 16;

  /** R1-3: bytes of one outsider author, one side (a single message of the transport's size still fits). */
  public static final long OUTSIDER_BYTES_PER_AUTHOR = 16L * 1024 * 1024;

  /** R1-3: messages of outsiders in total, one side. */
  public static final int OUTSIDERS_TOTAL = 64;

  /** R1-3: bytes of outsiders in total, one side. */
  public static final long OUTSIDER_BYTES_TOTAL = 16L * 1024 * 1024;

  /** D-606: messages of one joining author (a member of the set after a known block of the height in progress), one side. */
  public static final int JOINERS_PER_AUTHOR = 16;

  /** D-606: bytes of one joining author, one side (a single message of the transport's size still fits). */
  public static final long JOINER_BYTES_PER_AUTHOR = 16L * 1024 * 1024;

  /** D-606: messages of joining authors in total, one side. */
  public static final int JOINERS_TOTAL = 64;

  /** D-606: bytes of joining authors in total, one side. */
  public static final long JOINER_BYTES_TOTAL = 16L * 1024 * 1024;

  /** What the buffer did with an offered message (read by the controller and by the proofs). */
  public enum Outcome {
    /** Held in its author's places. */
    HELD,
    /** Held in the variants place. */
    VARIANT_HELD,
    /** R1-3: an author outside the set of the height in progress, held in the outsiders place (judged at the replay). */
    OUTSIDER_HELD,
    /** D-606: an author the controller names as joining at the next height, held in the joiners place (judged at the replay). */
    JOINER_HELD,
    /** The same bytes are already held. */
    DUPLICATE,
    /** Not above the chain height, or beyond the window; upstream's rule, depends only on the height. */
    REFUSED_DISTANCE,
    /** The author is not in the set the controller gave and the outsiders place is full (R1-3). */
    REFUSED_NOT_MEMBER,
    /** Refused by a quota (places, bytes, a pool total, the variants place): the same bytes may be held later. */
    REFUSED_QUOTA
  }

  /** One message waiting. */
  static final class Entry {
    final long height;
    final QbftMessage raw;
    final Address author;
    final int envelope;
    final long size;
    final Hash signedKey;
    final Hash fingerprint;
    final long arrival;
    // AERE E11 (2026-11-11; AIP-22 10.8 step 3): the message as decoded at arrival with its verified outer author, and the
    // verifier generation its outer seals verified under; null below H_e and for an entry offered without it
    BftMessage<?> decoded;
    long generation = Long.MIN_VALUE;

    Entry(
        final long height,
        final QbftMessage raw,
        final Address author,
        final int envelope,
        final long size,
        final Hash signedKey,
        final Hash fingerprint,
        final long arrival) {
      this.height = height;
      this.raw = raw;
      this.author = author;
      this.envelope = envelope;
      this.size = size;
      this.signedKey = signedKey;
      this.fingerprint = fingerprint;
      this.arrival = arrival;
    }
  }

  private static final Entry PROBE_SELF = new Entry(0L, null, null, AereEnvelopeClass.SELF, 0L, null, null, 0L);
  private static final Entry PROBE_FOREIGN = new Entry(0L, null, null, AereEnvelopeClass.FOREIGN, 0L, null, null, 0L);

  /**
   * One side of H_e: the held messages, the variants place and the outsiders place. R2-4 (review of 2026-11-04): with an index of
   * every entry by fingerprint (the duplicate in O(1)), the held entries by author (arrival order, so the author's counts walk only
   * the author's entries) and the pool totals per class. The lists stay the order of record (the replay reads them); the index is
   * added to on every add and rebuilt from the lists after every removal.
   */
  static final class Side {
    final List<Entry> held = new ArrayList<>();
    final List<Entry> variants = new ArrayList<>();
    final List<Entry> outsiders = new ArrayList<>();
    final List<Entry> joiners = new ArrayList<>();
    final Map<Hash, Entry> byFingerprint = new HashMap<>();
    final Map<Address, List<Entry>> byAuthor = new HashMap<>();
    final long[] poolCount = new long[2];
    final long[] poolBytes = new long[2];
    long visited;

    List<Entry> ofAuthor(final Address author) {
      return byAuthor.getOrDefault(author, List.of());
    }

    void hold(final Entry e) {
      held.add(e);
      byFingerprint.put(e.fingerprint, e);
      byAuthor.computeIfAbsent(e.author, k -> new ArrayList<>()).add(e);
      poolCount[e.envelope]++;
      poolBytes[e.envelope] += e.size;
    }

    void reindex() {
      byFingerprint.clear();
      byAuthor.clear();
      poolCount[0] = poolCount[1] = 0;
      poolBytes[0] = poolBytes[1] = 0;
      for (final Entry e : held) {
        byFingerprint.put(e.fingerprint, e);
        byAuthor.computeIfAbsent(e.author, k -> new ArrayList<>()).add(e);
        poolCount[e.envelope]++;
        poolBytes[e.envelope] += e.size;
      }
      for (final Entry e : variants) {
        byFingerprint.put(e.fingerprint, e);
      }
      for (final Entry e : outsiders) {
        byFingerprint.put(e.fingerprint, e);
      }
      for (final Entry e : joiners) {
        byFingerprint.put(e.fingerprint, e);
      }
    }

    /** The held count of the pool(s) a predicate admits (the predicate is tested on one probe entry per class). */
    long count(final Predicate<Entry> pool) {
      return (pool.test(PROBE_SELF) ? poolCount[AereEnvelopeClass.SELF] : 0L)
          + (pool.test(PROBE_FOREIGN) ? poolCount[AereEnvelopeClass.FOREIGN] : 0L);
    }

    /** The held bytes of the pool(s) a predicate admits. */
    long bytes(final Predicate<Entry> pool) {
      return (pool.test(PROBE_SELF) ? poolBytes[AereEnvelopeClass.SELF] : 0L)
          + (pool.test(PROBE_FOREIGN) ? poolBytes[AereEnvelopeClass.FOREIGN] : 0L);
    }
  }

  private final long maxDistance;
  private final int limit;
  private final FutureMessageHandler<QbftMessage> handler;
  private final Side below = new Side();
  private final Side above = new Side();
  private long chainHeight;
  private long arrival;
  private long refusedByQuota;
  private long refusedNotMember;
  private long room;

  /**
   * Creates the buffer.
   *
   * @param maxDistance upstream's futureMessagesMaxDistance
   * @param limit upstream's futureMessagesLimit: the SELF pool's count (FOREIGN gets half)
   * @param chainHeight the chain height
   * @param handler upstream's future-message handler (the synchronizer), called for every offered message, as upstream does
   */
  public AereFutureMessageBuffer(
      final long maxDistance,
      final long limit,
      final long chainHeight,
      final FutureMessageHandler<QbftMessage> handler) {
    super(maxDistance, limit, chainHeight, handler);
    this.maxDistance = maxDistance;
    this.limit = (int) Math.min(Integer.MAX_VALUE, Math.max(0L, limit));
    this.chainHeight = chainHeight;
    this.handler = handler;
  }

  /**
   * Refused: this buffer judges the author, the class and the size of a message, so it takes decoded messages only ({@link
   * #offer}). The QBFT controller is its only caller.
   *
   * @param msgChainHeight the height
   * @param rawMsg the raw message
   */
  @Override
  public void addMessage(final long msgChainHeight, final QbftMessage rawMsg) {
    throw new IllegalStateException("AERE E04: the QBFT future buffer takes decoded messages only (offer)");
  }

  /**
   * Offers a decoded message of a future height.
   *
   * @param message the decoded message
   * @param raw the raw message (what is replayed)
   * @param set the validators the author must belong to (the set of the height in progress)
   * @return what was done with it
   */
  public synchronized Outcome offer(
      final BftMessage<?> message, final QbftMessage raw, final Collection<Address> set) {
    return offer(message, raw, set, () -> List.of());
  }

  /**
   * Offers a decoded message of a future height (D-606): an author outside {@code set} that {@code joining} names waits in the
   * joiners place, any other outsider in the outsiders place.
   *
   * @param message the decoded message
   * @param raw the raw message (what is replayed)
   * @param set the validators the author must belong to (the set of the height in progress)
   * @param joining the authors of the set after a block of the height in progress that the controller knows (asked only for an
   *     author outside {@code set})
   * @return what was done with it
   */
  public synchronized Outcome offer(
      final BftMessage<?> message,
      final QbftMessage raw,
      final Collection<Address> set,
      final Supplier<Collection<Address>> joining) {
    final long h = message.getRoundIdentifier().getSequenceNumber();
    handler.handleFutureMessage(h, raw);
    if (!inWindow(h)) {
      return Outcome.REFUSED_DISTANCE;
    }
    if (!set.contains(message.getAuthor())) {
      if (joining.get().contains(message.getAuthor())) {
        // the envelope class of the ONE function: copies wrapped by another key (FOREIGN) have their own budget
        return joiner(h, raw, message.getAuthor(), AereEnvelopeClass.of(message, message.getSignedPayload().encode()));
      }
      return outsider(h, raw, message.getAuthor());
    }
    final Bytes signed = message.getSignedPayload().encode();
    final int envelope = AereEnvelopeClass.of(message, signed);
    final Hash signedKey =
        envelope == AereEnvelopeClass.SELF && (message instanceof Proposal || message instanceof RoundChange)
            ? Hash.hash(signed)
            : null;
    return place(h, raw, message.getAuthor(), envelope, signedKey);
  }

  /**
   * AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 step 3, "A held message is not verified twice"): {@link #offer} of a message of
   * height H_e or above, decoded and with its outer seals verified; the place that holds it keeps the decoded message and the
   * verifier generation, so the replay ({@link #retrieveHeldForHeight}) does not decode or verify it again.
   *
   * @param message the decoded message, its outer author verified
   * @param raw the raw message (what is relayed)
   * @param set the validators of the height in progress
   * @param joining the joining authors (D-606)
   * @param generation the verifier generation its outer seals verified under
   * @return what was done with it
   */
  public synchronized Outcome offerDecoded(
      final BftMessage<?> message,
      final QbftMessage raw,
      final Collection<Address> set,
      final Supplier<Collection<Address>> joining,
      final long generation) {
    final Outcome fate = offer(message, raw, set, joining);
    if (fate == Outcome.HELD
        || fate == Outcome.VARIANT_HELD
        || fate == Outcome.OUTSIDER_HELD
        || fate == Outcome.JOINER_HELD) {
      final long h = message.getRoundIdentifier().getSequenceNumber();
      final Entry e = (AerePqEcdsaFree.active(h) ? above : below).byFingerprint.get(fingerprint(raw));
      if (e != null) {
        e.decoded = message;
        e.generation = generation;
      }
    }
    return fate;
  }

  /**
   * The rule on an already classified message (the proofs drive it with exact sizes and classes).
   *
   * @param h the height
   * @param raw the raw message
   * @param author the verified author, already checked against the set
   * @param envelope the envelope class
   * @param signedKey the hash of the envelope-signed part of a SELF Proposal or RoundChange, else null
   * @return what was done with it
   */
  synchronized Outcome place(
      final long h, final QbftMessage raw, final Address author, final int envelope, final Hash signedKey) {
    if (limit == 0 || !inWindow(h)) {
      return Outcome.REFUSED_DISTANCE;
    }
    final Side side = AerePqEcdsaFree.active(h) ? above : below;
    final long size = raw.getData().getSize();
    final Hash fingerprint = fingerprint(raw);
    if (side.byFingerprint.containsKey(fingerprint)) {
      return Outcome.DUPLICATE;
    }
    if (signedKey != null) {
      for (final Entry e : side.ofAuthor(author)) {
        if (e.author.equals(author) && signedKey.equals(e.signedKey)) {
          return variant(side, h, raw, author, size, signedKey, fingerprint);
        }
      }
    }
    int ofAuthor = 0;
    long bytesOfAuthor = 0;
    for (final Entry e : side.ofAuthor(author)) {
      side.visited++;
      if (e.author.equals(author) && e.envelope == envelope) {
        ofAuthor++;
        bytesOfAuthor += e.size;
      }
    }
    if (ofAuthor >= PER_AUTHOR || bytesOfAuthor + size > BYTES_PER_AUTHOR) {
      refusedByQuota++;
      return Outcome.REFUSED_QUOTA;
    }
    final Predicate<Entry> pool = e -> e.envelope == envelope;
    final int poolLimit = envelope == AereEnvelopeClass.FOREIGN ? limit / 2 : limit;
    final long poolBytes = envelope == AereEnvelopeClass.FOREIGN ? BYTES_TOTAL / 2 : BYTES_TOTAL;
    if (side.count(pool) >= poolLimit) {
      final long top = farthest(side.held, pool);
      if (h >= top) {
        refusedByQuota++;
        return Outcome.REFUSED_QUOTA;
      }
      evict(side, e -> pool.test(e) && e.height == top);
    }
    while (side.bytes(pool) + size > poolBytes) {
      final long top = farthest(side.held, pool);
      if (top == Long.MIN_VALUE || h >= top) {
        refusedByQuota++;
        return Outcome.REFUSED_QUOTA;
      }
      evict(side, e -> pool.test(e) && e.height == top);
    }
    side.hold(new Entry(h, raw, author, envelope, size, signedKey, fingerprint, ++arrival));
    return Outcome.HELD;
  }

  private Outcome variant(
      final Side side,
      final long h,
      final QbftMessage raw,
      final Address author,
      final long size,
      final Hash signedKey,
      final Hash fingerprint) {
    int ofPayload = 0;
    int ofAuthor = 0;
    int all = 0;
    long bytesOfAuthor = 0;
    long bytesAll = 0;
    for (final Entry v : side.variants) {
      all++;
      bytesAll += v.size;
      if (!v.author.equals(author)) {
        continue;
      }
      ofAuthor++;
      bytesOfAuthor += v.size;
      if (signedKey.equals(v.signedKey)) {
        ofPayload++;
      }
    }
    if (ofPayload >= VARIANTS_PER_PAYLOAD
        || ofAuthor >= VARIANTS_PER_AUTHOR
        || bytesOfAuthor + size > VARIANT_BYTES_PER_AUTHOR
        || all >= VARIANTS_TOTAL
        || bytesAll + size > VARIANT_BYTES_TOTAL) {
      refusedByQuota++;
      return Outcome.REFUSED_QUOTA;
    }
    final Entry v = new Entry(h, raw, author, AereEnvelopeClass.SELF, size, signedKey, fingerprint, ++arrival);
    side.variants.add(v);
    side.byFingerprint.put(fingerprint, v);
    return Outcome.VARIANT_HELD;
  }

  /**
   * R1-3: a message of an author outside the set of the height in progress, in the outsiders place of its side (its class not
   * computed: membership is judged at the replay, with the set of its height).
   *
   * @param h the height
   * @param raw the raw message
   * @param author the author
   * @return what was done with it
   */
  synchronized Outcome outsider(final long h, final QbftMessage raw, final Address author) {
    if (limit == 0 || !inWindow(h)) {
      return Outcome.REFUSED_DISTANCE;
    }
    final Side side = AerePqEcdsaFree.active(h) ? this.above : this.below;
    final long size = raw.getData().getSize();
    final Hash fingerprint = fingerprint(raw);
    if (side.byFingerprint.containsKey(fingerprint)) {
      return Outcome.DUPLICATE;
    }
    // D-606 (2): the nearest heights stay; per author first, then in total (nothing is evicted unless both bounds can be met)
    final Predicate<Entry> mine = e -> e.author.equals(author);
    if (!canMakeRoom(side.outsiders, mine, h, size, OUTSIDERS_PER_AUTHOR, OUTSIDER_BYTES_PER_AUTHOR)
        || !canMakeRoom(side.outsiders, e -> true, h, size, OUTSIDERS_TOTAL, OUTSIDER_BYTES_TOTAL)
        || !makeRoom(side, side.outsiders, mine, h, size, OUTSIDERS_PER_AUTHOR, OUTSIDER_BYTES_PER_AUTHOR)
        || !makeRoom(side, side.outsiders, e -> true, h, size, OUTSIDERS_TOTAL, OUTSIDER_BYTES_TOTAL)) {
      refusedNotMember++;
      return Outcome.REFUSED_NOT_MEMBER;
    }
    final Entry o = new Entry(h, raw, author, AereEnvelopeClass.SELF, size, null, fingerprint, ++arrival);
    side.outsiders.add(o);
    side.byFingerprint.put(fingerprint, o);
    return Outcome.OUTSIDER_HELD;
  }

  /**
   * D-606 (1): a message of an author outside the set of the height in progress that the controller names as joining (a member of
   * the set after a block of that height it knows), in the joiners place of its side, never in the outsiders place: a flood of
   * outsiders, whatever their keys, cannot refuse it. Membership is still judged at the replay, with the set of its height.
   *
   * @param h the height
   * @param raw the raw message
   * @param author the author
   * @param envelope the envelope class: SELF has {@link #JOINERS_PER_AUTHOR} places and bytes of its own, FOREIGN half of each
   * @return what was done with it
   */
  synchronized Outcome joiner(final long h, final QbftMessage raw, final Address author, final int envelope) {
    if (limit == 0 || !inWindow(h)) {
      return Outcome.REFUSED_DISTANCE;
    }
    final Side side = AerePqEcdsaFree.active(h) ? this.above : this.below;
    final long size = raw.getData().getSize();
    final Hash fingerprint = fingerprint(raw);
    if (side.byFingerprint.containsKey(fingerprint)) {
      return Outcome.DUPLICATE;
    }
    final Predicate<Entry> mine = e -> e.author.equals(author) && e.envelope == envelope;
    final int places = envelope == AereEnvelopeClass.FOREIGN ? JOINERS_PER_AUTHOR / 2 : JOINERS_PER_AUTHOR;
    final long bytes = envelope == AereEnvelopeClass.FOREIGN ? JOINER_BYTES_PER_AUTHOR / 2 : JOINER_BYTES_PER_AUTHOR;
    if (!canMakeRoom(side.joiners, mine, h, size, places, bytes)
        || !canMakeRoom(side.joiners, e -> true, h, size, JOINERS_TOTAL, JOINER_BYTES_TOTAL)
        || !makeRoom(side, side.joiners, mine, h, size, places, bytes)
        || !makeRoom(side, side.joiners, e -> true, h, size, JOINERS_TOTAL, JOINER_BYTES_TOTAL)) {
      refusedNotMember++;
      return Outcome.REFUSED_NOT_MEMBER;
    }
    final Entry j = new Entry(h, raw, author, envelope, size, null, fingerprint, ++arrival);
    side.joiners.add(j);
    side.byFingerprint.put(fingerprint, j);
    return Outcome.JOINER_HELD;
  }

  /** D-606 (2): whether the entries in scope at or below {@code h}, with the new message, fit the bounds (no eviction is done). */
  private static boolean canMakeRoom(
      final List<Entry> place,
      final Predicate<Entry> scope,
      final long h,
      final long size,
      final int count,
      final long bytes) {
    int n = 0;
    long b = 0;
    for (final Entry e : place) {
      if (scope.test(e) && e.height <= h) {
        n++;
        b += e.size;
      }
    }
    return n < count && b + size <= bytes;
  }

  /**
   * D-606 (2): room for one message of {@code size} bytes at height {@code h} among the entries of {@code place} that {@code scope}
   * admits, bounded by {@code count} and {@code bytes}: while it does not fit, the entries of the farthest height in scope go when
   * that height is above {@code h} (the room generation grows), else there is no room.
   */
  private boolean makeRoom(
      final Side side,
      final List<Entry> place,
      final Predicate<Entry> scope,
      final long h,
      final long size,
      final int count,
      final long bytes) {
    while (true) {
      int n = 0;
      long b = 0;
      for (final Entry e : place) {
        if (scope.test(e)) {
          n++;
          b += e.size;
        }
      }
      if (n < count && b + size <= bytes) {
        return true;
      }
      final long top = farthest(place, scope);
      if (top == Long.MIN_VALUE || h >= top) {
        return false;
      }
      place.removeIf(e -> scope.test(e) && e.height == top);
      side.reindex();
      room++;
    }
  }

  private void evict(final Side side, final Predicate<Entry> which) {
    side.held.removeIf(which);
    side.reindex();
    room++;
  }

  /**
   * The messages of a height, for the replay: the held ones in arrival order, then its variants in arrival order (judged at
   * replay). Every message at or below the height is then dropped, as upstream does.
   *
   * @param height the height the controller starts
   * @return the raw messages
   */
  @Override
  public synchronized List<QbftMessage> retrieveMessagesForHeight(final long height) {
    final List<Entry> entries = retrieveEntries(height);
    final List<QbftMessage> raw = new ArrayList<>(entries.size());
    entries.forEach(e -> raw.add(e.raw));
    return raw;
  }

  /**
   * AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 step 3): {@link #retrieveMessagesForHeight} with each message's decoded form and
   * verifier generation, when it was offered with them ({@link #offerDecoded}); same order, same removal.
   *
   * @param height the height that starts
   * @return the held messages, in the order of the replay
   */
  public synchronized List<AereHeldMessage> retrieveHeldForHeight(final long height) {
    final List<Entry> entries = retrieveEntries(height);
    final List<AereHeldMessage> out = new ArrayList<>(entries.size());
    for (final Entry e : entries) {
      out.add(e.decoded == null ? AereHeldMessage.rawOnly(e.raw) : new AereHeldMessage(e.raw, e.decoded, e.generation));
    }
    return out;
  }

  /**
   * The distance of the buffer window above the height in progress ({@code futureMessagesMaxDistance}).
   *
   * @return the distance
   */
  public long maxDistance() {
    return maxDistance;
  }

  private List<Entry> retrieveEntries(final long height) {
    chainHeight = height;
    room++;
    final List<Entry> out = new ArrayList<>();
    final List<Entry> joiners = new ArrayList<>();
    final List<Entry> outsiders = new ArrayList<>();
    final List<Entry> variants = new ArrayList<>();
    for (final Side s : List.of(below, above)) {
      for (final Entry e : s.held) {
        if (e.height == height) {
          out.add(e);
        }
      }
      for (final Entry e : s.joiners) {
        if (e.height == height) {
          joiners.add(e);
        }
      }
      for (final Entry e : s.outsiders) {
        if (e.height == height) {
          outsiders.add(e);
        }
      }
      for (final Entry e : s.variants) {
        if (e.height == height) {
          variants.add(e);
        }
      }
      s.held.removeIf(e -> e.height <= height);
      s.joiners.removeIf(e -> e.height <= height);
      s.outsiders.removeIf(e -> e.height <= height);
      s.variants.removeIf(e -> e.height <= height);
      s.reindex();
    }
    out.sort((a, b) -> Long.compare(a.arrival, b.arrival));
    joiners.sort((a, b) -> Long.compare(a.arrival, b.arrival));
    outsiders.sort((a, b) -> Long.compare(a.arrival, b.arrival));
    variants.sort((a, b) -> Long.compare(a.arrival, b.arrival));
    // R1-3: the outsiders after the held messages (the controller judges their membership with the set of this height); D-606:
    // the joiners before them
    final List<Entry> ordered =
        new ArrayList<>(out.size() + joiners.size() + outsiders.size() + variants.size());
    ordered.addAll(out);
    ordered.addAll(joiners);
    ordered.addAll(outsiders);
    ordered.addAll(variants);
    return ordered;
  }

  /**
   * R1-1 (review of 2026-11-04): grows whenever the window moved or room freed (a height retrieved, an entry evicted); the
   * controller judges a copy it refused again only once this number (or another part of its state) grew.
   *
   * @return the room generation
   */
  public synchronized long roomGeneration() {
    return room;
  }

  /**
   * R1-3: messages held in the outsiders place (both sides).
   *
   * @return the count
   */
  public synchronized int outsidersHeld() {
    return below.outsiders.size() + above.outsiders.size();
  }

  /**
   * D-606: messages held in the joiners place (both sides).
   *
   * @return the count
   */
  public synchronized int joinersHeld() {
    return below.joiners.size() + above.joiners.size();
  }

  /**
   * R2-4: entries of the held lists the per-author counts visited since the start (both sides), for the cost proof.
   *
   * @return the count
   */
  public synchronized long visited() {
    return below.visited + above.visited;
  }

  private boolean inWindow(final long h) {
    return h > chainHeight && h <= chainHeight + maxDistance;
  }

  private static long farthest(final List<Entry> l, final Predicate<Entry> p) {
    long top = Long.MIN_VALUE;
    for (final Entry e : l) {
      if (p.test(e) && e.height > top) {
        top = e.height;
      }
    }
    return top;
  }

  static Hash fingerprint(final QbftMessage raw) {
    return Hash.hash(
        Bytes.concatenate(Bytes.ofUnsignedInt(raw.getData().getCode()), raw.getData().getData()));
  }

  /**
   * Messages held (both sides, both pools; variants excluded), for the proofs and diagnostics.
   *
   * @param author the author, or null for all
   * @param envelope the class, or -1 for both
   * @return the count
   */
  public synchronized int held(final Address author, final int envelope) {
    int n = 0;
    for (final Side s : List.of(below, above)) {
      for (final Entry e : s.held) {
        if ((author == null || e.author.equals(author)) && (envelope < 0 || e.envelope == envelope)) {
          n++;
        }
      }
    }
    return n;
  }

  /**
   * Variants held (both sides).
   *
   * @return the count
   */
  public synchronized int variantsHeld() {
    return below.variants.size() + above.variants.size();
  }

  /**
   * Messages refused by a quota since the start (places, bytes, a pool total, the variants place).
   *
   * @return the count
   */
  public synchronized long refusedByQuota() {
    return refusedByQuota;
  }

  /**
   * Messages refused because their author was not in the set.
   *
   * @return the count
   */
  public synchronized long refusedNotMember() {
    return refusedNotMember;
  }
}
