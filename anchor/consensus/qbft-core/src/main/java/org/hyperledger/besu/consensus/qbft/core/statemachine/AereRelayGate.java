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

import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

import org.apache.tuweni.bytes.Bytes;

/**
 * AERE stage E (b), package E11 (written 2026-11-11; AIP-22 draft 33, 10.8 "The relay"): the relay gate of the Besu-derived
 * controller for messages of height H_e or above. Its caller relays an admitted message only in the relay window (the height in
 * progress, at arrival or at the replay from the future buffer or the rule-D raw store: the Besu form, unchanged), and asks this
 * gate first:
 *
 * <ul>
 *   <li>at most ONE admitted message per (verified author, type, sealed claim): further copies of a relayed claim, with other seal
 *       bytes or another envelope, are handled locally and never relayed;
 *   <li>at most TWO distinct claims per (verified author, type, height, round): what the equivocation evidence of section 6 needs;
 *       a third claim is handled locally (or dropped by its consumer) and never relayed.
 * </ul>
 *
 * <p>The relay deduplication is held PER AUTHOR (the role {@code UniqueMessageMulticaster} plays today for the key of the load):
 * only admitted messages enter it, each author's entries are bounded ({@link #PER_AUTHOR_LIMIT}) and evicted only by the same
 * author's, never by another's, and it is pruned with the relay window, never emptied whole. Below H_e the caller never asks it.
 *
 * <p>The named reasons of the gate's refusals (10.8, the last paragraph of "Before H_e") are the fixed set {@link Reason}: a
 * refusal is counted under one of them, never under the text of an exception, so the map of counters cannot grow.
 */
public final class AereRelayGate {

  /** The claims kept per author (at least what an honest author relays in the relay window, a few per round). */
  public static final int PER_AUTHOR_LIMIT = 4_096;

  /** The distinct claims relayed per (author, type, height, round). */
  public static final int CLAIMS_PER_ROUND = 2;

  /** The fixed set of named reasons of the receive path from H_e (10.8): every refusal and every non-relay is counted under one. */
  public enum Reason {
    /** Outside every window of the consumers (10.8 step 1). */
    WINDOW,
    /** A RoundChange round outside [1, 1000] (10.8 step 2). */
    ROUND,
    /** The index names no row of the v3 epoch, or a row outside the admission set (10.8 step 3). */
    ROW,
    /** A relation of 10.8 step 4 between a carrier and its nested lists. */
    NESTED,
    /** An index repeated in one nested list (10.8 step 4). */
    REPEATED_INDEX,
    /** A nested list longer than the bound N (10.8 step 4, a refusal of state). */
    BOUND_N,
    /** A slot of another form (10.5). */
    SLOT,
    /** The grammar of 10.5. */
    GRAMMAR,
    /** Two heights (10.3 (1)). */
    HEIGHT,
    /** The wire seal does not verify. */
    WIRE,
    /** The message's own seal does not verify, or names another row. */
    SEAL,
    /** A verified author outside the set of the height in progress. */
    NOT_IN_SET,
    /** The exact bytes of an admitted message, again. */
    DUPLICATE,
    /** A copy of a relayed claim, handled and not relayed. */
    CLAIM_RELAYED,
    /** A third claim of one author, type, height and round, handled and not relayed. */
    CLAIMS_EXCEEDED,
    /** Any other refusal of the decoder (structural RLP, today's checks). */
    OTHER,
    /** E13: dropped before any lookup, its peer over the garbage threshold of the interval. */
    PEER_GARBAGE,
    /** E13: dropped before any lookup, its peer over the allowance of state refusals of the interval. */
    PEER_STATE,
    /** E13: a repetition of one byte string on one connection beyond the margin, charged to the peer ("duplicate"). */
    PEER_REPEAT,
    /** E13: it names an author whose budget of the interval is consumed, dropped before verification. */
    AUTHOR_BUDGET,
    /** E13: a copy of a frame refused in the same state, dropped before decoding. */
    STATE_REPEAT,
    /** E13: bytes refused on themselves before, sent again. */
    REFUSED_AGAIN;

    /**
     * The reason of a decoder refusal code (AereWireSeal.CODE_*).
     *
     * @param code the code
     * @return its reason, {@link #OTHER} for an unknown one
     */
    public static Reason ofCode(final String code) {
      if (code == null) {
        return OTHER;
      }
      return switch (code) {
        case AereWireSeal.CODE_SLOT -> SLOT;
        case AereWireSeal.CODE_WIRE -> WIRE;
        case AereWireSeal.CODE_SEAL -> SEAL;
        case AereWireSeal.CODE_GRAMMAR -> GRAMMAR;
        case AereWireSeal.CODE_HEIGHT -> HEIGHT;
        case AereWireSeal.CODE_ROUND -> ROUND;
        case AereWireSeal.CODE_ROW -> ROW;
        case AereWireSeal.CODE_NESTED -> NESTED;
        case AereWireSeal.CODE_REPEATED -> REPEATED_INDEX;
        case AereWireSeal.CODE_BOUND -> BOUND_N;
        case AereWireSeal.CODE_BUDGET -> AUTHOR_BUDGET;
        default -> OTHER;
      };
    }
  }

  /** The outcome of asking the gate. */
  public enum Verdict {
    /** Relay it (its claim is recorded). */
    RELAY,
    /** A copy of a claim already relayed: do not relay. */
    CLAIM_RELAYED,
    /** A third claim of the same author, type, height and round: do not relay. */
    CLAIMS_EXCEEDED
  }

  private record Round(int code, long height, int round) {}

  private static final class OfAuthor {
    // the claims relayed, in arrival order (eviction of the author's oldest), each with its round key
    private final LinkedHashMap<Hash, Round> claims = new LinkedHashMap<>();
    private final Map<Round, Integer> perRound = new HashMap<>();
  }

  private final Map<Address, OfAuthor> authors = new HashMap<>();
  private final int perAuthorLimit;
  private long relayed;
  private long withheld;

  /** A gate with {@link #PER_AUTHOR_LIMIT}. */
  public AereRelayGate() {
    this(PER_AUTHOR_LIMIT);
  }

  /**
   * A gate with a given bound per author.
   *
   * @param perAuthorLimit the claims kept per author
   */
  public AereRelayGate(final int perAuthorLimit) {
    this.perAuthorLimit = Math.max(CLAIMS_PER_ROUND, perAuthorLimit);
  }

  /**
   * Asks whether an admitted message of the relay window is relayed.
   *
   * @param author its verified author (the row's id)
   * @param code its type (0x12..0x15)
   * @param height its height
   * @param round its round
   * @param claim the hash of its sealed claim (what its own seal binds, without seal bytes or envelope)
   * @return the verdict
   */
  public synchronized Verdict ask(
      final Address author, final int code, final long height, final int round, final Hash claim) {
    final OfAuthor a = authors.computeIfAbsent(author, k -> new OfAuthor());
    final Hash key =
        Hash.hash(Bytes.concatenate(Bytes.ofUnsignedInt(code), Bytes.ofUnsignedLong(height), Bytes.ofUnsignedInt(round), claim.getBytes()));
    if (a.claims.containsKey(key)) {
      withheld++;
      return Verdict.CLAIM_RELAYED;
    }
    final Round r = new Round(code, height, round);
    final int n = a.perRound.getOrDefault(r, 0);
    if (n >= CLAIMS_PER_ROUND) {
      withheld++;
      return Verdict.CLAIMS_EXCEEDED;
    }
    a.claims.put(key, r);
    a.perRound.put(r, n + 1);
    if (a.claims.size() > perAuthorLimit) {
      // only this author's oldest claim leaves (never another author's)
      final Iterator<Map.Entry<Hash, Round>> eldest = a.claims.entrySet().iterator();
      final Round old = eldest.next().getValue();
      eldest.remove();
      a.perRound.computeIfPresent(old, (k, v) -> v <= 1 ? null : v - 1);
    }
    relayed++;
    return Verdict.RELAY;
  }

  /**
   * Prunes with the relay window: the claims of heights below {@code minHeight} leave (each author's own entries).
   *
   * @param minHeight the lowest height still in the relay window
   */
  public synchronized void prune(final long minHeight) {
    final Iterator<Map.Entry<Address, OfAuthor>> it = authors.entrySet().iterator();
    while (it.hasNext()) {
      final OfAuthor a = it.next().getValue();
      a.claims.values().removeIf(r -> r.height() < minHeight);
      a.perRound.keySet().removeIf(r -> r.height() < minHeight);
      if (a.claims.isEmpty()) {
        it.remove();
      }
    }
  }

  /**
   * The claims held for one author.
   *
   * @param author the author
   * @return the count
   */
  public synchronized int heldBy(final Address author) {
    final OfAuthor a = authors.get(author);
    return a == null ? 0 : a.claims.size();
  }

  /**
   * The messages the gate let through.
   *
   * @return the count
   */
  public synchronized long relayed() {
    return relayed;
  }

  /**
   * The admitted messages the gate held back.
   *
   * @return the count
   */
  public synchronized long withheld() {
    return withheld;
  }
}
