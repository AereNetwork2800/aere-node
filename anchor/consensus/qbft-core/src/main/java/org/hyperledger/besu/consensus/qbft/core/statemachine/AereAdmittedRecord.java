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

import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * AERE stage E (b), package E11 (written 2026-11-11; AIP-22 draft 33, 10.8 "The record of admitted messages" and "The
 * deduplication on exact bytes"): the admitted messages of height H_e or above, keyed on their exact bytes and held PER VERIFIED
 * AUTHOR (the row at the message's height). It replaces, from H_e, the admitted part of today's {@code MessageTracker} of 100
 * global keys, which evicts its oldest key whatever its author (so honest traffic, or the admissible flood of one Byzantine author,
 * evicted the entries of another, and the same bytes of A brought again while their height is in a window were judged again).
 *
 * <ul>
 *   <li>an entry is written only once the frame met 10.3 and was handed to every consumer whose window admits it, with no quota
 *       refusing it (the caller's rule, unchanged from E04's {@code aereAdmitted});
 *   <li>an author's entries are bounded ({@link #PER_AUTHOR_LIMIT}) and evicted only by the same author's; the record is never
 *       emptied whole, nor at a peer's disconnection;
 *   <li>an entry lives until its height leaves every window of 10.8 step 1 ({@link #prune}).
 * </ul>
 *
 * <p>The lookup on exact bytes at arrival ({@link #contains}) is safe (10.8). The charge to the author of the per-peer bound
 * (package E13) will read this record; E11 only keeps it.
 */
public final class AereAdmittedRecord {

  /**
   * The entries kept per author: above what an honest author emits in the union of the windows of 10.8 step 1 (four messages per
   * round and a few rounds per height, over the buffer window and the rule-D windows; 10.12 (2) sizes it exactly).
   */
  public static final int PER_AUTHOR_LIMIT = 16_384;

  private record Entry(Address author, long height) {}

  private final Map<Hash, Entry> byBytes = new HashMap<>();
  private final Map<Address, LinkedHashMap<Hash, Long>> byAuthor = new HashMap<>();
  private final int perAuthorLimit;

  /** A record with {@link #PER_AUTHOR_LIMIT}. */
  public AereAdmittedRecord() {
    this(PER_AUTHOR_LIMIT);
  }

  /**
   * A record with a given bound per author.
   *
   * @param perAuthorLimit the entries kept per author
   */
  public AereAdmittedRecord(final int perAuthorLimit) {
    this.perAuthorLimit = Math.max(1, perAuthorLimit);
  }

  /**
   * Whether these exact bytes were admitted (the lookup at arrival).
   *
   * @param bytes the hash of the frame's bytes
   * @return true for an admitted frame still in a window
   */
  public synchronized boolean contains(final Hash bytes) {
    return byBytes.containsKey(bytes);
  }

  /**
   * The height of an admitted frame still in a window (package E13: the state (peer, message) of the per-peer bound is pruned
   * with the same windows).
   *
   * @param bytes the hash of the frame's bytes
   * @return its height, or -1 when the record holds no live entry for those bytes
   */
  public synchronized long heightOf(final Hash bytes) {
    final Entry e = byBytes.get(bytes);
    return e == null ? -1L : e.height();
  }

  /**
   * Records an admitted frame.
   *
   * @param bytes the hash of its exact bytes
   * @param author its verified author
   * @param height its height
   */
  public synchronized void record(final Hash bytes, final Address author, final long height) {
    if (byBytes.containsKey(bytes)) {
      return;
    }
    byBytes.put(bytes, new Entry(author, height));
    final LinkedHashMap<Hash, Long> mine = byAuthor.computeIfAbsent(author, k -> new LinkedHashMap<>());
    mine.put(bytes, height);
    if (mine.size() > perAuthorLimit) {
      // only this author's oldest entry leaves
      final Iterator<Hash> eldest = mine.keySet().iterator();
      byBytes.remove(eldest.next());
      eldest.remove();
    }
  }

  /**
   * Drops the entries whose height left every window of 10.8 step 1.
   *
   * @param minHeight the lowest height still in a window
   */
  public synchronized void prune(final long minHeight) {
    final Iterator<Map.Entry<Address, LinkedHashMap<Hash, Long>>> it = byAuthor.entrySet().iterator();
    while (it.hasNext()) {
      final LinkedHashMap<Hash, Long> mine = it.next().getValue();
      final Iterator<Map.Entry<Hash, Long>> e = mine.entrySet().iterator();
      while (e.hasNext()) {
        final Map.Entry<Hash, Long> x = e.next();
        if (x.getValue() < minHeight) {
          byBytes.remove(x.getKey());
          e.remove();
        }
      }
      if (mine.isEmpty()) {
        it.remove();
      }
    }
  }

  /**
   * The entries held for one author.
   *
   * @param author the author
   * @return the count
   */
  public synchronized int heldBy(final Address author) {
    final LinkedHashMap<Hash, Long> mine = byAuthor.get(author);
    return mine == null ? 0 : mine.size();
  }

  /**
   * The entries held in all.
   *
   * @return the count
   */
  public synchronized int size() {
    return byBytes.size();
  }
}
