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

import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.datatypes.Hash;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;

/**
 * AERE stage E (b), package E11 (written 2026-11-11; AIP-22 draft 33, 10.8 "The verification memo"): the memo of POSITIVE verdicts
 * of the Falcon-512 seals of consensus messages of height H_e or above, like Bitcoin's signature cache. A hit means only that these
 * exact bytes verified under this key.
 *
 * <p>The key is the exact tuple of 10.8: the scheme (Falcon-512, the only one {@link AerePqFinality} verifies), the identity of the
 * key (the message's height, the index its seal names, and the hash of the v3 key that index names at that height), the preimage,
 * and the COMPLETE signature bytes. A negative verdict is never kept, so a variant with garbage seal bytes is verified as if no
 * honest copy had arrived, and an honest copy after it is verified and admitted (10.8: what keeps the memo from censoring a vote).
 * An entry is written only after the verifier said yes, never before (10.11 (4), "the key set before verification" must be red).
 *
 * <p>Bounded ({@link #DEFAULT_LIMIT}, the oldest entry evicted first, which costs at most one verification again), pruned below
 * the union of the windows of 10.8 step 1 ({@link #prune}), and emptied whole whenever the verifier's generation moved
 * ({@link AerePqFinality#verifierGeneration}). Thread-safe: the rule-D collector verifies on its own executor.
 */
public final class AereVerificationMemo implements AerePqFinality.VerificationMemo {

  /** The entries kept at most. */
  public static final int DEFAULT_LIMIT = 16_384;

  private record Key(long height, int index, Hash key, Bytes message, Bytes signature) {}

  private final int limit;
  private final LinkedHashMap<Key, Boolean> positive = new LinkedHashMap<>();
  private long generation = Long.MIN_VALUE;
  private long hits;
  private long misses;
  private long recorded;

  /** A memo of {@link #DEFAULT_LIMIT} entries. */
  public AereVerificationMemo() {
    this(DEFAULT_LIMIT);
  }

  /**
   * A memo of a given bound.
   *
   * @param limit the entries kept at most
   */
  public AereVerificationMemo(final int limit) {
    this.limit = Math.max(1, limit);
  }

  /**
   * Verifies through the memo. Review of E11 (finding 9 (b), written 2026-11-12): the lock of the memo is held only to read and to
   * write the map, never while the verifier runs, so the BFT thread does not wait for a Falcon-512 verification of the rule-D
   * collector's executor (or the reverse). Two verifications of the same bytes that run at once both verify and both write the same
   * positive verdict, each only after its own verification said yes; a verdict whose verification began under another generation of
   * the verifier is not written.
   */
  @Override
  public boolean verify(
      final long height,
      final int index,
      final Bytes message,
      final Bytes signature,
      final AerePqFinality.SealVerifier inner) {
    final Optional<Hash> keyId = keyIdentity(height, index);
    if (keyId.isEmpty()) {
      synchronized (this) {
        misses++;
      }
      return inner.verify(height, index, message, signature);
    }
    final Key k = new Key(height, index, keyId.get(), message.copy(), signature.copy());
    final long began;
    synchronized (this) {
      began = sameGeneration();
      if (positive.containsKey(k)) {
        hits++;
        return true;
      }
      misses++;
    }
    final boolean ok = inner.verify(height, index, message, signature);
    if (ok) {
      record(k, began);
    }
    return ok;
  }

  /** The generation of the verifier now; the map emptied whole when it moved since the last call (under the lock). */
  private long sameGeneration() {
    final long now = AerePqFinality.verifierGeneration();
    if (now != generation) {
      positive.clear();
      generation = now;
    }
    return now;
  }

  /** A positive verdict written after its verification, unless the generation moved while it ran. */
  private synchronized void record(final Key k, final long began) {
    if (sameGeneration() != began) {
      return;
    }
    positive.put(k, Boolean.TRUE);
    recorded++;
    if (positive.size() > limit) {
      final Iterator<Key> eldest = positive.keySet().iterator();
      eldest.next();
      eldest.remove();
    }
  }

  /**
   * Drops the entries of heights below {@code minHeight} (the union of the windows of 10.8 step 1 moved past them).
   *
   * @param minHeight the lowest height still in a window
   */
  public synchronized void prune(final long minHeight) {
    final Iterator<Map.Entry<Key, Boolean>> it = positive.entrySet().iterator();
    while (it.hasNext()) {
      if (it.next().getKey().height() < minHeight) {
        it.remove();
      }
    }
  }

  /**
   * The verdicts served from the memo.
   *
   * @return the count
   */
  public synchronized long hits() {
    return hits;
  }

  /**
   * The verifications the memo could not serve (each ran the verifier).
   *
   * @return the count
   */
  public synchronized long misses() {
    return misses;
  }

  /**
   * The positive verdicts written.
   *
   * @return the count
   */
  public synchronized long recorded() {
    return recorded;
  }

  /**
   * The entries held now.
   *
   * @return the count
   */
  public synchronized int size() {
    return positive.size();
  }

  private static Optional<Hash> keyIdentity(final long height, final int index) {
    return AerePqIdentity.v3KeyAt(height, index, "falcon-512").map(k -> Hash.hash(Bytes.wrap(k)));
  }
}
