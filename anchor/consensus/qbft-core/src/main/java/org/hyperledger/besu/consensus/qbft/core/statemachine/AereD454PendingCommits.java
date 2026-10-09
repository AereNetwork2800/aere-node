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

import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Predicate;

import org.apache.tuweni.bytes.Bytes;

/**
 * AERE D-454 (2026-09-30): the Commit messages a {@link RoundState} hears BEFORE its proposal, from
 * H_fin (AIP-22 stage 4).
 *
 * <p>WHY. From H_fin the author of a Commit is the id its post-quantum seal index names, when that
 * id is the signer of the commit seal; the Falcon seal itself is NOT verified to give the author
 * ({@code AerePqFinality.authorFromSeal}), and the envelope's ECDSA key is not read. So a copy of
 * validator A's commit seal in anyone's envelope, with a garbage Falcon seal, is "A's". The
 * upstream RoundState kept the first Commit of each author before the proposal
 * ({@code putIfAbsent}, no validation possible without the proposal) and removed the invalid ones at
 * the proposal: the copy took A's place, A's own message was dropped, the copy was then removed, and
 * A's vote was missing from the round for as long as gossip deduplication keeps A's message from
 * coming back. Measured by the probe AereD412RoundStateProbe (consensus-pqc/d412-reparatie).
 *
 * <p>WHAT IT DOES. Each message waits here keyed by its bytes (a message heard twice waits once),
 * within a quota per (claimed author, envelope class): SELF when the envelope is signed by the same
 * ECDSA key as the commit seal (what Besu and Nethermind emit), FOREIGN otherwise. A copy made by
 * anyone other than A is FOREIGN, so copies can never fill the quota A's own message needs; and a
 * FOREIGN message may still be an honest vote (from H_fin the envelope does not decide the author),
 * so it is not refused, only kept apart. When the proposal arrives, {@link #release} validates the
 * waiting messages, SELF first, each class in arrival order, and a message takes its author's slot
 * only if it VALIDATES and the slot is still free; a message whose author already holds a slot is
 * not validated at all. The quota is checked before the envelope is classified (two ECDSA
 * recoveries), so once both classes of an author are full nothing more is recovered for it.
 *
 * <p>BOUNDS. At most {@code 2 * MAX_PER_CLASS} messages per claimed author, and the authors that
 * reach a RoundState are the validators of its height (QbftController.processMessage refuses any
 * other author, and from H_fin a Commit without a bound index has NO_AUTHOR, never in a set).
 *
 * <p>Below H_fin nothing waits here and RoundState is exactly the upstream one ({@link #governs}).
 */
final class AereD454PendingCommits {

  /** Per (claimed author, envelope class): how many distinct messages may wait for the proposal. */
  static final int MAX_PER_CLASS = 2;

  /** The envelope is signed by the commit seal's signer. */
  static final int SELF = 0;

  /** Any other envelope (another key, or one that does not recover). */
  static final int FOREIGN = 1;

  private static final class Held {
    private final Commit commit;
    private final int envelope;

    private Held(final Commit commit, final int envelope) {
      this.commit = commit;
      this.envelope = envelope;
    }
  }

  private final Map<Hash, Held> byFingerprint = new LinkedHashMap<>();
  private final Map<Address, int[]> perAuthor = new HashMap<>();
  private long classifications;

  /**
   * Whether a Commit of this height waits here before the proposal: from H_fin only.
   *
   * @param height the height of the round
   * @return true from H_fin
   */
  static boolean governs(final long height) {
    return AerePqFinality.active(height);
  }

  /**
   * Keeps a Commit heard before the proposal, within its author's quota for its envelope class.
   *
   * @param commit the commit
   * @return true when this message is newly kept; false when it was already kept or its quota is full
   */
  boolean hold(final Commit commit) {
    final Address author = commit.getAuthor();
    final int[] counted = perAuthor.get(author);
    if (counted != null && counted[SELF] >= MAX_PER_CLASS && counted[FOREIGN] >= MAX_PER_CLASS) {
      // both classes of this author are full: dropped before the two ECDSA recoveries
      return false;
    }
    final Bytes signed = commit.getSignedPayload().encode();
    final Hash fingerprint = Hash.hash(signed);
    if (byFingerprint.containsKey(fingerprint)) {
      return false;
    }
    final int envelope = envelopeOf(commit, signed);
    classifications++;
    final int[] quota = perAuthor.computeIfAbsent(author, a -> new int[2]);
    if (quota[envelope] >= MAX_PER_CLASS) {
      return false;
    }
    quota[envelope]++;
    byFingerprint.put(fingerprint, new Held(commit, envelope));
    return true;
  }

  /**
   * The proposal arrived: every waiting message is judged, SELF first then FOREIGN, each class in
   * arrival order, and takes its author's slot only when {@code validates} passes and the slot is
   * free. Nothing waits afterwards.
   *
   * @param validates the round's Commit validation (MessageValidator.validateCommit)
   * @param slots the round's counted commits, by author
   */
  void release(final Predicate<Commit> validates, final Map<Address, Commit> slots) {
    for (final int envelope : new int[] {SELF, FOREIGN}) {
      for (final Held held : byFingerprint.values()) {
        if (held.envelope != envelope) {
          continue;
        }
        final Address author = held.commit.getAuthor();
        if (slots.containsKey(author)) {
          continue;
        }
        if (validates.test(held.commit)) {
          slots.put(author, held.commit);
        }
      }
    }
    byFingerprint.clear();
    perAuthor.clear();
  }

  /**
   * How many messages wait.
   *
   * @return the number of waiting messages
   */
  int size() {
    return byFingerprint.size();
  }

  /**
   * How many envelopes were classified (two ECDSA recoveries each), for the work bound.
   *
   * @return the number of classifications
   */
  long classifications() {
    return classifications;
  }

  /**
   * SELF when the envelope is signed by the same ECDSA key as the commit seal, FOREIGN otherwise
   * (also when either does not recover).
   *
   * @param commit the commit
   * @param signed its encoded signed payload
   * @return {@link #SELF} or {@link #FOREIGN}
   */
  static int envelopeOf(final Commit commit, final Bytes signed) {
    try {
      final Optional<Address> sealSigner =
          commit.getSignedPayload().getPayload().commitSealSigner();
      if (sealSigner.isEmpty()) {
        return FOREIGN;
      }
      final RLPInput in = new BytesValueRLPInput(signed, false);
      in.enterList();
      in.skipNext();
      final SECPSignature envelope =
          in.readBytes(SignatureAlgorithmFactory.getInstance()::decodeSignature);
      final Address envelopeSigner =
          Util.signatureToAddress(
              envelope, commit.getSignedPayload().getPayload().hashForSignature());
      return sealSigner.get().equals(envelopeSigner) ? SELF : FOREIGN;
    } catch (final RuntimeException e) {
      return FOREIGN;
    }
  }
}
