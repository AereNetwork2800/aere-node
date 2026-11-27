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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE AIP-22 stage E, choice (b) (draft section 10.2, package E06 of the stage-E plan, written 2026-11-01): H_e
 * ({@code aere.pq.ecdsaFreeBlock}), the height from which a consensus message carries no ECDSA, its envelope slot is the
 * wire seal or 65 zero bytes, and a commit counts by its post-quantum seals alone (sections 10.4 (b) and 10.5).
 *
 * <p>WHAT THIS PACKAGE GIVES, AND WHAT IT DOES NOT (E06): the height, read once at startup; its startup guard
 * AERE-PQC-E-01 (in {@code PqFinalityLayersGuard.ecdsaFreeRefusal}, beside FIN-02 and ROUND-02, because it needs the
 * seal layers and the brake predicate of qbft-core); and the run-time rule AERE-PQC-E-04 ({@link #withholdUnsealed}: a
 * message whose height requires a seal it does not carry is not sent, and a named error is logged once per height and
 * type). Nothing in the message path reads {@link #active} yet: the wire seal, the zero slots, the grammar, the commit
 * author and the counting are packages E07 and E09, the emission fallbacks that call E-04 are E09. With H_e unset every
 * height judges and emits exactly as today (the probes of E06 measure it: the guard, the height and E-04 are inert).
 * DATED NOTE 2026-11-08 (E07 and its review): the decoding now reads {@link #active} (E07: the wire seal, the slot, the
 * grammar, the commit author and the counting from H_e), while the emission still sends today's form (E09). So a binary
 * that does not carry every Besu package of stage E must not start with H_e set: AERE-PQC-E-06 ({@link
 * #PACKAGES_IN_THIS_BINARY}, judged by {@code PqFinalityLayersGuard.stageEBinaryRefusal} at startup).
 *
 * <p>READ OUTSIDE THE BRAKE (10.2 (i)): from its own system property, as {@link AerePqFinality} reads H_fin and {@link
 * AerePqHeaderSeal} reads H_hdr, never through {@code PqAnchorConfig}, whose braked branch carries no H_r. So a braked
 * configuration keeps H_e, and with it the wire seal and the zero slots: under (b) the brake changes the form of the
 * commit vote (the Falcon-512 seal over the commit digest of the round, {@code PqAnchorProducer.commitSealMessage},
 * branch ECDSA_DIGEST) and drops the extras, never the height of the stage. A braked node that dropped H_e would refuse
 * every message of height at or above H_e that the others send (10.2, "Ending stage E"): H_e is never removed node by
 * node.
 *
 * <p>Unset: never, which is every chain today.
 *
 * <p>THE END HEIGHT (package E14, written 2026-11-17; draft 10.2 "Ending stage E", 10.12 (9)): {@code
 * aere.pq.ecdsaFreeEndBlock}, read here and only here, outside the brake like H_e, uniform across every node and carried by
 * every node before it. From the end height every height is judged and emitted in the form of before H_e again ({@link
 * #active} is false there), so the envelope class of D-454 holds for every height judged with the envelope: below H_e and
 * from the end height. Stage E is ended only so (or by a coordinated stop of every node): H_e cannot be dropped node by
 * node (10.2). From the end height a commit again has an author only when its ECDSA commit seal recovers to the id of its
 * index, so the startup guard AERE-PQC-E-07 ({@link #endRefusal}) refuses an end height at which a row of the epoch in
 * force has no ECDSA link (its own or inherited by id). Unset: never (stage E, once entered, does not end); then nothing
 * here changes what E06-E11 do.
 */
public final class AerePqEcdsaFree {

  /** The system property naming H_e. */
  public static final String PROPERTY = "aere.pq.ecdsaFreeBlock";

  /**
   * The system property naming the end height of stage E (E14, 2026-11-17): from it every height is judged with the
   * envelope again. Unset: never.
   */
  public static final String PROPERTY_END = "aere.pq.ecdsaFreeEndBlock";

  /**
   * AERE-PQC-E-07 (E14, 2026-11-17): the startup refusal of the end height of stage E: an end height without H_e, at or
   * below H_e, or at which a row of an epoch in force at or after it carries no ECDSA link. (E-02, E-03 and E-05 are names
   * of the draft for other rules, E-06 is the binary guard; E-07 was free.)
   */
  public static final String CODE_E07 = "AERE-PQC-E-07";

  /** The startup refusal of the order of the heights (10.2). */
  public static final String CODE_E01 = "AERE-PQC-E-01";

  /** The run-time line of a message withheld for a missing seal (10.2, "At run time"). */
  public static final String CODE_E04 = "AERE-PQC-E-04";

  /**
   * AERE-PQC-E-06 (written 2026-11-08, review of E07, finding MEDIU 1): the startup refusal of H_e on a binary that does not
   * carry every Besu package of stage E that H_e depends on ({@link #STAGE_E_BESU_PACKAGES}). From H_e a node with E07
   * refuses every Commit in today's form, while a binary without E09 still emits today's form: such a fleet stops at H_e;
   * and without E11 H_e would start without the order of 10.8. (E-02, E-03 and E-05 are names of the draft for other
   * rules; E-06 was free.)
   */
  public static final String CODE_E06 = "AERE-PQC-E-06";

  /**
   * The rehearsal-only waiver of AERE-PQC-E-06 (2026-11-08): {@code true} lets a binary that lacks stage-E packages start
   * with H_e set, so a rehearsal chain (28099) can measure the packages built so far. REFUSED on chain 2800, on chain
   * 28001 and on a chain whose genesis names no chain id; every start that uses it writes an ERROR line.
   */
  public static final String PROPERTY_REHEARSAL_PARTIAL = "aere.pq.ecdsaFree.rehearsalAllowPartialBinary";

  /**
   * The Besu packages of the stage-E plan (the internal stage-E implementation plan, section 4
   * and "Ordinea dependentelor", read 2026-11-08) that H_e depends on: the Besu side of the critical path before E15 (T5 ->
   * E01 -> E06 -> E07 -> E09 -> E11 -> E13 -> E14), plus E04 (E07 depends on it). E01: the merges D-570/D-571/D-572 (the
   * own identity at a height); E04: the local gate and the quotas; E06: H_e, the brake, the guards; E07: the wire seal, the
   * slot, the grammar, the commit author and the counting; E09: the emission from H_e; E11: the order of the checks of
   * 10.8; E13: the per-peer bound and the author's charge; E14: the end of stage E (its height and guard). E02 is the
   * shared corpus (no production code in Besu), E15 the delivery itself.
   */
  public static final List<String> STAGE_E_BESU_PACKAGES =
      List.of("E01", "E04", "E06", "E07", "E09", "E11", "E13", "E14");

  /**
   * THE ONE PLACE a stage-E package declares that this binary carries it (2026-11-08). Each package adds its own marker
   * here in the commit that brings its code (E09, E11, E13 and E14 add theirs; nothing else may add them), and its probes
   * name the code that backs the marker ({@code PqStageEBinaryGuardTest} asks that every declared package has its evidence
   * in this binary). AERE-PQC-E-06 refuses H_e while any package of {@link #STAGE_E_BESU_PACKAGES} is not declared.
   */
  // 2026-11-09: E09 (the emission from H_e, 10.7) added its marker in the commit that brings its code
  // 2026-11-11: E11 (the order of the checks of 10.8, the memo, the relay gate, the record of admitted messages) added its marker
  // in the commit that brings its code
  // 2026-11-17: E14 (the end height of stage E and its startup guard AERE-PQC-E-07) added its marker in the commit that brings
  // its code
  // 2026-11-23: E13 (the per-peer bound and the author's charge of 10.8, AerePeerBound and its use in the controller) added its
  // marker with its code (delivery -2n); every Besu package of stage E is now declared
  public static final Set<String> PACKAGES_IN_THIS_BINARY =
      Set.of("E01", "E04", "E06", "E07", "E09", "E11", "E13", "E14");

  /**
   * How many heights of each message type the E-04 line remembers: within this window a height and type is logged once;
   * the window bounds the memory (a validator that cannot sign at all would otherwise remember every height).
   */
  public static final int E04_HEIGHTS_REMEMBERED = 64;

  /** The four consensus messages a validator emits. */
  public enum MessageKind {
    /** A proposal. */
    PROPOSAL,
    /** A prepare. */
    PREPARE,
    /** A commit. */
    COMMIT,
    /** A round change. */
    ROUND_CHANGE
  }

  private static final Logger LOG = LoggerFactory.getLogger(AerePqEcdsaFree.class);

  private static volatile long ecdsaFreeBlock = AerePqIdentity.NEVER;

  private static volatile long ecdsaFreeEndBlock = AerePqIdentity.NEVER;

  private static final Map<MessageKind, ArrayDeque<Long>> E04_SEEN = new EnumMap<>(MessageKind.class);
  private static final AtomicLong E04_LINES = new AtomicLong();
  private static final AtomicLong E04_WITHHELD = new AtomicLong();
  private static volatile String e04LastLine = "";

  private AerePqEcdsaFree() {}

  /**
   * Arms H_e. The order of the heights is judged by AERE-PQC-E-01 at startup, not here (it needs the seal layers and
   * the brake of qbft-core); this only refuses a value that is not a height.
   *
   * @param hE H_e, or {@link AerePqIdentity#NEVER}
   */
  public static void install(final long hE) {
    if (hE != AerePqIdentity.NEVER && hE < 1) {
      throw new IllegalStateException(CODE_E01 + ": " + PROPERTY + "=" + hE + " is not a height");
    }
    ecdsaFreeBlock = hE;
  }

  /**
   * Arms the end height of stage E (E14, 2026-11-17). Its relation to H_e and to the registry is judged by AERE-PQC-E-07 at
   * startup ({@link #endRefusal}), not here; this only refuses a value that is not a height.
   *
   * @param hEnd the end height, or {@link AerePqIdentity#NEVER}
   */
  public static void installEnd(final long hEnd) {
    if (hEnd != AerePqIdentity.NEVER && hEnd < 1) {
      throw new IllegalStateException(CODE_E07 + ": " + PROPERTY_END + "=" + hEnd + " is not a height");
    }
    ecdsaFreeEndBlock = hEnd;
  }

  /** Disarms H_e and the end height (tests, and the startup path after a refusal). */
  public static void uninstall() {
    ecdsaFreeBlock = AerePqIdentity.NEVER;
    ecdsaFreeEndBlock = AerePqIdentity.NEVER;
  }

  /**
   * The end height of stage E as armed on this node (E14).
   *
   * @return the end height, or {@link AerePqIdentity#NEVER} when unset
   */
  public static long ecdsaFreeEndBlock() {
    return ecdsaFreeEndBlock;
  }

  /**
   * The end height as the system configuration names it, read from {@link #PROPERTY_END} alone (outside the anchor brake,
   * as H_e). Unset or blank: never. A present value that is not a positive height refuses (E14, 2026-11-17).
   *
   * @return the end height, or {@link AerePqIdentity#NEVER}
   * @throws IllegalStateException AERE-PQC-E-07 on a malformed value
   */
  /**
   * A height written in ASCII digits only, read the same way as the second client (Nethermind: {@code long.TryParse} with
   * {@code NumberStyles.None}). {@link Long#parseLong} alone also accepts a leading '+' and non-ASCII Unicode digits, so the
   * two clients disagreed on values like "+9000" (revision of E14, 2026-11-18).
   *
   * @param t the trimmed value
   * @return the height
   * @throws NumberFormatException on anything but ASCII digits, or a value outside long
   */
  static long inaltimeAscii(final String t) {
    if (t.isEmpty() || !t.chars().allMatch(c -> c >= '0' && c <= '9')) {
      throw new NumberFormatException("not ASCII digits only");
    }
    return Long.parseLong(t);
  }

  public static long configuredEcdsaFreeEndBlock() {
    final String v = System.getProperty(PROPERTY_END);
    if (v == null || v.isBlank()) {
      return AerePqIdentity.NEVER;
    }
    final long h;
    try {
      h = inaltimeAscii(v.trim());
    } catch (final NumberFormatException e) {
      throw new IllegalStateException(CODE_E07 + ": " + PROPERTY_END + "='" + v + "' is not a height", e);
    }
    if (h < 1) {
      throw new IllegalStateException(CODE_E07 + ": " + PROPERTY_END + "='" + v + "' is not a height");
    }
    return h;
  }

  /**
   * AERE-PQC-E-07 (E14, 2026-11-17; draft 10.2 "Ending stage E", 10.9, 10.12 (9)), judged at startup on every node, with H_e
   * set or not. Refuses: an end height without H_e (it names nothing; dropping both after the end height is the way out, never
   * one of them); an end height at or below H_e; and an end height at which a row of the v3 epoch in force at it, or of any
   * installed epoch bound above it, carries no ECDSA link, its own or inherited by id ({@link AerePqIdentity#linkedEcdsaOf}):
   * from the end height a commit again has an author only when its ECDSA commit seal recovers to the id of its index (10.1 (1)),
   * so such a member would lose its commit vote there in silence. The set at a future height is not known at startup; every
   * member of it is a row of the epoch in force (from H_id the set is made of ids), so every row is judged. Whether the
   * link names the key each validator RUNS with is not visible here: the fleet gate reads it from the live nodes.
   *
   * @param hE H_e as armed, or NEVER
   * @param hEnd the end height as armed, or NEVER
   * @return the refusal, empty when the end height is unset or holds
   */
  public static java.util.Optional<String> endRefusal(final long hE, final long hEnd) {
    if (hEnd == AerePqIdentity.NEVER) {
      return java.util.Optional.empty();
    }
    final String head = CODE_E07 + ": " + PROPERTY_END + "=" + hEnd + " ";
    if (hE == AerePqIdentity.NEVER) {
      return java.util.Optional.of(
          head
              + "is set without "
              + PROPERTY
              + ": an end height without H_e names nothing. Set both on every node, or drop both on every node after the"
              + " end height (never one of them).");
    }
    if (hEnd <= hE) {
      return java.util.Optional.of(
          head + "is not above H_e=" + hE + ": stage E would never run. The end height must be above H_e.");
    }
    final java.util.Optional<AerePqIdentity.Config> c = AerePqIdentity.installed();
    if (c.isEmpty() || c.get().epochs().floorEntry(hEnd) == null) {
      return java.util.Optional.of(
          head
              + "cannot be judged: no v3 registry epoch is in force at it on this node, so the ECDSA link of the members"
              + " of the set there is unknown.");
    }
    final List<String> missing = new ArrayList<>();
    final java.util.NavigableMap<Long, PqRegistryV3.Registry> epochs = c.get().epochs();
    final List<Long> binds = new ArrayList<>();
    binds.add(epochs.floorKey(hEnd));
    binds.addAll(epochs.tailMap(hEnd, false).keySet());
    for (final long bind : binds) {
      final long judgedAt = Math.max(bind, hEnd);
      for (final PqRegistryV3.Row r : epochs.get(bind).rows()) {
        if (AerePqIdentity.linkedEcdsaOf(r.id(), judgedAt).isEmpty()) {
          missing.add(
              "row "
                  + r.index()
                  + " (id 0x"
                  + org.apache.tuweni.bytes.Bytes.wrap(r.id()).toUnprefixedHexString()
                  + ") of the epoch bound at "
                  + bind
                  + ", judged at "
                  + judgedAt);
        }
      }
    }
    if (missing.isEmpty()) {
      return java.util.Optional.empty();
    }
    return java.util.Optional.of(
        head
            + "is refused: from the end height a commit has an author only through its ECDSA commit seal, and these rows carry"
            + " no ECDSA link (own or inherited by id): "
            + String.join("; ", missing)
            + ". Their validators would lose their commit vote there. Register a link for each, or move the end height.");
  }

  /**
   * H_e as armed on this node.
   *
   * @return H_e, or {@link AerePqIdentity#NEVER} when unset
   */
  public static long ecdsaFreeBlock() {
    return ecdsaFreeBlock;
  }

  /**
   * H_e as the system configuration names it, read from {@link #PROPERTY} alone (never through the anchor configuration,
   * so the anchor brake does not change it). Unset or blank: never. A present value that is not a positive height
   * refuses (a mistyped value must refuse to start, never silently disarm the stage).
   *
   * @return H_e, or {@link AerePqIdentity#NEVER}
   * @throws IllegalStateException AERE-PQC-E-01 on a malformed value
   */
  public static long configuredEcdsaFreeBlock() {
    final String v = System.getProperty(PROPERTY);
    if (v == null || v.isBlank()) {
      return AerePqIdentity.NEVER;
    }
    final long h;
    try {
      h = inaltimeAscii(v.trim());
    } catch (final NumberFormatException e) {
      throw new IllegalStateException(CODE_E01 + ": " + PROPERTY + "='" + v + "' is not a height", e);
    }
    if (h < 1) {
      throw new IllegalStateException(CODE_E01 + ": " + PROPERTY + "='" + v + "' is not a height");
    }
    return h;
  }

  /**
   * Arms from {@link #PROPERTY} and {@link #PROPERTY_END} (E14, 2026-11-17: the end height too); unset means never. Call
   * after H_hdr and the identity are installed, then judge AERE-PQC-E-07 ({@link #endRefusal}) and AERE-PQC-E-01.
   */
  public static void installFromSystemProperties() {
    final long hE = configuredEcdsaFreeBlock();
    final long hEnd = configuredEcdsaFreeEndBlock();
    install(hE);
    installEnd(hEnd);
  }

  /**
   * The stage-E packages of {@link #STAGE_E_BESU_PACKAGES} that a set of declarations does not name, in the plan's order.
   *
   * @param declared the packages a binary declares ({@link #PACKAGES_IN_THIS_BINARY} in production)
   * @return the missing packages, empty when the binary carries them all
   */
  public static List<String> missingPackages(final Set<String> declared) {
    final List<String> missing = new ArrayList<>();
    for (final String p : STAGE_E_BESU_PACKAGES) {
      if (declared == null || !declared.contains(p)) {
        missing.add(p);
      }
    }
    return missing;
  }

  /**
   * Whether a height is judged and emitted in the form of stage E.
   *
   * <p>2026-11-08 (review of E07, finding MIC 2): NEVER ({@code Long.MAX_VALUE}) is the sentinel of "unset", so the old form
   * {@code height >= ecdsaFreeBlock} was TRUE at height 2^63-1 with H_e unset (a message of that sequence took the stage-E
   * decoding, measured by the review on the E07 classes: AERE-E07-GRAMMAR on a today's Commit). Unset is now never, at
   * every height; every reader of H_e (E04 AereFutureMessageBuffer and AereEnvelopeClass, E07 decoding, counting and
   * stores) asks here, so this is the one place.
   *
   * <p>2026-11-17 (E14, draft 10.2 "Ending stage E"): from the end height ({@link #ecdsaFreeEndBlock}) every height is judged
   * and emitted with the envelope again, the class of D-454 included, so stage E is the interval [H_e, end). Unset end: the
   * interval has no upper bound (the form of E06-E11). Every reader asks here, so the end needs no other change.
   *
   * @param height the height of the message (the height in its payload)
   * @return true on [H_e, end) when H_e is armed (no upper bound with the end unset), false at every height when H_e is unset
   */
  public static boolean active(final long height) {
    final long hE = ecdsaFreeBlock;
    final long hEnd = ecdsaFreeEndBlock;
    return hE != AerePqIdentity.NEVER && height >= hE && (hEnd == AerePqIdentity.NEVER || height < hEnd);
  }

  /**
   * AERE-PQC-E-04 (10.2, "At run time"): whether a message must NOT be sent because its height requires a seal it does
   * not carry. From H_e a validator that cannot produce a seal the height requires does not send the message without it,
   * and logs a named error once per height and type; below H_e (and with H_e unset) the message is sent as today and
   * nothing is logged. This is the one place the emission fallbacks of 10.7 ask (package E09 wires them; E06 gives the
   * rule and its line).
   *
   * @param height the height of the message
   * @param kind the type of the message
   * @param sealed whether every seal the height requires was produced
   * @param what what is missing, for the line (e.g. "the wire seal could not be signed")
   * @return true when the caller must not send the message
   */
  public static boolean withholdUnsealed(
      final long height, final MessageKind kind, final boolean sealed, final String what) {
    if (sealed || !active(height)) {
      return false;
    }
    E04_WITHHELD.incrementAndGet();
    if (firstAt(height, kind)) {
      final String line =
          CODE_E04
              + ": a "
              + kind
              + " for height "
              + height
              + " is NOT sent: "
              + what
              + " (from H_e="
              + ecdsaFreeBlock
              + " a message without a seal its height requires is never sent; logged once per height and type)";
      e04LastLine = line;
      E04_LINES.incrementAndGet();
      LOG.error(line);
    }
    return true;
  }

  private static boolean firstAt(final long height, final MessageKind kind) {
    synchronized (E04_SEEN) {
      final ArrayDeque<Long> q = E04_SEEN.computeIfAbsent(kind, k -> new ArrayDeque<>());
      if (q.contains(height)) {
        return false;
      }
      q.addLast(height);
      while (q.size() > E04_HEIGHTS_REMEMBERED) {
        q.removeFirst();
      }
      return true;
    }
  }

  /**
   * The number of E-04 lines logged since the last reset (the probes count lines, one per height and type).
   *
   * @return the number of lines
   */
  public static long e04Lines() {
    return E04_LINES.get();
  }

  /**
   * The number of messages withheld since the last reset (every call that answered "do not send").
   *
   * @return the number of withheld messages
   */
  public static long e04Withheld() {
    return E04_WITHHELD.get();
  }

  /**
   * The last E-04 line logged, or the empty string.
   *
   * @return the line
   */
  public static String e04LastLine() {
    return e04LastLine;
  }

  /**
   * How many heights of a type the E-04 window holds now (the probes ask that it is bounded).
   *
   * @param kind the type
   * @return the number of heights remembered
   */
  public static int e04Remembered(final MessageKind kind) {
    synchronized (E04_SEEN) {
      final ArrayDeque<Long> q = E04_SEEN.get(kind);
      return q == null ? 0 : q.size();
    }
  }

  /** Forgets every E-04 height and resets the counters (tests). */
  public static void resetE04() {
    synchronized (E04_SEEN) {
      E04_SEEN.clear();
    }
    E04_LINES.set(0);
    E04_WITHHELD.set(0);
    e04LastLine = "";
  }
}
