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

import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.datatypes.Address;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 3 of PROIECT-CAP-DECIS-2026-09-29.md: the one place
 * through which the upstream QBFT state machine ({@code QbftController}, {@code QbftRound}) reaches
 * rule D. The overlay copies of {@code QbftController} and {@code QbftRound} carry one call per wiring
 * point (since 2026-09-30; the patch that adds them refuses a tree whose
 * controller or round lacks them); every call goes through {@link #current()}.
 *
 * <p>The hook installed by default is {@link #INERT}: every method does nothing, answers "no" and
 * returns nothing, which is exactly the upstream behaviour. A node without rule D (a reader, a node
 * with {@code aere.d412.hev} unset, every upstream test) never installs anything else. A validator with
 * rule D installs {@link AereDecidedConsensus} at startup, once per process, the way the other AERE
 * consensus singletons are process-wide ({@code PqSealCache.instance()},
 * {@code PropagatedBlockAdoptionGate}).
 *
 * <p>An implementation must never throw into the state machine: a failure inside the hook is its own
 * failure, logged and counted, and upstream processing continues.
 */
public abstract class AereDecidedHook {

  /** The hook of a node without rule D: upstream behaviour. */
  public static final AereDecidedHook INERT = new AereDecidedHook() {};

  private static volatile AereDecidedHook current = INERT;

  /** For subclasses. */
  protected AereDecidedHook() {}

  /**
   * The hook this process uses.
   *
   * @return the installed hook, {@link #INERT} when none
   */
  public static AereDecidedHook current() {
    return current;
  }

  /**
   * Install the hook of this process.
   *
   * @param hook the hook
   */
  public static void install(final AereDecidedHook hook) {
    current = Objects.requireNonNull(hook, "hook");
  }

  /** Back to {@link #INERT}. For tests and a deliberate reset. */
  public static void reset() {
    current = INERT;
  }

  /**
   * A consensus message was received, before any height guard or round filter looks at it.
   *
   * @param message the decoded message
   * @param raw the raw message, for a later replay
   */
  public void observe(final BftMessage<?> message, final QbftMessage raw) {}

  /**
   * AERE E04 (2026-11-04, AIP-22 10.6 entry 10): messages a consumer behind this hook refused by a QUOTA since the start (the
   * controller reads it around {@link #observe} and leaves the frame's duplicate key unwritten when it moved, so a later copy can
   * still reach that consumer).
   *
   * @return the count; zero when inert
   */
  public long quotaRefusals() {
    return 0L;
  }

  /**
   * AERE E04, the repair of finding R1-1 of the review of 2026-11-04 (AIP-22 10.6 entry 10): a number that grows whenever room may
   * have freed or a window may have moved behind this hook (a raw entry removed, the decided head moved). The controller remembers a
   * frame it judged and did not admit with this number (with its own), and judges a later copy again only when it grew; so a copy
   * refused by a quota still reaches the store once room frees, and the copies in between cost no decoding.
   *
   * @return zero when inert
   */
  public long roomGeneration() {
    return 0L;
  }

  /**
   * AERE E04 (2026-11-04, AIP-22 10.11 (11) (b)): whether a frame of a height BELOW the chain head is still wanted by a window
   * behind this hook (the collector's (D, D+W], the echo's [D-W, D] for a RoundChange). The controller asks it before decoding:
   * a past frame no window wants is dropped before any signature is recovered.
   *
   * @param code the message code (QbftV1)
   * @param height the height in the frame
   * @return false when inert (without rule D only the chain head's late commits are kept, by the D-227 salvage, at the head)
   */
  public boolean wantsPastHeight(final int code, final long height) {
    return false;
  }

  /**
   * A message is being discarded because its height is at or below the head this node's consensus
   * runs on. A RoundChange among them may be answered with the proof of that height.
   *
   * @param message the discarded message
   */
  public void echoIfRoundChange(final BftMessage<?> message) {}

  /**
   * Whether a new chain head must NOT start a new height: under rule D only the decided head does.
   *
   * @param header the header of the new chain head event
   * @return true to ignore the event
   */
  public boolean ignoresNewHead(final QbftBlockHeader header) {
    return false;
  }

  /**
   * AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 step 3): the held messages of a height that starts, with their decoded form
   * when the store keeps it; this default decodes nothing (each frame is replayed as today).
   *
   * @param height the height that starts
   * @param alreadyReplayed what the future buffer already replayed
   * @return the held messages
   */
  public List<AereHeldMessage> replayHeld(final long height, final List<QbftMessage> alreadyReplayed) {
    final List<AereHeldMessage> out = new ArrayList<>();
    replay(height, alreadyReplayed).forEach(m -> out.add(AereHeldMessage.rawOnly(m)));
    return out;
  }

  /**
   * AERE stage E (b), E11 (10.8 step 1 (b), (e)): whether a message of a height above the chain head is wanted by a window of
   * the rule-D collector; without rule D, none.
   *
   * @param code the message code
   * @param height its height
   * @return true when a window of the collector admits it
   */
  public boolean wantsFutureHeight(final int code, final long height) {
    return false;
  }

  /**
   * AERE stage E (b), E11 (10.8 step 3): the admission set of the collector (the set at head with the set after the decided
   * head); without rule D, empty.
   *
   * @return the set
   */
  public Collection<Address> gateAdmissionSet() {
    return List.of();
  }

  /**
   * AERE stage E (b), E11 (10.8 step 3, the echo window): the set that decides height n; without rule D, unknown.
   *
   * @param n the height
   * @return the set, or empty
   */
  public Optional<Collection<Address>> gateDecidingSet(final long n) {
    return Optional.empty();
  }

  /**
   * Messages of a height the node just started, beyond what the future-message buffer returned.
   *
   * @param height the height just started
   * @param alreadyReplayed what the future-message buffer already replayed for it
   * @return the further messages to replay, in the order they were heard
   */
  public List<QbftMessage> replay(final long height, final List<QbftMessage> alreadyReplayed) {
    return List.of();
  }

  /**
   * This node created its own Commit for a round (it becomes a vote only if the round commits).
   *
   * @param localCommit the local commit
   */
  public void ownCommit(final Commit localCommit) {}

  /**
   * This node's own round committed and its block was imported into the chain. The round is the
   * round that COMMITTED: of the node's own commits kept aside, only the one of this round (on this
   * block) becomes a vote; a commit of an earlier round in which the node accepted a proposal but was
   * never prepared (so it never sent that commit) is never counted (2026-09-30, review of step 3).
   *
   * @param imported the imported (sealed) block
   * @param round the round that committed it
   */
  public void ownRoundDecided(final QbftBlock imported, final int round) {}

  /**
   * AERE D-412, project 2(c): this node's own round committed and the sealed block is ABOUT to be
   * imported. Called on the QBFT thread, synchronously, BEFORE the importer, so that the decision is
   * durable before the block exists in the chain (the journal of decisions). Called again on a retried
   * import of the same round. An implementation that cannot write logs, counts and alarms, and returns:
   * the import goes on (upstream has no journal at all).
   *
   * @param sealed the sealed block about to be imported
   * @param round the round that committed it
   * @param counted the commit messages the round counted
   */
  public void beforeOwnImport(
      final QbftBlock sealed, final int round, final List<Commit> counted) {}
}
