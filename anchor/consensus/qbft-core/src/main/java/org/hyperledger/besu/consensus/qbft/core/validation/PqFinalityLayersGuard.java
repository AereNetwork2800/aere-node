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
package org.hyperledger.besu.consensus.qbft.core.validation;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.LongPredicate;

/**
 * AIP-22 stage 4: H_fin may be armed only where every post-quantum seal is VERIFIED from H_fin.
 *
 * <p>From H_fin a message's author is the id of its seal's index ({@code AerePqFinality}), and the
 * envelope's ECDSA signature is no longer read. For a PROPOSAL, PREPARE or ROUND-CHANGE the author is
 * given only once the seal verifies; a COMMIT's author is its index's id only when that is the commit
 * seal signer's id, and what judges the COMMIT's post-quantum seal is the commit layer alone. Each
 * layer is armed on its own height. With the commit layer unset, or armed above H_fin, a Commit whose
 * ECDSA commit seal was forged (the adversary stage 4 exists for) would count with any bytes as its
 * post-quantum seal; and the other three layers are the second judge of what the author already
 * checked. So this guard refuses to start such a node (AERE-PQC-FIN-02), before the network is up.
 * Emergency disarming of a layer after H_fin therefore needs H_fin unset too, on every node: one
 * uniform step back to ECDSA authorship, never a node that trusts unverified seals.
 */
public final class PqFinalityLayersGuard {

  /**
   * One seal layer as the guard sees it.
   *
   * @param property the property that arms it
   * @param armedAt whether it is armed at a height; null when the property is set nowhere
   */
  public record Layer(String property, LongPredicate armedAt) {}

  private PqFinalityLayersGuard() {}

  /**
   * The refusal, if any.
   *
   * @param hFin H_fin, or {@link AerePqIdentity#NEVER}
   * @param layers the four seal layers
   * @return empty when H_fin is unset or every layer is armed at or below it; otherwise the refusal
   */
  public static Optional<String> refusal(final long hFin, final List<Layer> layers) {
    if (hFin == AerePqIdentity.NEVER) {
      return Optional.empty();
    }
    final List<String> missing = new ArrayList<>();
    for (final Layer l : layers) {
      if (l.armedAt() == null || !l.armedAt().test(hFin)) {
        missing.add(l.property() + (l.armedAt() == null ? " unset" : " armed above " + hFin));
      }
    }
    if (missing.isEmpty()) {
      return Optional.empty();
    }
    return Optional.of(
        "AERE-PQC-FIN-02: aere.pq.finalityBlock="
            + hFin
            + " makes a message's author the id of its post-quantum seal's index, so every seal"
            + " must be verified from H_fin; not armed at or below it: "
            + String.join(", ", missing)
            + ". Arm the four layers at or below H_fin on every node, or unset H_fin on every node.");
  }

  /**
   * The four layers as this node's configuration arms them.
   *
   * @return proposal, prepare, commit, round-change
   */
  public static List<Layer> fromSystemConfig() {
    final PqProposalEnforcement p = PqProposalEnforcement.fromSystemConfig();
    final PqPrepareEnforcement pr = PqPrepareEnforcement.fromSystemConfig();
    final PqCommitEnforcement c = PqCommitEnforcement.fromSystemConfig();
    final PqRoundChangeEnforcement rc = PqRoundChangeEnforcement.fromSystemConfig();
    return List.of(
        new Layer(PqProposalEnforcement.PROPERTY_FORK_BLOCK, p == null ? null : p::armedAt),
        new Layer(PqPrepareEnforcement.PROPERTY_FORK_BLOCK, pr == null ? null : pr::armedAt),
        new Layer(PqCommitEnforcement.PROPERTY_FORK_BLOCK, c == null ? null : c::armedAt),
        new Layer(
            PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK, rc == null ? null : rc::armedAt));
  }

  /**
   * Refuses to start when H_fin is armed over an unverified layer.
   *
   * @param hFin H_fin as armed on this node
   * @throws IllegalStateException AERE-PQC-FIN-02
   */
  public static void verifyOrAbort(final long hFin) {
    final Optional<String> r = refusal(hFin, fromSystemConfig());
    if (r.isPresent()) {
      throw new IllegalStateException(r.get());
    }
  }

  /**
   * AERE-PQC-FIN-03: from H_fin an unsealed message has no author, so a node that seals (holds its
   * Falcon key; from H_k every registered validator must, stage 3b-ii) must seal all four messages at
   * or below H_fin, or it goes mute at H_fin while looking healthy: a loss of liveness, not safety.
   *
   * @param hFin H_fin, or {@link AerePqIdentity#NEVER}
   * @param signs whether this node seals (a reader does not)
   * @param attachCommit aere.falcon.attachBlock ({@link Long#MAX_VALUE} when unset)
   * @param attachProposal aere.pq.proposalPq.attachBlock
   * @param attachPrepare aere.pq.preparePq.attachBlock
   * @param attachRoundChange aere.pq.roundChangePq.attachBlock
   * @return the refusal, or empty
   */
  public static Optional<String> emissionRefusal(
      final long hFin,
      final boolean signs,
      final long attachCommit,
      final long attachProposal,
      final long attachPrepare,
      final long attachRoundChange) {
    if (hFin == AerePqIdentity.NEVER || !signs) {
      return Optional.empty();
    }
    final List<String> missing = new ArrayList<>();
    gate(missing, "aere.falcon.attachBlock", attachCommit, hFin);
    gate(missing, "aere.pq.proposalPq.attachBlock", attachProposal, hFin);
    gate(missing, "aere.pq.preparePq.attachBlock", attachPrepare, hFin);
    gate(missing, "aere.pq.roundChangePq.attachBlock", attachRoundChange, hFin);
    if (missing.isEmpty()) {
      return Optional.empty();
    }
    return Optional.of(
        "AERE-PQC-FIN-03: aere.pq.finalityBlock="
            + hFin
            + " makes an unsealed message authorless, and this node would not seal from H_fin: "
            + String.join(", ", missing)
            + ". It would go mute at H_fin. Arm them at or below H_fin, or unset H_fin, on every validator.");
  }

  private static void gate(final List<String> missing, final String property, final long h, final long hFin) {
    if (h < 0 || h == Long.MAX_VALUE) {
      missing.add(property + " unset");
    } else if (h > hFin) {
      missing.add(property + " armed above H_fin (" + h + ")");
    }
  }

  /**
   * Refuses to start when a sealing node would not seal every message from H_fin.
   *
   * @param hFin H_fin as armed on this node
   * @param signs whether this node seals
   * @param attachCommit commit attachment height
   * @param attachProposal proposal attachment height
   * @param attachPrepare prepare attachment height
   * @param attachRoundChange round-change attachment height
   * @throws IllegalStateException AERE-PQC-FIN-03
   */
  public static void verifyEmissionOrAbort(
      final long hFin,
      final boolean signs,
      final long attachCommit,
      final long attachProposal,
      final long attachPrepare,
      final long attachRoundChange) {
    final Optional<String> r =
        emissionRefusal(hFin, signs, attachCommit, attachProposal, attachPrepare, attachRoundChange);
    if (r.isPresent()) {
      throw new IllegalStateException(r.get());
    }
  }
}
