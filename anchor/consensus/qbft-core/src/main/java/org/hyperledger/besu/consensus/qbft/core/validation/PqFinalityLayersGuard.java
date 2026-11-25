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

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.LongPredicate;
import java.util.function.Supplier;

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

  /** 1(b): the confirmation that a chain armed H_fin before H_r (28001 and the rehearsal chains). */
  public static final String PROPERTY_ROUND_LATE_AFTER_FINALITY =
      "aere.pq.commitRoundBlock.lateAfterFinality";

  /** The environment form of {@link #PROPERTY_ROUND_LATE_AFTER_FINALITY}. */
  public static final String ENV_ROUND_LATE_AFTER_FINALITY =
      "AERE_PQ_COMMIT_ROUND_LATE_AFTER_FINALITY";

  /** The refusal code (FIN-04 in the project's numbering of the finality guards). */
  public static final String CODE_ROUND_02 = "AERE-PQC-ROUND-02";

  /** The chain on which the ROUND-02 confirmation is refused (H_r before H_fin there, section 2.4). */
  public static final long MAINNET_CHAIN_ID = 2800L;

  /**
   * AERE-PQC-ROUND-02 (1(b), section 2.3, beside FIN-02): from H_fin a COMMIT's author is the id of its
   * post-quantum seal's index, and below H_r that seal carries no round, so between H_fin and H_r the
   * round of a commit is bound by the ECDSA commit seal only (the gap A_q of D-470). A node with H_fin
   * set therefore refuses to start unless H_r is set at or below H_fin, or the operator confirms the
   * history with {@link #PROPERTY_ROUND_LATE_AFTER_FINALITY} EQUAL to H_fin (a value that names the
   * exact window, so a confirmation copied from another chain does not pass). Inert when H_fin is
   * unset: 2800 today, and every node whose H_fin is not armed, sees nothing (L1). The confirmation is
   * REFUSED on chain {@value #MAINNET_CHAIN_ID} (decision H14, review of step 4): there H_r comes before
   * H_fin (section 2.4), so a 2800 node with H_fin above H_r unset is a configuration error, never history.
   *
   * <p>This form judges the heights alone and does not know the anchor brake; the startup path calls the
   * form that takes the anchor configuration ({@link #verifyRoundOrAbort(long, PqAnchorConfig, long)}),
   * which is inert under the brake ({@link #roundGapClosedByEcdsaForm}, 2026-10-09).
   *
   * @param hFin H_fin, or {@link AerePqIdentity#NEVER}
   * @param hR H_r, or {@link AerePqIdentity#NEVER} (the same value as PqAnchorConfig.NEVER)
   * @param lateAfterFinality the raw confirmation, or null when unset
   * @param chainId the genesis chain id of this node
   * @return the refusal, or empty
   */
  public static Optional<String> roundRefusal(
      final long hFin, final long hR, final String lateAfterFinality, final long chainId) {
    if (hFin == AerePqIdentity.NEVER) {
      return Optional.empty();
    }
    if (hR != AerePqIdentity.NEVER && hR <= hFin) {
      return Optional.empty();
    }
    if (lateAfterFinality != null && !lateAfterFinality.isBlank() && chainId == MAINNET_CHAIN_ID) {
      return Optional.of(
          CODE_ROUND_02 + ": " + PROPERTY_ROUND_LATE_AFTER_FINALITY + " is set on chain " + MAINNET_CHAIN_ID
              + ", where H_r comes before H_fin; the confirmation is for 28001 and the rehearsal chains only."
              + " Set aere.pq.commitRoundBlock at or below aere.pq.finalityBlock=" + hFin);
    }
    if (lateAfterFinality != null && !lateAfterFinality.isBlank()) {
      final long confirmed;
      try {
        confirmed = Long.parseLong(lateAfterFinality.trim());
      } catch (final NumberFormatException e) {
        return Optional.of(
            CODE_ROUND_02 + ": " + PROPERTY_ROUND_LATE_AFTER_FINALITY + "='" + lateAfterFinality
                + "' is not a height; it must equal aere.pq.finalityBlock=" + hFin);
      }
      if (confirmed == hFin) {
        return Optional.empty();
      }
      return Optional.of(
          CODE_ROUND_02 + ": " + PROPERTY_ROUND_LATE_AFTER_FINALITY + "=" + confirmed
              + " does not name this chain's H_fin=" + hFin + "; it must be EQUAL to it");
    }
    return Optional.of(
        CODE_ROUND_02 + ": aere.pq.finalityBlock=" + hFin + " is armed and aere.pq.commitRoundBlock is "
            + (hR == AerePqIdentity.NEVER ? "unset" : "above it (" + hR + ")")
            + ": from H_fin a commit's author is its post-quantum seal, which below H_r carries no round,"
            + " so the round of a commit would be bound by ECDSA only. Set H_r at or below H_fin, or confirm"
            + " that history with " + PROPERTY_ROUND_LATE_AFTER_FINALITY + "=" + hFin + " (28001 and the"
            + " rehearsal chains, where H_fin came first).");
  }

  /**
   * Whether the ROUND-02 confirmation is what lets this node start (so the startup log can name the
   * window as history).
   *
   * @param hFin H_fin, or {@link AerePqIdentity#NEVER}
   * @param hR H_r, or {@link AerePqIdentity#NEVER}
   * @param lateAfterFinality the raw confirmation, or null
   * @param chainId the genesis chain id of this node
   * @return true when H_fin is set, H_r is unset or above it, and the confirmation equals H_fin
   */
  public static boolean roundLateConfirmed(
      final long hFin, final long hR, final String lateAfterFinality, final long chainId) {
    return hFin != AerePqIdentity.NEVER
        && (hR == AerePqIdentity.NEVER || hR > hFin)
        && lateAfterFinality != null
        && !lateAfterFinality.isBlank()
        && roundRefusal(hFin, hR, lateAfterFinality, chainId).isEmpty();
  }

  /**
   * The raw confirmation as this node's configuration carries it: the system property, else the
   * environment variable.
   *
   * @return the raw value, or null when neither is set
   */
  public static String lateAfterFinalityFromSystemConfig() {
    final String p = System.getProperty(PROPERTY_ROUND_LATE_AFTER_FINALITY);
    if (p != null && !p.isBlank()) {
      return p;
    }
    final String e = System.getenv(ENV_ROUND_LATE_AFTER_FINALITY);
    return e == null || e.isBlank() ? null : e;
  }

  /**
   * Whether the gap ROUND-02 guards cannot exist on this node BY THE BRAKE: the emergency brake {@code
   * aere.pq.anchor.disable} is in force (also when the rest of a braked configuration cannot be read:
   * the reader then carries {@link PqAnchorConfig#brakedNever}, flag included), so {@code
   * PqAnchorProducer.commitSealFormAt} gives {@code ECDSA_DIGEST} at every height.
   *
   * <p>THE BRAKE ONLY (2026-10-10, review of consensus M1). The step-11 form of 2026-10-09 answered
   * "{@code anchorConfig == null || !anchorConfig.everActive()}", that is the brake OR no anchor at
   * all, because the reader carried a braked configuration it could not read as {@code never(0)}, which
   * says "not braked". That also exempted a node whose anchor names were LOST from its options while
   * H_fin stayed armed (the family of the {@code grep -v} of 9 August): it started with a warning and
   * no code, where until then ROUND-02 refused it, and where the second client refuses it
   * ({@code AereCommitRoundConfig.Round02Refusal} is inert on its brake flag alone). This javadoc also
   * said the second client took "the same predicate (brake, or no anchor block)": it never did. Now the
   * reader carries the flag on the unreadable branch and the exception reads the flag only, in both
   * clients. {@code null} still counts as not in force (no caller passes it; the builder reads the
   * configuration once and hands the object in).
   *
   * <p>WHY THIS LIFTS ROUND-02 (1(b) step 11, 2026-10-09, nm-consens-02). ROUND-02 exists for the gap
   * A_q of D-470: from H_fin a commit's author is its post-quantum seal, and in the anchor form below
   * H_r that seal signs COMMIT-1, which carries no round. In the ECDSA_DIGEST form the post-quantum
   * commit seal signs the ECDSA committed-seal hash itself ({@code PqAnchorProducer.commitSealMessage}:
   * {@code Bytes32.wrap(commitHash)}), and that hash is ROUND-SPECIFIC (the round is in the header the
   * QBFT committed seal hashes; it is the hash {@code PqAnchorProducer} calls "round-specific"), so the
   * round of every commit stays bound and there is no A_q to guard. Without this, a braked 2800 node
   * whose H_fin is armed (from T4) and whose braked configuration carries no H_r (the brake reads no
   * H_r: {@code PqAnchorConfig.fromSystemConfiguration}) was REFUSED by ROUND-02: the brake could not
   * engage, and "a brake that can be refused is not a brake" (the reader's own rule). Parity: the second
   * client's ROUND-02 ({@code AereCommitRoundConfig.Round02Refusal}) takes the same exception on the same
   * predicate, the brake flag alone (2026-10-10: measured there by its probe R1bNM_BRAKE_ROUND02, which
   * also asks that a node without an anchor block and without the brake is refused).
   *
   * <p>What it does NOT make safe: a brake on ONE node. Its seals then sign a form the others do not
   * verify, so from H_fin its commits are expected to count for nothing on them (deduced from the code,
   * not measured on a network): a loss of liveness for that node, not of safety. The brake goes on
   * every node, as its runbook says.
   *
   * @param anchorConfig the anchor configuration this node runs with, as read at startup
   * @return true when the brake is in force on this node (null counts as such: no caller passes it)
   */
  public static boolean roundGapClosedByEcdsaForm(final PqAnchorConfig anchorConfig) {
    return anchorConfig == null || anchorConfig.disabled();
  }

  /**
   * ROUND-02 as a node judges it at startup: inert when {@link #roundGapClosedByEcdsaForm} (the
   * brake), otherwise {@link #roundRefusal(long, long, String, long)} with the H_r this configuration
   * carries.
   *
   * @param hFin H_fin, or {@link AerePqIdentity#NEVER}
   * @param anchorConfig the anchor configuration this node runs with (the object read at startup)
   * @param lateAfterFinality the raw confirmation, or null when unset
   * @param chainId the genesis chain id of this node
   * @return the refusal, or empty
   */
  public static Optional<String> roundRefusal(
      final long hFin,
      final PqAnchorConfig anchorConfig,
      final String lateAfterFinality,
      final long chainId) {
    if (roundGapClosedByEcdsaForm(anchorConfig)) {
      return Optional.empty();
    }
    return roundRefusal(hFin, anchorConfig.commitRoundBlock(), lateAfterFinality, chainId);
  }

  /**
   * Refuses to start on AERE-PQC-ROUND-02. Takes the anchor configuration itself, not its H_r (1(b)
   * step 11, 2026-10-09): the builder hands in the object it read, so the brake cannot be forgotten
   * between the reader and the guard; the form that took H_r alone was deleted, so no caller can reach
   * the guard without it.
   *
   * @param hFin H_fin as armed on this node
   * @param anchorConfig the anchor configuration this node runs with (the object read at startup)
   * @param chainId the genesis chain id of this node
   * @throws IllegalStateException AERE-PQC-ROUND-02
   */
  public static void verifyRoundOrAbort(
      final long hFin, final PqAnchorConfig anchorConfig, final long chainId) {
    final Optional<String> r =
        roundRefusal(hFin, anchorConfig, lateAfterFinalityFromSystemConfig(), chainId);
    if (r.isPresent()) {
      throw new IllegalStateException(r.get());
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

  /** AERE-PQC-E-01 (AIP-22 stage E, draft section 10.2, package E06, 2026-11-01). */
  public static final String CODE_E01 = AerePqEcdsaFree.CODE_E01;

  /**
   * AERE-PQC-E-01 (AIP-22 stage E, choice (b), draft section 10.2; package E06, written 2026-11-01): a node with H_e
   * ({@code aere.pq.ecdsaFreeBlock}) set refuses to start unless
   *
   * <ul>
   *   <li>H_e is ABOVE H_hdr (from H_hdr a header carries the proposer's post-quantum seal and no ECDSA committed seal,
   *       so from H_e a commit loses its ECDSA seal only where the header no longer needs it);
   *   <li>H_e is at or above H_fin (a message's author is the id of its verified post-quantum seal from H_fin);
   *   <li>H_e is at or above H_r (COMMIT-2 binds the round of a commit once the ECDSA commit seal is gone). This clause
   *       is INERT UNDER THE BRAKE, on the same predicate as the ROUND-02 exception, the brake flag alone ({@link
   *       #roundGapClosedByEcdsaForm}): a braked configuration carries no H_r, and the commit digest that the braked
   *       Falcon-512 commit seal signs binds the round too (10.2 (iii));
   *   <li>the post-quantum enforcement of the commit vote is armed at or below H_e: implied by AERE-PQC-FIN-02 with
   *       H_e at or above H_fin, so FIN-02 itself is called here (one rule, one place), not a second copy of it.
   * </ul>
   *
   * <p>There is no AERE-PQC-E-05 under (b) (10.2): a guard that refuses a braked node with H_e set would rest on the
   * false premise that the brake falls back to ECDSA, and "a brake that can be refused is not a brake". Under the brake
   * H_e is still read (from its own property, {@link AerePqEcdsaFree#configuredEcdsaFreeBlock}) and this guard judges
   * every clause but the H_r one. There is no AERE-PQC-E-03 either: what stage E adds to emission is chosen by the
   * message's height against H_e, with no arming property of its own (10.2).
   *
   * <p>With H_e unset the guard is inert and reads nothing (the layers are not even asked for): today's startup, byte
   * for byte.
   *
   * @param hE H_e, or {@link AerePqIdentity#NEVER}
   * @param hHdr H_hdr as armed on this node, or {@link AerePqIdentity#NEVER}
   * @param hFin H_fin as armed on this node, or {@link AerePqIdentity#NEVER}
   * @param anchorConfig the anchor configuration this node runs with (the object read once at startup)
   * @param layers the four seal layers as this node's configuration arms them (asked only when H_e is set)
   * @return the refusal, or empty
   */
  public static Optional<String> ecdsaFreeRefusal(
      final long hE,
      final long hHdr,
      final long hFin,
      final PqAnchorConfig anchorConfig,
      final Supplier<List<Layer>> layers) {
    if (hE == AerePqIdentity.NEVER) {
      return Optional.empty();
    }
    final List<String> missing = new ArrayList<>();
    if (hHdr == AerePqIdentity.NEVER) {
      missing.add("H_hdr (aere.pq.headerBlock) unset");
    } else if (hE <= hHdr) {
      missing.add("H_hdr=" + hHdr + " is not below it");
    }
    if (hFin == AerePqIdentity.NEVER) {
      missing.add("H_fin (aere.pq.finalityBlock) unset");
    } else if (hE < hFin) {
      missing.add("H_fin=" + hFin + " is above it");
    }
    if (!roundGapClosedByEcdsaForm(anchorConfig)) {
      final long hR = anchorConfig.commitRoundBlock();
      if (hR == PqAnchorConfig.NEVER) {
        missing.add("H_r (aere.pq.commitRoundBlock) unset");
      } else if (hE < hR) {
        missing.add("H_r=" + hR + " is above it");
      }
    }
    if (hFin != AerePqIdentity.NEVER) {
      final Optional<String> fin02 = refusal(hFin, layers.get());
      if (fin02.isPresent()) {
        missing.add(
            "the post-quantum enforcement of the commit vote is not armed at or below it (" + fin02.get() + ")");
      }
    }
    if (missing.isEmpty()) {
      return Optional.empty();
    }
    return Optional.of(
        CODE_E01
            + ": "
            + AerePqEcdsaFree.PROPERTY
            + "="
            + hE
            + " needs H_e > H_hdr, H_e >= H_fin, H_e >= H_r (the last inert under the anchor brake) and the commit vote's"
            + " post-quantum enforcement armed at or below it; not met: "
            + String.join(", ", missing)
            + ". Set the order on every node, or unset H_e on every node (never node by node).");
  }

  /** AERE-PQC-E-06 (2026-11-08, review of E07): H_e on a binary without every Besu package of stage E. */
  public static final String CODE_E06 = AerePqEcdsaFree.CODE_E06;

  /** The public test network, on which the rehearsal waiver of AERE-PQC-E-06 is refused like on 2800. */
  public static final long PUBLIC_TESTNET_CHAIN_ID = 28001L;

  /**
   * AERE-PQC-E-06 (AIP-22 stage E, choice (b); written 2026-11-08 for the review of E07, finding MEDIU 1): a node with H_e
   * set refuses to start unless this binary declares every Besu package of stage E that H_e depends on ({@link
   * AerePqEcdsaFree#STAGE_E_BESU_PACKAGES}, declared in ONE place, {@link AerePqEcdsaFree#PACKAGES_IN_THIS_BINARY}). Why: E07
   * makes the decoding refuse, from H_e, every Commit in today's form (AERE-E07-GRAMMAR on the commit seal field,
   * AERE-E07-SLOT without a wire seal), while a binary without E09 still EMITS today's form; a fleet of such binaries stops
   * at H_e. Without E11, H_e would start without the order of the checks of 10.8; without E13 and E14, without the per-peer
   * bound and without a way out of stage E.
   *
   * <p>A rehearsal chain may waive the refusal with {@link AerePqEcdsaFree#PROPERTY_REHEARSAL_PARTIAL}{@code =true}, to measure
   * the packages built so far; the waiver is itself REFUSED on chain {@value #MAINNET_CHAIN_ID}, on chain {@value
   * #PUBLIC_TESTNET_CHAIN_ID} and on a chain whose genesis names no chain id (0 or less): a value that cannot be judged is
   * never a pass.
   *
   * <p>With H_e unset the guard is inert and reads nothing (today's startup, byte for byte), whatever the waiver says.
   *
   * @param hE H_e, or {@link AerePqIdentity#NEVER}
   * @param chainId the genesis chain id of this node (0 when the genesis names none)
   * @param rehearsalPartial the raw value of {@link AerePqEcdsaFree#PROPERTY_REHEARSAL_PARTIAL}, or null when unset
   * @param declared the packages this binary declares ({@link AerePqEcdsaFree#PACKAGES_IN_THIS_BINARY} in production)
   * @return the refusal, or empty
   */
  public static Optional<String> stageEBinaryRefusal(
      final long hE, final long chainId, final String rehearsalPartial, final Set<String> declared) {
    if (hE == AerePqIdentity.NEVER) {
      return Optional.empty();
    }
    final List<String> missing = AerePqEcdsaFree.missingPackages(declared);
    if (missing.isEmpty()) {
      return Optional.empty();
    }
    final String gap =
        "missing "
            + String.join(", ", missing)
            + " (declared: "
            + String.join(", ", AerePqEcdsaFree.STAGE_E_BESU_PACKAGES.stream().filter(p -> !missing.contains(p)).toList())
            + ")";
    final boolean waived = rehearsalPartial != null && Boolean.parseBoolean(rehearsalPartial.trim());
    if (waived) {
      if (chainId == MAINNET_CHAIN_ID || chainId == PUBLIC_TESTNET_CHAIN_ID || chainId <= 0) {
        return Optional.of(
            CODE_E06
                + ": "
                + AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL
                + "=true is set on chain "
                + chainId
                + ", where it is refused (chains "
                + MAINNET_CHAIN_ID
                + " and "
                + PUBLIC_TESTNET_CHAIN_ID
                + ", and a genesis without a chain id, run H_e only on a binary that carries every Besu package of stage E);"
                + " this binary: "
                + gap
                + ".");
      }
      return Optional.empty();
    }
    return Optional.of(
        CODE_E06
            + ": "
            + AerePqEcdsaFree.PROPERTY
            + "="
            + hE
            + " is set, and this binary does not carry every Besu package of stage E that H_e depends on: "
            + gap
            + ". From H_e it would refuse every message in today's form while its emitter still sends that form (E09), and"
            + " without the order of the checks of 10.8 (E11): the chain would stop at H_e. Unset H_e on every node, or run a"
            + " binary that carries them all; a rehearsal chain may set "
            + AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL
            + "=true (refused on "
            + MAINNET_CHAIN_ID
            + " and "
            + PUBLIC_TESTNET_CHAIN_ID
            + ").");
  }
}
