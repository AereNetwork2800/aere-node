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

import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.BlockAddedEvent;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
// in this Besu base (26.4.0-dev, d2032017b) the event type enum lives in the plugin API, not nested in BlockAddedEvent
// (measured 2026-09-26: "cannot find symbol EventType in class BlockAddedEvent" on the first harness run)
import org.hyperledger.besu.plugin.data.AddedBlockContext.EventType;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.function.Predicate;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-412 Rule B1 (2026-09-26): the post-quantum FINALITY TAGS.
 *
 * <p><b>What this closes, read in the code and measured on the chain.</b> From AIP-22 stage 5 a valid
 * between-anchor header carries only the proposer's Falcon-512 seal, so a single validator key can
 * forge a header a reader imports as valid and, if that reader is syncing or eclipsed, adopts as its
 * canonical tip (D-412, corrected severity). Such a forged tail is bounded: at the next anchor height
 * {@code PqAnchorSealsRule} (R2, FULL validation, which {@code PqAnchorSyncModeGuard} makes the only
 * sync mode) requires K distinct valid Falcon-512 seals over the parent's commit message, which one key
 * cannot produce, so the tail dies within one anchor interval. What remains is that the reader's
 * {@code latest} can transiently name a forged block, and a consumer who asks for {@code finalized} or
 * {@code safe} - the tags bridges, exchanges and rollups use - received, on every node of chain 2800 and
 * 28001 measured 2026-09-26, the error {@code Unknown block}: QBFT never sets them.
 *
 * <p><b>The rule.</b> {@code finalized} and {@code safe} name the last block that a canonical anchor's
 * certificate DECIDES, as {@link AereCertifiedDecision#decidedBy} answers it (the one place, read by
 * the decided head too). Below H_hdr that is the anchor's PARENT (the anchor's header carries the ECDSA
 * committed seals of one round, checked at import). From H_hdr it is the anchor's GRANDPARENT, and only
 * on f + 1 re-verified seals of distinct members of the set that decides the parent, with the parent at
 * or above H_ev (AERE-Q3-BUNIC, teza Q3, D-470, 2026-10-01): the post-quantum commit seal carries no
 * round, so K seals over the parent never showed that the parent was decided (Teorema 1, measured by
 * AereRoundFreeCertificateTest), and until that day this rule named the parent above H_hdr too.
 * From H_r (1(b), 2026-10-01) the v3 certificate binds the round, and a quorum of one round over the
 * parent names the PARENT again (AERE-R1B-PARINTE-Q, {@link AereCertifiedDecision}).
 * Between anchors the tags do not move. A forged between-anchor block can therefore never be reported
 * final. On a chain where H_hdr is below H_ev (28001, rep28098) the tags do not move on anchors between
 * the two, since nothing there proves the grandparent.
 *
 * <p><b>What it deliberately does NOT do.</b> It does not touch fork-choice, block validity or import:
 * nothing here can stop the chain or refuse a block, and a node that lags still catches up exactly as
 * before. It only writes the two tags, monotonically: a later event can only move them forward. If a
 * canonical reorg ever drops below the finalized block (which would mean that a block this rule took
 * as decided was not: more than f faulty validators, outside this rule's adversary; NOT "K validators
 * signed twice": an honest validator may sign the round-free seal of two blocks at one height; from
 * H_r the seal names its round, and an honest validator commits at most one block per round, so a
 * quorum of one round over two blocks at one height means more than f equivocators), it is logged as
 * {@code AERE-PQC-FIN-01} at ERROR and the tags are left where they were, never moved back in silence.
 *
 * <p><b>At startup</b> the tags are initialised by scanning back from the head to the most recent
 * anchor whose certificate decides a block (at most two intervals), so a freshly started node answers
 * {@code finalized} before it imports its next anchor.
 *
 * <p>Inert on a chain where the anchor was never active (the node never installs it); inert below
 * the activation height (no anchor height applies there). Stated, not measured here: the behaviour on
 * the live fleet, which is the rehearsal's job.
 */
public final class AerePqFinalityTags {

  private static final Logger LOG = LoggerFactory.getLogger(AerePqFinalityTags.class);

  /** Logged when a canonical reorg would move finality backwards; the tags are not moved. */
  public static final String CODE_REORG_BELOW_FINALIZED = "AERE-PQC-FIN-01";

  private final PqAnchorConfig config;
  private final MutableBlockchain blockchain;
  private final Function<BlockHeader, Optional<AereDecidedHead.Decided>> decision;
  private final AtomicLong finalizedNumber = new AtomicLong(-1L);

  AerePqFinalityTags(
      final PqAnchorConfig config,
      final MutableBlockchain blockchain,
      final Function<BlockHeader, Optional<AereDecidedHead.Decided>> decision) {
    this.config = config;
    this.blockchain = blockchain;
    this.decision = decision;
  }

  /**
   * Install the tags on a blockchain, the PARENT of a certified anchor taken as decided: the form below
   * H_hdr, kept for the step-2 proofs of the rule's mechanics. A node installs {@link #installDecided}
   * with {@link AereCertifiedDecision} (teza Q3, 2026-10-01).
   *
   * @param config the anchor configuration (activation height, interval schedule)
   * @param blockchain the chain whose finalized/safe tags are written
   * @param carriesCertificate whether a header carries a (validated) anchor certificate
   * @return the installed instance, for inspection
   */
  public static AerePqFinalityTags install(
      final PqAnchorConfig config,
      final MutableBlockchain blockchain,
      final Predicate<BlockHeader> carriesCertificate) {
    return installDecided(
        config,
        blockchain,
        h ->
            carriesCertificate.test(h)
                ? Optional.of(new AereDecidedHead.Decided(h.getNumber() - 1L, h.getParentHash()))
                : Optional.empty());
  }

  /**
   * Install the tags on a blockchain: initialise from the current head, then follow every block added.
   * The tag is what {@code decision} answers for a canonical anchor (AERE-Q3-BUNIC: the node passes
   * {@link AereCertifiedDecision#over}, the same answer the decided head takes for Q3).
   *
   * @param config the anchor configuration (activation height, interval schedule)
   * @param blockchain the chain whose finalized/safe tags are written
   * @param decision the block a stored anchor's certificate decides, empty when none
   * @return the installed instance, for inspection
   */
  public static AerePqFinalityTags installDecided(
      final PqAnchorConfig config,
      final MutableBlockchain blockchain,
      final Function<BlockHeader, Optional<AereDecidedHead.Decided>> decision) {
    final AerePqFinalityTags tags = new AerePqFinalityTags(config, blockchain, decision);
    tags.initialiseFromHead();
    blockchain.observeBlockAdded(tags::onBlockAdded);
    return tags;
  }

  /** The height currently reported as finalized, or -1 when none has been set by this rule. */
  public long finalizedNumber() {
    return finalizedNumber.get();
  }

  /**
   * Whether a decoded header carries an anchor certificate. A header carries the v1 Falcon list OR
   * the v2 scheme-tagged certificate, never both ({@link BftExtraData}), and from AIP-22 stage 5
   * every anchor carries the v2 certificate while {@code getFalconSeals()} is empty. So a predicate
   * that only looked at the v1 list ({@code getFalconSeals()}) never fired on a stage-5 chain -
   * measured 2026-09-26 on the rep28098 rehearsal, where {@code finalized} stayed 0 while the chain
   * ran past certified anchors 1920 and 1952. Both fields are checked here, in one place both the
   * controller and the test read, so the two cannot drift.
   *
   * <p>From H_r (1(b), 2026-10-01) the v3 certificate keeps its rows in the same scheme-tagged list
   * (the round lives in {@link BftExtraData#getCertificateRound()}), so this predicate sees it with no
   * new branch; the EMPTY v3 certificate (K_eff = 0, decision H5) answers false, which is right: it
   * proves nothing. Probed on a decoded v3 header by {@code AerePqFinalityTagsV3Test}, so a future
   * change of where the v3 rows live cannot make B1 go silent unseen (D-398).
   *
   * @param extraData the decoded BFT extra data of the header
   * @return true when the header carries a non-empty (v1, v2 or v3) anchor certificate
   */
  public static boolean carriesCertificate(final BftExtraData extraData) {
    return !extraData.getFalconSeals().isEmpty() || !extraData.getHybridSeals().isEmpty();
  }

  /** Scan back from the head, at most two anchor intervals, to the last anchor that decides a block. */
  void initialiseFromHead() {
    final BlockHeader head = blockchain.getChainHeadHeader();
    if (head == null) {
      return;
    }
    final long top = head.getNumber();
    final long floor = Math.max(0L, top - 2L * Math.max(1, config.intervalAt(top)));
    for (long h = top; h >= floor; h--) {
      if (!config.anchorAppliesAt(h)) {
        continue;
      }
      final Optional<BlockHeader> header = blockchain.getBlockHeader(h);
      final Optional<AereDecidedHead.Decided> decided =
          header.isPresent() ? decision.apply(header.get()) : Optional.empty();
      if (decided.isPresent()) {
        set(decided.get().hash(), decided.get().number(), "startup scan, anchor " + h);
        return;
      }
    }
    LOG.info(
        "AERE PQ FINALITY (B1): no anchor that decides a block between {} and the head {}; finalized/safe stay "
            + "unset until the next anchor is imported.",
        floor,
        top);
  }

  /**
   * Follow a block added to the chain.
   *
   * @param event the event
   */
  void onBlockAdded(final BlockAddedEvent event) {
    if (event == null || !event.isNewCanonicalHead()) {
      return;
    }
    final BlockHeader header = event.getHeader();
    if (header == null) {
      return;
    }
    if (event.getEventType() == EventType.CHAIN_REORG && finalizedNumber.get() >= 0) {
      final Hash ancestorHash = event.getCommonAncestorHash();
      final Optional<BlockHeader> ancestor =
          ancestorHash == null ? Optional.empty() : blockchain.getBlockHeader(ancestorHash);
      if (ancestor.isPresent() && ancestor.get().getNumber() < finalizedNumber.get()) {
        LOG.error(
            "{}: a canonical reorg to {} (common ancestor {}) went BELOW the finalized block {}. "
                + "Finality tags are NOT moved back. A block taken as decided by a certificate was not: "
                + "that needs more than f faulty validators; investigate before anything else.",
            CODE_REORG_BELOW_FINALIZED,
            header.getNumber(),
            ancestor.get().getNumber(),
            finalizedNumber.get());
      }
    }
    final long h = header.getNumber();
    if (config.anchorAppliesAt(h)) {
      // AERE-Q3-BUNIC (teza Q3, D-470, 2026-10-01): what the certificate decides, not its parent
      final Optional<AereDecidedHead.Decided> decided = decision.apply(header);
      if (decided.isPresent()) {
        set(decided.get().hash(), decided.get().number(), "anchor " + h);
      }
    }
  }

  private void set(final Hash finalHash, final long finalNumber, final String why) {
    if (finalNumber <= finalizedNumber.get()) {
      return; // monotonic: never backwards, never twice for the same height
    }
    blockchain.setFinalized(finalHash);
    blockchain.setSafeBlock(finalHash);
    finalizedNumber.set(finalNumber);
    LOG.info(
        "AERE PQ FINALITY (B1): finalized/safe = {} ({}), decided by the certificate of {}.",
        finalNumber,
        finalHash,
        why);
  }
}
