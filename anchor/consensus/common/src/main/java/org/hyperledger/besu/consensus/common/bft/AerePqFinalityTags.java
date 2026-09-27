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
 * <p><b>The rule.</b> {@code finalized} and {@code safe} name the last block COVERED BY A VALID ANCHOR
 * CERTIFICATE: when a canonical head at an anchor height carries a certificate, the anchor's PARENT
 * becomes finalized (the certificate's K seals sign the parent's commit message, AIP-15, and R1/R2 have
 * already refused the header if that certificate does not bind or does not verify). Between anchors
 * the tags do not move. A forged between-anchor block can therefore never be reported final: it is
 * never an anchor's certified parent. This is exactly the finality AIP-22 section 1 defines ("the
 * finality of the block is established only by the covering anchor"), exposed on the API the world
 * already reads.
 *
 * <p><b>What it deliberately does NOT do.</b> It does not touch fork-choice, block validity or import:
 * nothing here can stop the chain or refuse a block, and a node that lags still catches up exactly as
 * before. It only writes the two tags, monotonically: a later event can only move them forward. If a
 * canonical reorg ever drops below the finalized block (which would mean K validators signed two
 * conflicting anchors, outside this rule's adversary), it is logged as {@code AERE-PQC-FIN-01} at
 * ERROR and the tags are left where they were, never moved back in silence.
 *
 * <p><b>At startup</b> the tags are initialised by scanning back from the head to the most recent
 * anchor height that carries a certificate (at most two intervals), so a freshly started node answers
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
  private final Predicate<BlockHeader> carriesCertificate;
  private final AtomicLong finalizedNumber = new AtomicLong(-1L);

  AerePqFinalityTags(
      final PqAnchorConfig config,
      final MutableBlockchain blockchain,
      final Predicate<BlockHeader> carriesCertificate) {
    this.config = config;
    this.blockchain = blockchain;
    this.carriesCertificate = carriesCertificate;
  }

  /**
   * Install the tags on a blockchain: initialise from the current head, then follow every block added.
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
    final AerePqFinalityTags tags = new AerePqFinalityTags(config, blockchain, carriesCertificate);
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
   * @param extraData the decoded BFT extra data of the header
   * @return true when the header carries a (v1 or v2) anchor certificate
   */
  public static boolean carriesCertificate(final BftExtraData extraData) {
    return !extraData.getFalconSeals().isEmpty() || !extraData.getHybridSeals().isEmpty();
  }

  /** Scan back from the head, at most two anchor intervals, to the last certified anchor. */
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
      if (header.isPresent() && carriesCertificate.test(header.get())) {
        set(header.get().getParentHash(), h - 1L, "startup scan");
        return;
      }
    }
    LOG.info(
        "AERE PQ FINALITY (B1): no certified anchor between {} and the head {}; finalized/safe stay "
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
                + "Finality tags are NOT moved back. Under the anchor rules this needs K validators to "
                + "have certified two conflicting anchors; investigate before anything else.",
            CODE_REORG_BELOW_FINALIZED,
            header.getNumber(),
            ancestor.get().getNumber(),
            finalizedNumber.get());
      }
    }
    final long h = header.getNumber();
    if (config.anchorAppliesAt(h) && carriesCertificate.test(header)) {
      set(header.getParentHash(), h - 1L, "anchor " + h);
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
        "AERE PQ FINALITY (B1): finalized/safe = {} ({}), covered by the certificate of {}.",
        finalNumber,
        finalHash,
        why);
  }
}
