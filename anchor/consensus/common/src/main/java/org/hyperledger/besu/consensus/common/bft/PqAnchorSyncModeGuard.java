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

import java.util.Locale;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE SINCRONIZARE (2026-08-02). Refuse to start when the V2 certificate anchor is configured and
 * this node is going to acquire its history through a sync mode whose header import path does not
 * run the block header validator at all.
 *
 * <p><b>The hole this closes, read in the source and not assumed.</b> On the SNAP path the backward
 * header pipeline ends in {@code
 * org.hyperledger.besu.ethereum.eth.sync.common.ImportHeadersStep}. That class takes a {@code
 * MutableBlockchain}, an anchor header and a pivot header, and nothing else: it holds no {@code
 * ProtocolSchedule}, no {@code ProtocolContext} and no {@code BlockHeaderValidator}. Its {@code
 * accept(List)} checks one thing, that the first header of the batch hashes to the parent hash the
 * previously imported child declared, and then calls {@code storeBlockHeaders} directly. There is no
 * {@code HeaderValidationMode} anywhere in the file. So every header between the checkpoint and the
 * pivot enters the database having been checked for hash chaining and for nothing else. No QBFT
 * rule runs on it: not the validator set rule, not the committed seals rule, and not either half of
 * the certificate anchor. Bodies and receipts below the pivot arrive through the same pipeline
 * family and are imported without executing the blocks.
 *
 * <p><b>Why refusal and not coverage.</b> Covering the SNAP header path properly means giving that
 * step a header validator and a parent for every header it imports. The backward pipeline does not
 * have the parent when it imports a header - the parent is downloaded in a later batch - so the
 * attached half of the anchor cannot run there at all, and the detached half would run against a
 * parent that is not yet known. Refusing to start is the only repair that is complete: it has no
 * window, no partial coverage and nothing for an operator to get subtly wrong. What it costs is
 * stated plainly rather than hidden: with the anchor armed, a new public node has to acquire the
 * chain by full sync.
 *
 * <p><b>Fail closed on the unknown.</b> A null, blank or unrecognised mode name aborts. A guard that
 * treats "I could not tell" as "probably fine" is the class of defect this whole programme exists to
 * remove.
 *
 * <p><b>Inert when the anchor is not configured.</b> With no {@code aere.pq.anchorBlock} this method
 * returns before it looks at the sync mode, so a binary carrying it behaves exactly as today on
 * chain 2800 as it stands, where the anchor is not configured on any node.
 */
public final class PqAnchorSyncModeGuard {

  private static final Logger LOG = LoggerFactory.getLogger(PqAnchorSyncModeGuard.class);

  /** The stable machine-readable code emitted when this guard refuses to start a node. */
  public static final String CODE = "AERE-PQC-SYNC-MODE-01";

  /** The only sync mode whose import path runs the block header validator on every block. */
  public static final String REQUIRED_MODE = "FULL";

  private PqAnchorSyncModeGuard() {}

  /**
   * Refuse to start when the anchor is armed and the sync mode bypasses header validation.
   *
   * <p>Call this exactly once during node startup, from a point where a chain head already exists
   * and before the network and the consensus state machine are started, so that a refusal is a clean
   * refusal to start rather than a mid-flight halt.
   *
   * @param syncModeName the configured sync mode, as its enum name; null or blank aborts
   * @param anchorConfig the height-indexed certificate-anchor configuration; a null or never-active
   *     configuration makes this method a no-op
   * @throws FalconSealSupport.ActivationConfigException when the anchor is armed and the sync mode
   *     is anything other than {@value #REQUIRED_MODE}
   */
  public static void verifySyncModeOrAbort(
      final String syncModeName, final PqAnchorConfig anchorConfig) {

    if (anchorConfig == null || !anchorConfig.everActive() || anchorConfig.disabled()) {
      LOG.debug(
          "AERE PQ ANCHOR: sync-mode guard inert, the certificate anchor is not armed on this node.");
      return;
    }

    final String mode =
        syncModeName == null ? "" : syncModeName.trim().toUpperCase(Locale.ROOT);

    if (REQUIRED_MODE.equals(mode)) {
      LOG.info(
          "AERE PQ ANCHOR: sync mode is {} and the certificate anchor is armed at H={}. Every header "
              + "this node imports goes through the block header validator, so both halves of the "
              + "anchor apply to synced history as well as to proposed blocks.",
          mode,
          anchorConfig.anchorBlock());
      return;
    }

    throw new FalconSealSupport.ActivationConfigException(
        FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
        CODE,
        "AERE PQ ANCHOR: REFUSING TO START (fail-closed). The V2 certificate anchor is armed at "
            + "H="
            + anchorConfig.anchorBlock()
            + " but --sync-mode is "
            + (mode.isEmpty() ? "(null or blank)" : mode)
            + ", not "
            + REQUIRED_MODE
            + ". WHAT THIS MEANS: outside "
            + REQUIRED_MODE
            + " sync, history is acquired through the backward header pipeline, which ends in "
            + "ImportHeadersStep. That step holds no ProtocolSchedule and no BlockHeaderValidator; "
            + "it checks that each batch of headers hash-chains onto the child already imported and "
            + "then writes them straight to storage. No HeaderValidationMode appears in that file. "
            + "So the anchor digest rule and the anchor seals rule would both be skipped for every "
            + "block between the checkpoint and the pivot, and this node would accept, as its own "
            + "history, blocks whose certificates were stripped or swapped in flight. A defence that "
            + "does not apply to a node that is syncing is missing exactly when it matters, because "
            + "that is the moment a node takes history from strangers. WHAT TO DO: start this node "
            + "with --sync-mode="
            + REQUIRED_MODE
            + ". To start it unchanged for diagnosis, unset aere.pq.anchorBlock; the anchor rules "
            + "are then inert and this node enforces nothing.");
  }
}
