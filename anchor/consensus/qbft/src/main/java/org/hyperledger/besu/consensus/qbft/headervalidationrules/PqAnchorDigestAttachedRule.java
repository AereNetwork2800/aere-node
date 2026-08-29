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
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.AttachedBlockHeaderValidationRule;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * R1A: the anchor digest rule again, on the ATTACHED side of the validator.
 *
 * <p><b>Why a second copy of a rule that already exists.</b> {@link PqAnchorDigestRule} is DETACHED.
 * Besu decides which rules run from the {@code HeaderValidationMode}, and the two facts that matter
 * were measured, not assumed:
 *
 * <ul>
 *   <li>{@code HeaderValidationMode.SKIP_DETACHED} keeps exactly the rules for which {@code
 *       isDetachedSupported()} is false. That is the mode {@code FullImportBlockStep} passes to
 *       {@code BlockImporter.importBlock} for every block acquired by full sync. So a detached rule
 *       does NOT run at import.
 *   <li>{@code DETACHED_ONLY}, the mode under which a detached rule does run during download, is
 *       applied by {@code DownloadHeaderSequenceTask} and therefore only on ranges that {@code
 *       SyncTargetRange.hasEnd()} reports as closed. The open-ended range at the tip of a recovery
 *       took the other branch of {@code DownloadHeadersStep} and was validated by nothing.
 * </ul>
 *
 * <p>Together those two facts left a hole of the last {@code downloader-header-request-size} minus
 * one blocks, 199 by default, of every catch-up: on those the certificate binding was checked by no
 * rule at all. A node that had been down for under about 103 seconds recovered its entire gap
 * through that window. This rule closes it from the other side: since it is ATTACHED it survives
 * {@code SKIP_DETACHED}, so the binding is now enforced on every block that enters the database, by
 * whichever path it arrived.
 *
 * <p><b>It is the same verdict, not a second opinion.</b> The check is delegated to the one {@link
 * PqAnchorDigestRule} instance rather than reimplemented, so there is exactly one definition of the
 * anchor digest and no way for the two paths to drift apart. The delegate ignores its {@code parent}
 * argument entirely - the digest is computed from {@code header.getParentHash()}, {@code
 * header.getNumber() - 1}, the configured chain id and element 6 of the header's own extraData - so
 * running it from an attached position is not merely permissible, it is the same pure function of
 * the same header.
 *
 * <p><b>Deliberately NOT in light validation.</b> {@link PqAnchorDigestRule} already covers every
 * light mode. Returning false here keeps this rule out of proposal-time validation and confines it
 * to {@code FULL} and {@code SKIP_DETACHED}, which is the import path. That is the smallest change
 * that closes the hole, and it means the cost added to a path that was already paying for the check
 * is nil.
 *
 * <p><b>Inactive below H.</b> The delegate's height gate is its first statement, before any decode,
 * so below the activation height this rule is one virtual call and a comparison. A binary carrying
 * it behaves exactly as today on the whole existing chain.
 */
public class PqAnchorDigestAttachedRule implements AttachedBlockHeaderValidationRule {

  private static final Logger LOG = LoggerFactory.getLogger(PqAnchorDigestAttachedRule.class);

  private final PqAnchorConfig config;
  private final PqAnchorDigestRule delegate;

  /**
   * Instantiates the attached half of the anchor digest rule.
   *
   * @param config the height-indexed activation configuration
   */
  public PqAnchorDigestAttachedRule(final PqAnchorConfig config) {
    this.config = config;
    this.delegate = new PqAnchorDigestRule(config);
  }

  @Override
  public boolean validate(
      final BlockHeader header, final BlockHeader parent, final ProtocolContext protocolContext) {
    final boolean ok = delegate.validate(header, parent);
    if (!ok) {
      // The delegate has already logged WHY. This line exists so that the path can be told apart in
      // a log: a rejection carrying R1A was caught while the block was being imported, which is the
      // window that used to be open, whereas R1 alone means it was caught while headers were being
      // downloaded.
      LOG.warn(
          "AERE PQ ANCHOR (R1A): block {} REJECTED on the ATTACHED path. This is the import-time "
              + "copy of the digest binding; it is what catches a stripped or swapped certificate "
              + "on the open-ended range at the tip of a sync, which detached validation never "
              + "reaches.",
          header.getNumber());
    }
    return ok;
  }

  @Override
  public boolean includeInLightValidation() {
    return false;
  }

  @Override
  public String toString() {
    return "PqAnchorDigestAttached(attached, not-light, "
        + (config.everActive() ? "H=" + config.anchorBlock() : "INACTIVE")
        + ")";
  }
}
