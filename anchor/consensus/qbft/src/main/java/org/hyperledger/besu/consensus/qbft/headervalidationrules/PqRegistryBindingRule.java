/*
 * Copyright contributors to Besu / Aere Network.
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

import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.DetachedBlockHeaderValidationRule;

/**
 * REGISTRY BINDING, the PER-BLOCK half.
 *
 * <p><b>The hole this closes, stated as the measurement that found it.</b> The startup guard asks
 * "does the registry on this node match what genesis requires" exactly once, against the chain head
 * that existed when the process started. {@code config.pqRegistryHash} is a SCHEDULE, so it can have
 * a second entry: a key rotation, or a validator-set change that re-anchors the manifest. A node
 * that was already running when such a height passes underneath it is never asked the question
 * again. It keeps verifying certificates against a registry the chain has moved off, and it keeps
 * reporting itself healthy while it does so. That is the same defect the startup guard exists to
 * remove, arriving through a different door, and the guard's own honest-limits note said so in
 * writing: "the guard runs at startup; it cannot stop a node that is already running when a rotation
 * height passes underneath it."
 *
 * <p><b>Why a header rule and not a background timer.</b> A timer would have to invent its own
 * notion of "the current height" and its own reaction, and would be a second, drifting source of
 * truth about a consensus question. This rule is asked exactly once per header, by the code that
 * already decides whether a header may enter this node's chain, and it answers with the same
 * function the startup guard uses, over the same loaded registry object. There is one decision and
 * one implementation of it.
 *
 * <p><b>What it does on mismatch, and why refusing is the fail-closed direction.</b> It returns
 * false, so the header is not imported, and {@code FalconSealSupport} emits one complete ERROR line
 * per height naming the hash required, the height it is required from, the hash found, the file in
 * use and a fingerprint per registry row. Refusing looks harsh, and the alternative is worse: a node
 * that imports a header whose certificate it cannot correctly verify has asserted a check it did not
 * perform, which is precisely the behaviour the whole registry-binding repair exists to remove.
 * Stopping at the first header past the rotation, loudly, is recoverable in one restart; importing
 * 200,000 blocks under the wrong registry is not.
 *
 * <p><b>Inert unless somebody armed it, three times over.</b> The rule returns true when the startup
 * guard never ran on this node, when genesis carries no {@code config.pqRegistryHash} at all, and at
 * every height below the schedule's first entry. Chain 2800 as it stands today satisfies all three:
 * its genesis has no such key, measured on the live genesis file. So a binary carrying this rule
 * validates the existing 11.8 million blocks exactly as today.
 *
 * <p><b>DETACHED. And the light-validation flag does NOT keep it off the sync path - that claim
 * was here and it was wrong.</b> Detached because the question is about this node's configuration
 * at a height, not about the parent header. {@code includeInLightValidation()} returns false below,
 * and the sentence that used to stand here said that this kept the rule away from a node that is
 * fast-syncing headers. READ IN UPSTREAM BESU, and it does not:
 * {@code BlockHeaderValidator.validateHeader} filters on {@code Rule::isDetachedSupported} alone
 * for {@code DETACHED_ONLY}; only the three LIGHT modes consult {@code includeInLightValidation}.
 * {@code DETACHED_ONLY} is exactly the mode {@code DownloadHeaderSequenceTask} validates
 * closed-ended header ranges under, so this rule DOES run on the header-download path.
 *
 * <p>What that means, stated no further than it was checked: a syncing node whose registry does not
 * satisfy the entry active at a height inside a downloaded range fails that whole range, and
 * upstream treats a failed range as a bad peer. Whether that costs the node its peer table, and
 * what it looks like when every honest peer serves the same headers, is NOT MEASURED.
 *
 * <p>The startup guard is what covers a node at the moment it is configured to matter, and since
 * AERE CONSENS-LENS (2026-08-02) it asks about chainHead + 1, i.e. about the same height this rule
 * will be asked about first. Before that change the two disagreed by one block, and that one block
 * was a permanent chain stop at any scheduled rotation.
 */
public class PqRegistryBindingRule implements DetachedBlockHeaderValidationRule {

  /** Default constructor. */
  public PqRegistryBindingRule() {}

  @Override
  public boolean validate(final BlockHeader header, final BlockHeader parent) {
    return FalconSealSupport.instance().registryBindingSatisfiedAt(header.getNumber());
  }

  @Override
  public boolean includeInLightValidation() {
    return false;
  }
}
