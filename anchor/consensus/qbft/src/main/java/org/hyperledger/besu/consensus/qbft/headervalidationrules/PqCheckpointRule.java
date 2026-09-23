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

import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.AttachedBlockHeaderValidationRule;

import java.util.Collections;
import java.util.NavigableMap;
import java.util.TreeMap;

import com.google.common.base.Splitter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE AIP-22 stage 4 (plan 9.6.7 point iv): the CHECKPOINT, which is how the weak subjectivity of a
 * finality gadget is handled, stated publicly rather than hidden. A node that synchronises from
 * genesis without other knowledge can be handed, by an eclipsing neighbour, a fork that ends before
 * the first certified anchor; it can never reach the honest chain's height with valid certificates,
 * but the eclipsed node does not know that height. Given a recent anchor from outside (height and
 * block hash, from the published registry epoch or from its operator), it refuses any header at that
 * height with another hash, so every chain it accepts runs through the checkpoint, and a rewrite at
 * any height below it would have to reproduce every certificate above.
 *
 * <p>{@code aere.pq.checkpoint=<height>:<block hash>[,<height>:<block hash>...]}. Unset or blank:
 * inert (every header passes), which is every chain as it stands. A value it cannot parse refuses at
 * load (AERE-PQC-CHECKPOINT-01), never silently degrades to "no checkpoint". ATTACHED, so it runs at
 * import under SKIP_DETACHED, the mode full sync imports with (the same reason R1A exists).
 */
public class PqCheckpointRule implements AttachedBlockHeaderValidationRule {

  /** The system property that names the checkpoints. */
  public static final String PROPERTY = "aere.pq.checkpoint";

  private static final Logger LOG = LoggerFactory.getLogger(PqCheckpointRule.class);

  private final NavigableMap<Long, Hash> checkpoints;

  /**
   * A rule over the given checkpoints (height to block hash).
   *
   * @param checkpoints the checkpoints; empty means inert
   */
  public PqCheckpointRule(final NavigableMap<Long, Hash> checkpoints) {
    this.checkpoints = Collections.unmodifiableNavigableMap(new TreeMap<>(checkpoints));
  }

  /**
   * The rule configured on this node by {@link #PROPERTY}.
   *
   * @return the rule
   */
  public static PqCheckpointRule fromSystemConfiguration() {
    return new PqCheckpointRule(parse(System.getProperty(PROPERTY)));
  }

  /**
   * The checkpoints named by this node's configuration.
   *
   * @return height to block hash, empty when unset
   */
  public NavigableMap<Long, Hash> checkpoints() {
    return checkpoints;
  }

  /**
   * Parses {@code <height>:<block hash>[,...]}; fail-closed on anything malformed.
   *
   * @param value the property value, possibly null
   * @return height to block hash
   */
  static NavigableMap<Long, Hash> parse(final String value) {
    final TreeMap<Long, Hash> m = new TreeMap<>();
    if (value == null || value.isBlank()) {
      return m;
    }
    for (final String part : Splitter.on(',').trimResults().omitEmptyStrings().split(value)) {
      final int c = part.indexOf(':');
      if (c <= 0) {
        throw new IllegalArgumentException(
            "AERE-PQC-CHECKPOINT-01: " + PROPERTY + " entry '" + part + "' is not <height>:<block hash>");
      }
      final long height;
      final Hash hash;
      try {
        height = Long.parseLong(part.substring(0, c).trim());
        hash = Hash.fromHexString(part.substring(c + 1).trim());
      } catch (final RuntimeException e) {
        throw new IllegalArgumentException(
            "AERE-PQC-CHECKPOINT-01: " + PROPERTY + " entry '" + part + "' is not <height>:<32-byte block hash>", e);
      }
      if (height < 1) {
        throw new IllegalArgumentException(
            "AERE-PQC-CHECKPOINT-01: " + PROPERTY + " height " + height + " must be at least 1");
      }
      if (m.put(height, hash) != null) {
        throw new IllegalArgumentException(
            "AERE-PQC-CHECKPOINT-01: " + PROPERTY + " names height " + height + " twice");
      }
    }
    return m;
  }

  @Override
  public boolean validate(
      final BlockHeader header, final BlockHeader parent, final ProtocolContext protocolContext) {
    final Hash want = checkpoints.get(header.getNumber());
    if (want == null || want.equals(header.getHash())) {
      return true;
    }
    LOG.warn(
        "AERE-PQC-CHECKPOINT-02: block {} has hash {} but this node's checkpoint at that height is {}; REFUSED (a chain that does not run through the checkpoint is never adopted)",
        header.getNumber(),
        header.getHash(),
        want);
    return false;
  }
}
