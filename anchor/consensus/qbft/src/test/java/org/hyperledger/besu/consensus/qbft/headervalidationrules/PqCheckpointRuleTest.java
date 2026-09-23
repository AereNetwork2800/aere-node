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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.util.TreeMap;

import org.junit.jupiter.api.Test;

/**
 * AIP-22 stage 4: the checkpoint rule. At the checkpoint height only the checkpoint's hash passes;
 * every other height passes; unset is inert; a malformed value refuses at load with its reason. The
 * negative control of the runner plants "never refuse" at run time and turns the refusal probe red.
 */
class PqCheckpointRuleTest {

  private static BlockHeader header(final long number, final long timestamp) {
    return new BlockHeaderTestFixture().number(number).timestamp(timestamp).buildHeader();
  }

  @Test
  void atTheCheckpointHeightOnlyTheCheckpointHashPassesAndAnotherHashIsRefused() {
    final BlockHeader honest = header(2048, 1000);
    final BlockHeader fork = header(2048, 1001);
    assertThat(fork.getHash()).isNotEqualTo(honest.getHash());
    final TreeMap<Long, Hash> cp = new TreeMap<>();
    cp.put(2048L, honest.getHash());
    final PqCheckpointRule rule = new PqCheckpointRule(cp);
    assertThat(rule.validate(honest, null, null)).isTrue();
    assertThat(rule.validate(fork, null, null)).isFalse();
    // other heights are not judged by the checkpoint
    assertThat(rule.validate(header(2047, 999), null, null)).isTrue();
    assertThat(rule.validate(header(2049, 1002), null, null)).isTrue();
  }

  @Test
  void unsetIsInertAndTheParserReadsSeveralCheckpoints() {
    final PqCheckpointRule inert = new PqCheckpointRule(PqCheckpointRule.parse(null));
    assertThat(inert.checkpoints()).isEmpty();
    assertThat(inert.validate(header(2048, 1001), null, null)).isTrue();
    assertThat(PqCheckpointRule.parse("  ")).isEmpty();
    final String h1 = header(10, 1).getHash().toHexString();
    final String h2 = header(20, 2).getHash().toHexString();
    assertThat(PqCheckpointRule.parse("10:" + h1 + ", 20:" + h2)).hasSize(2).containsKeys(10L, 20L);
  }

  @Test
  void aMalformedValueRefusesAtLoadWithItsReason() {
    final String h = header(10, 1).getHash().toHexString();
    for (final String bad : new String[] {"10", "x:" + h, "10:0x1234", "0:" + h, "10:" + h + ",10:" + h}) {
      assertThatThrownBy(() -> PqCheckpointRule.parse(bad))
          .as(bad)
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageStartingWith("AERE-PQC-CHECKPOINT-01");
    }
  }
}
