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

import static org.assertj.core.api.Assertions.assertThat;
import static org.hyperledger.besu.consensus.common.bft.AereDecidedChainFixture.append;
import static org.hyperledger.besu.consensus.common.bft.AereDecidedChainFixture.chain;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead.Decided;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead.Outcome;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead.Proof;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-412 rule D, step 2, P1 of PROIECT-CAP-DECIS-2026-09-29.md: the block choice rule of a
 * validator, on a REAL DefaultBlockchain.
 *
 * <p>(a) H1: a node that decided B* keeps it as head when a two-block tail B' -> C' built on a
 * sibling arrives, however heavy (and the same blocks on a chain without rule D DO adopt the tail:
 * the fixture can express the attack). (b) When D advances onto a fork block the chain is rewound
 * onto it, after the durable write and under the chain's own monitor. (c) Below the activation height
 * the rule is total difficulty: 1000 random trees, 0 divergences, with a positive control that total
 * difficulty did reorganise. (d) A CONFLICT leaves D where it was. (e) A failure inside the rule
 * falls back to total difficulty. Each property has a planted defect (planteaza-pasul2.py) that turns
 * exactly the named probe red.
 */
class AereDecidedBlockChoiceRuleTest {

  private static final Logger LOG = LoggerFactory.getLogger(AereDecidedBlockChoiceRuleTest.class);

  private final List<String> alarms = new ArrayList<>();

  private AereDecidedHead headOn(
      final MutableBlockchain chain, final long activation, final Path file, final int maxWalk) {
    return new AereDecidedHead(chain, activation, file, maxWalk, alarms::add);
  }

  @Test
  void aDecidedNodeKeepsItsHeadWhenATwoBlockTailArrivesOnASibling(@TempDir final Path tmp) {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block a4 = line.get(4);
    final Block bStar = fx.child(a4, 1L);
    final Block bPrime = fx.child(a4, 5L);
    final Block cPrime = fx.child(bPrime, 5L);

    // control: the same blocks on a chain WITHOUT rule D adopt the tail on total difficulty
    final MutableBlockchain plain = chain(genesis);
    append(plain, line.subList(1, 5));
    append(plain, bStar, bPrime, cPrime);
    assertThat(plain.getChainHeadHash())
        .as("control: without rule D the tail B' -> C' becomes the head")
        .isEqualTo(cPrime.getHash());

    final MutableBlockchain chain = chain(genesis);
    final AereDecidedHead head =
        headOn(chain, 1L, tmp.resolve(AereDecidedHead.FILE_NAME), AereDecidedHead.DEFAULT_MAX_WALK);
    final AereDecidedBlockChoiceRule rule = AereDecidedBlockChoiceRule.install(chain, head);
    append(chain, line.subList(1, 5));
    append(chain, bStar);
    assertThat(head.advance(bStar.getHash(), Proof.Q1)).isEqualTo(Outcome.ADVANCED);
    append(chain, bPrime, cPrime);

    assertThat(chain.getChainHeadHash())
        .as("the head of a node that decided B* (C' became head?)")
        .isEqualTo(bStar.getHash());
    assertThat(chain.getBlockHashByNumber(5L)).contains(bStar.getHash());
    assertThat(chain.getBlockHashByNumber(6L)).isEmpty();
    assertThat(chain.getBlockHeader(cPrime.getHash())).as("the tail is kept, as a fork").isPresent();
    assertThat(head.decided()).isEqualTo(new Decided(5L, bStar.getHash()));
    assertThat(rule.overrides()).as("D answered for B' and for C'").isEqualTo(2L);
    assertThat(rule.fallbacks()).isZero();
    assertThat(alarms).isEmpty();
  }

  @Test
  void advancingOntoAForkRewindsTheChainAfterTheDurableWriteAndUnderTheChainMonitor(
      @TempDir final Path tmp) {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block a4 = line.get(4);
    final Block bPrime = fx.child(a4, 5L);
    final Block cPrime = fx.child(bPrime, 5L);
    final Block bStar = fx.child(a4, 1L);
    final Path file = tmp.resolve(AereDecidedHead.FILE_NAME);

    final MutableBlockchain chain = chain(genesis);
    final AereDecidedHead head = headOn(chain, 1L, file, AereDecidedHead.DEFAULT_MAX_WALK);
    AereDecidedBlockChoiceRule.install(chain, head);
    append(chain, line.subList(1, 5));
    append(chain, bPrime, cPrime, bStar);
    assertThat(chain.getChainHeadHash())
        .as("undecided at 5: the provisional head follows total difficulty")
        .isEqualTo(cPrime.getHash());

    final AtomicBoolean watching = new AtomicBoolean(false);
    final List<Boolean> monitorHeld = new ArrayList<>();
    final List<Optional<Hash>> fileWhenTheChainMoved = new ArrayList<>();
    chain.observeBlockAdded(
        event -> {
          if (watching.get()) {
            monitorHeld.add(Thread.holdsLock(chain));
            fileWhenTheChainMoved.add(AereDecidedHead.read(file).map(p -> p.decided().hash()));
          }
        });
    watching.set(true);
    final Outcome outcome = head.advance(bStar.getHash(), Proof.Q2);
    watching.set(false);

    assertThat(outcome).isEqualTo(Outcome.ADVANCED);
    assertThat(chain.getChainHeadHash()).as("the head after D moved onto B*").isEqualTo(bStar.getHash());
    assertThat(chain.getBlockHashByNumber(5L)).contains(bStar.getHash());
    assertThat(chain.getBlockHashByNumber(6L)).as("C' is no longer canonical").isEmpty();
    assertThat(head.decided()).isEqualTo(new Decided(5L, bStar.getHash()));
    assertThat(monitorHeld).as("the chain moved (a reorg event was seen)").isNotEmpty();
    assertThat(monitorHeld)
        .as("every chain event of the rewind ran holding the chain's own monitor")
        .containsOnly(true);
    assertThat(fileWhenTheChainMoved)
        .as("the decided head was durable before the chain moved")
        .containsOnly(Optional.of(bStar.getHash()));
    assertThat(alarms).isEmpty();
  }

  @Test
  void belowTheActivationHeightTheRuleIsTotalDifficultyOnAThousandRandomTrees(
      @TempDir final Path tmp) {
    final Differential d = differential(1000, 1_000_000L, tmp, 20260930L);
    assertThat(d.blocks).as("blocks appended").isGreaterThan(20_000L);
    assertThat(d.divergences).as("heads or canonical blocks that differ from total difficulty").isZero();
    assertThat(d.reorgs).as("positive control: total difficulty reorganised the chains").isGreaterThan(100L);
    assertThat(d.calls).as("positive control: the chain asked the rule").isGreaterThan(100L);
    assertThat(d.overrides).isZero();
    assertThat(d.fallbacks).isZero();
    assertThat(alarms).isEmpty();
  }

  @Test
  void aboveTheActivationHeightWithNothingDecidedTheRuleIsStillTotalDifficulty(
      @TempDir final Path tmp) {
    final Differential d = differential(200, 1L, tmp, 20260931L);
    assertThat(d.divergences).isZero();
    assertThat(d.reorgs).as("positive control: total difficulty reorganised the chains").isGreaterThan(10L);
    assertThat(d.calls).isGreaterThan(10L);
    assertThat(d.overrides).as("D is genesis: every block is compatible").isZero();
    assertThat(d.fallbacks).isZero();
    assertThat(alarms).isEmpty();
  }

  @Test
  void aSecondBlockAtTheDecidedHeightIsAConflictAndTheDecidedHeadStays(@TempDir final Path tmp) {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block a4 = line.get(4);
    final Block bStar = fx.child(a4, 10L);
    final Block bPrime = fx.child(a4, 1L);

    final MutableBlockchain chain = chain(genesis);
    final AereDecidedHead head =
        headOn(chain, 1L, tmp.resolve(AereDecidedHead.FILE_NAME), AereDecidedHead.DEFAULT_MAX_WALK);
    append(chain, line.subList(1, 5));
    append(chain, bStar);
    assertThat(head.advance(bStar.getHash(), Proof.Q1)).isEqualTo(Outcome.ADVANCED);
    append(chain, bPrime);
    assertThat(chain.getChainHeadHash()).as("fixture: B' is a fork").isEqualTo(bStar.getHash());

    assertThat(head.advance(bPrime.getHash(), Proof.Q2)).isEqualTo(Outcome.CONFLICT);
    assertThat(head.decided()).as("D after a conflict").isEqualTo(new Decided(5L, bStar.getHash()));
    assertThat(chain.getChainHeadHash()).isEqualTo(bStar.getHash());
    assertThat(head.conflicts()).isEqualTo(1L);
    assertThat(alarms).hasSize(1);
    assertThat(alarms.get(0)).startsWith("CRIT " + AereDecidedHead.CODE_CONFLICT);
  }

  @Test
  void aBlockThatDoesNotDescendFromTheDecidedHeadIsAConflictAndTheDecidedHeadStays(
      @TempDir final Path tmp) {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block a4 = line.get(4);
    final Block bStar = fx.child(a4, 10L);
    final Block bPrime = fx.child(a4, 1L);
    final Block cPrime = fx.child(bPrime, 1L);

    final MutableBlockchain chain = chain(genesis);
    final AereDecidedHead head =
        headOn(chain, 1L, tmp.resolve(AereDecidedHead.FILE_NAME), AereDecidedHead.DEFAULT_MAX_WALK);
    append(chain, line.subList(1, 5));
    append(chain, bStar);
    assertThat(head.advance(bStar.getHash(), Proof.Q1)).isEqualTo(Outcome.ADVANCED);
    append(chain, bPrime, cPrime);
    assertThat(chain.getChainHeadHash()).as("fixture: B' -> C' is a fork").isEqualTo(bStar.getHash());

    assertThat(head.advance(cPrime.getHash(), Proof.Q2)).isEqualTo(Outcome.CONFLICT);
    assertThat(head.decided()).as("D after a conflict").isEqualTo(new Decided(5L, bStar.getHash()));
    assertThat(chain.getChainHeadHash()).isEqualTo(bStar.getHash());
    assertThat(chain.getBlockHashByNumber(5L)).contains(bStar.getHash());
    assertThat(chain.getBlockHashByNumber(6L)).isEmpty();
    assertThat(head.conflicts()).isEqualTo(1L);
    assertThat(alarms).hasSize(1);
    assertThat(alarms.get(0)).startsWith("CRIT " + AereDecidedHead.CODE_CONFLICT);
  }

  @Test
  void aFailureInsideTheRuleFallsBackToTotalDifficultyWithAWarning(@TempDir final Path tmp) {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 5);
    final Block a2 = line.get(2);
    final Block f3 = fx.child(a2, 1L);
    final Block f4 = fx.child(f3, 1L);
    final Block f5 = fx.child(f4, 1L);
    final Block f6 = fx.child(f5, 1L);

    final MutableBlockchain chain = chain(genesis);
    // maxWalk = 2: the ancestry of F5 and F6 down to D = A2 is deeper than that, so judging fails
    final AereDecidedHead head = headOn(chain, 1L, tmp.resolve(AereDecidedHead.FILE_NAME), 2);
    final AereDecidedBlockChoiceRule rule = AereDecidedBlockChoiceRule.install(chain, head);
    append(chain, line.subList(1, 3));
    assertThat(head.advance(a2.getHash(), Proof.Q1)).isEqualTo(Outcome.ADVANCED);
    append(chain, line.subList(3, 6));
    append(chain, f3, f4, f5, f6);

    assertThat(rule.fallbacks()).as("judging F5 and F6 failed").isEqualTo(2L);
    assertThat(chain.getChainHeadHash())
        .as("where the rule cannot judge, total difficulty decides")
        .isEqualTo(f6.getHash());
    assertThat(head.decided()).isEqualTo(new Decided(2L, a2.getHash()));
    assertThat(alarms).isEmpty();
  }

  // ------------------------------------------------------------------------------------------
  // the differential: the same random trees on a plain chain and on a chain with rule D
  // ------------------------------------------------------------------------------------------

  private static final class Differential {
    private long blocks;
    private long divergences;
    private long reorgs;
    private long calls;
    private long overrides;
    private long fallbacks;
  }

  private Differential differential(
      final int trees, final long activation, final Path tmp, final long seed) {
    final Differential out = new Differential();
    final Random random = new Random(seed);
    for (int t = 0; t < trees; t++) {
      final AereDecidedChainFixture fx = new AereDecidedChainFixture();
      final Block genesis = fx.genesis();
      final MutableBlockchain plain = chain(genesis);
      final MutableBlockchain ruled = chain(genesis);
      final AereDecidedHead head =
          headOn(ruled, activation, tmp.resolve("tree-" + t), AereDecidedHead.DEFAULT_MAX_WALK);
      final AereDecidedBlockChoiceRule rule = AereDecidedBlockChoiceRule.install(ruled, head);
      final List<Block> blocks = new ArrayList<>();
      blocks.add(genesis);
      final int size = 20 + random.nextInt(20);
      for (int i = 0; i < size; i++) {
        // mostly near the tips, sometimes anywhere: deep and shallow forks both happen
        final Block parent =
            random.nextInt(10) < 7
                ? blocks.get(Math.max(0, blocks.size() - 1 - random.nextInt(4)))
                : blocks.get(random.nextInt(blocks.size()));
        final Block block = fx.child(parent, 1L + random.nextInt(6));
        blocks.add(block);
        final Hash before = plain.getChainHeadHash();
        append(plain, block);
        append(ruled, block);
        out.blocks++;
        final Hash after = plain.getChainHeadHash();
        if (!after.equals(before) && !block.getHeader().getParentHash().equals(before)) {
          out.reorgs++;
        }
        if (!after.equals(ruled.getChainHeadHash())) {
          out.divergences++;
        }
      }
      final long top = Math.max(plain.getChainHeadBlockNumber(), ruled.getChainHeadBlockNumber());
      for (long n = 0; n <= top; n++) {
        if (!plain.getBlockHashByNumber(n).equals(ruled.getBlockHashByNumber(n))) {
          out.divergences++;
        }
      }
      out.calls += rule.calls();
      out.overrides += rule.overrides();
      out.fallbacks += rule.fallbacks();
    }
    LOG.info(
        "AERE D-412 differential (activation {}, {} trees): blocks {}, divergences {}, reorgs {},"
            + " rule calls {}, overrides {}, fallbacks {}",
        activation,
        trees,
        out.blocks,
        out.divergences,
        out.reorgs,
        out.calls,
        out.overrides,
        out.fallbacks);
    return out;
  }
}
