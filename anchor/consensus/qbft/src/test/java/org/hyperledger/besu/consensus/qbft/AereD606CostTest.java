/*
 * Copyright contributors to the Aere Network.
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
package org.hyperledger.besu.consensus.qbft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import org.hyperledger.besu.consensus.common.EpochManager;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BlockTimer;
import org.hyperledger.besu.consensus.common.bft.RoundTimer;
import org.hyperledger.besu.consensus.common.bft.blockcreation.ProposerSelector;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.common.validator.blockbased.BlockValidatorProvider;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftFinalStateImpl;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCreatorFactory;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;
import org.hyperledger.besu.ethereum.core.Util;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE D-606 (2026-11-07), the cost the verification of the E04 repairs left NEMASURAT: the controller's R1-1 state reads {@code
 * finalState.getValidators().hashCode()} for every new frame, and under rule D getValidators() is the set after the decided head D
 * (the decided header read from the chain, the vote tally after it from the validator provider's cache). Measured here with the REAL
 * classes: a chain of 300 QBFT blocks with TEN validators and seven 65-byte seals in every header, the block validator provider over
 * it, the decided head armed (D = 198, rule D governs D + 1), QbftFinalStateImpl as the builder makes it. In-memory storage: a RocksDB
 * read of the header is not measured here (NEMASURAT); the figures are a floor for that part.
 *
 * <p>Writes build/aere-d606-cost.txt: ns per call of (a) getValidators().hashCode() (what aereJudgedNow pays), (b) getValidators()
 * alone, (c) the decided header read alone, (d) the set after a header already read, (e) a cache keyed on D's hash (what a cache
 * would still pay: D read and compared). Asserts only that every figure was measured.
 */
public class AereD606CostTest {

  private static final int WARMUP = 20_000;
  private static final int ROUNDS = 100_000;
  private static final int PASSES = 5;
  private static final long H_EV = 200L;

  @TempDir Path tmp;

  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();

  @Test
  public void theSetUnderRuleDCostsWhatIsWrittenPerFrame() throws IOException {
    final List<Address> validators = new ArrayList<>();
    for (int i = 0; i < 10; i++) {
      validators.add(Util.publicKeyToAddress(NodeKeyUtils.generate().getPublicKey()));
    }
    validators.sort(null);
    final NodeKey sealer = NodeKeyUtils.generate();
    final List<SECPSignature> seals = new ArrayList<>();
    for (int i = 0; i < 7; i++) {
      seals.add(sealer.sign(Bytes32.leftPad(Bytes.ofUnsignedInt(i + 1))));
    }
    final List<Block> blocks = new ArrayList<>();
    Block parent = null;
    for (long n = 0; n <= 300; n++) {
      final BftExtraData extra =
          new BftExtraData(Bytes32.leftPad(Bytes.ofUnsignedLong(n)), n == 0 ? List.of() : seals, Optional.empty(), 0, validators);
      final BlockHeader header =
          new BlockHeaderTestFixture()
              .number(n)
              .parentHash(parent == null ? Hash.ZERO : parent.getHash())
              .difficulty(Difficulty.of(1))
              .extraData(codec.encode(extra))
              .timestamp(n)
              .coinbase(validators.get((int) (n % 10)))
              .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(codec))
              .buildHeader();
      parent = new Block(header, BlockBody.empty());
      blocks.add(parent);
    }
    final MutableBlockchain chain =
        InMemoryKeyValueStorageProvider.createInMemoryBlockchain(blocks.get(0), BftBlockHeaderFunctions.forOnchainBlock(codec));
    for (int i = 1; i < blocks.size(); i++) {
      chain.appendBlock(blocks.get(i), List.of());
    }
    final ValidatorProvider vp =
        BlockValidatorProvider.nonForkingValidatorProvider(chain, new EpochManager(30_000L), new BftBlockInterface(codec));
    final AereDecidedHead head = new AereDecidedHead(chain, H_EV, tmp.resolve("d606-head"), 256, m -> {});
    final NodeKey local = NodeKeyUtils.generate();
    final QbftFinalStateImpl fs =
        new QbftFinalStateImpl(
            vp,
            local,
            Util.publicKeyToAddress(local.getPublicKey()),
            mock(ProposerSelector.class),
            mock(ValidatorMulticaster.class),
            mock(RoundTimer.class),
            mock(BlockTimer.class),
            mock(QbftBlockCreatorFactory.class),
            Clock.systemUTC(),
            head,
            chain::getChainHeadBlockNumber);
    final AereDecidedHead.Decided d = head.decided();
    assertThat(head.provable(d.number() + 1)).as("precondition: rule D governs D + 1").isTrue();
    assertThat(fs.getValidators()).as("precondition: the set after D is the ten").containsExactlyInAnyOrderElementsOf(validators);
    final BlockHeader dh = head.decidedHeader().orElseThrow();

    final Hash[] cachedHash = {d.hash()};
    final int[] cachedCode = {fs.getValidators().hashCode()};
    final Collection<Address> set = fs.getValidators();
    final String[] names = {
      "(a) getValidators().hashCode() [aereJudgedNow]",
      "(b) getValidators() alone",
      "(c) decidedHeader() alone (chain read + header decode)",
      "(d) getValidatorsAfterBlock(header already read)",
      "(e) a cache keyed on D's hash (D read and compared)",
      "(f) hashCode() of the set already read"
    };
    final List<java.util.function.IntSupplier> calls =
        List.of(
            () -> fs.getValidators().hashCode(),
            () -> fs.getValidators().size(),
            () -> head.decidedHeader().orElseThrow().getNumber() > 0 ? 1 : 0,
            () -> vp.getValidatorsAfterBlock(dh).size(),
            () -> head.decided().hash().equals(cachedHash[0]) ? cachedCode[0] : 0,
            set::hashCode);
    // 2026-11-07 (the first run: (a) 34244 ns against (b) 8925 + (f) 139 ns for nearly the same work, (a) measured FIRST): every
    // figure is taken in PASSES interleaved passes, in a rotated order, and the median, min and max are written, so an order or JIT
    // effect shows as spread instead of as a figure
    final double[][] ns = new double[names.length][PASSES];
    for (int p = 0; p < PASSES; p++) {
      for (int k = 0; k < names.length; k++) {
        final int i = (k + p) % names.length;
        ns[i][p] = nsPerCall(calls.get(i));
      }
    }
    final StringBuilder out =
        new StringBuilder(
            String.format(
                "D-606 cost, %d passes x %d calls after %d warm-up each, set of %d, D = %d, rule D armed (provable(D + 1)),"
                    + " in-memory storage; median [min .. max] ns per call%n",
                PASSES, ROUNDS, WARMUP, set.size(), d.number()));
    final List<Double> medians = new ArrayList<>();
    for (int i = 0; i < names.length; i++) {
      final double[] s = ns[i].clone();
      java.util.Arrays.sort(s);
      medians.add(s[PASSES / 2]);
      out.append(String.format("%s: %.0f [%.0f .. %.0f]%n", names[i], s[PASSES / 2], s[0], s[PASSES - 1]));
    }
    final Path dir = Path.of("build");
    Files.createDirectories(dir);
    Files.write(dir.resolve("aere-d606-cost.txt"), out.toString().getBytes(StandardCharsets.UTF_8));
    System.out.print(out);
    assertThat(medians).allMatch(x -> x > 0.0);
  }

  /** A blackhole sum so the JIT cannot drop the call. */
  private static final java.util.concurrent.atomic.AtomicLong SINK = new java.util.concurrent.atomic.AtomicLong();

  private static double nsPerCall(final java.util.function.IntSupplier call) {
    long s = 0;
    for (int i = 0; i < WARMUP; i++) {
      s += call.getAsInt();
    }
    final long t0 = System.nanoTime();
    for (int i = 0; i < ROUNDS; i++) {
      s += call.getAsInt();
    }
    final long t1 = System.nanoTime();
    SINK.addAndGet(s);
    return (t1 - t0) / (double) ROUNDS;
  }
}
