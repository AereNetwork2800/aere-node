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
package org.hyperledger.besu.ethereum.eth.sync;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.controller.AereD412DecidedWiringProbe;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.chain.BadBlockManager;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.BlockImporter;
import org.hyperledger.besu.ethereum.core.Difficulty;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;
import org.hyperledger.besu.ethereum.eth.manager.EthContext;
import org.hyperledger.besu.ethereum.eth.manager.EthMessages;
import org.hyperledger.besu.ethereum.eth.manager.EthPeer;
import org.hyperledger.besu.ethereum.eth.manager.EthPeers;
import org.hyperledger.besu.ethereum.eth.manager.EthScheduler;
import org.hyperledger.besu.ethereum.eth.sync.state.PendingBlocksManager;
import org.hyperledger.besu.ethereum.eth.sync.state.SyncState;
import org.hyperledger.besu.ethereum.mainnet.BlockHeaderValidator;
import org.hyperledger.besu.ethereum.mainnet.BlockImportResult;
import org.hyperledger.besu.ethereum.mainnet.HeaderValidationMode;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSchedule;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSpec;
import org.hyperledger.besu.metrics.noop.NoOpMetricsSystem;

import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 3, proof P4 of PROIECT-CAP-DECIS-2026-09-29.md: the
 * UPSTREAM {@link BlockPropagationManager}, unchanged, over a REAL in-memory DefaultBlockchain on which
 * {@code AereD412DecidedWiring} (the class the builder calls for these decisions, reached here through
 * {@code AereD412DecidedWiringProbe}, which only delegates) installed or did not install the decided
 * head's block choice rule, with the propagation adoption gate that class chose. The builder's OWN lines
 * are not run here; {@code AereD412BuilderTest} runs the real builder. Only the network, the scheduler
 * (a queue the proof drains, like the sync worker) and block validity (every header valid, import =
 * append) are stand-ins.
 *
 * <ul>
 *   <li>(a) H1 through the pending-children path: D = B*; C' (child of the forged sibling B') arrives
 *       first and waits for its parent; then B' arrives, is stored as a fork, and C' is imported by
 *       {@code maybeProcessPendingChildrenBlocks}. The head stays B*. Control in the same proof: the
 *       same blocks on a node where AereD412DecidedWiring installs no rule (a reader) put C' at the
 *       head, so the fixture can express the attack.
 *   <li>(b) the D-419 resumption: the fleet decided B*, this validator missed the commits; B* arrives by
 *       propagation, is STORED (the gate never refuses under rule D, even with ENFORCE asked for), and
 *       a later Q2 moves D onto it. Control in the same proof: the gate of a node without rule D, with
 *       ENFORCE asked for, refuses B*, and the same Q2 cannot move D (the block is not stored).
 * </ul>
 */
public class BlockPropagationManagerDecidedTest {

  private static final long H_EV = 2L;

  @TempDir Path tmp;

  private long tag;
  private final Address local = Address.fromHexString("0x00000000000000000000000000000000000000a1");
  private final List<Address> set =
      List.of(
          local,
          Address.fromHexString("0x00000000000000000000000000000000000000a2"),
          Address.fromHexString("0x00000000000000000000000000000000000000a3"),
          Address.fromHexString("0x00000000000000000000000000000000000000a4"));

  @AfterEach
  public void resetGate() {
    PropagatedBlockAdoptionGate.reset();
  }

  @Test
  public void aPendingChildOfAForgedSiblingDoesNotBecomeTheHead() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block bStar = block(b1, 1);
    final Block bForged = block(b1, 1);
    final Block cForged = block(bForged, 1);

    final Node validator = new Node(g, List.of(b1, bStar), true);
    assertThat(validator.head).as("AereD412DecidedWiring gives a validator the decided head").isPresent();
    assertThat(validator.head.get().advance(bStar.getHash(), AereDecidedHead.Proof.Q1))
        .isEqualTo(AereDecidedHead.Outcome.ADVANCED);
    validator.propagate(cForged);
    assertThat(validator.chain.getBlockHeader(cForged.getHash())).as("C' waits for its parent").isEmpty();
    validator.propagate(bForged);
    assertThat(validator.chain.getBlockHeader(cForged.getHash()))
        .as("C' was imported by the pending-children path")
        .isPresent();
    assertThat(validator.chain.getChainHeadHeader().getHash())
        .as("the decided node's head stays B*: C' became head only by total difficulty")
        .isEqualTo(bStar.getHash());

    final Node reader = new Node(g, List.of(b1, bStar), false);
    assertThat(reader.head).as("AereD412DecidedWiring gives a reader no decided head").isEmpty();
    reader.propagate(cForged);
    reader.propagate(bForged);
    assertThat(reader.chain.getChainHeadHeader().getHash())
        .as("control: on total difficulty alone the same blocks put C' at the head")
        .isEqualTo(cForged.getHash());
  }

  @Test
  public void aLaggardStoresThePropagatedBlockAndAChildProofMovesTheDecidedHead() {
    final Block g = block(null, 1);
    final Block b1 = block(g, 1);
    final Block bStar = block(b1, 1);

    final Node laggard = new Node(g, List.of(b1), true);
    PropagatedBlockAdoptionGate.install(
        AereD412DecidedWiringProbe.tipGate(
            H_EV, laggard.vp, local, 28001L, PqSealCache.instance(), (n, i, m, s) -> false, true, h -> true));
    laggard.propagate(bStar);
    assertThat(laggard.chain.getBlockHeader(bStar.getHash()))
        .as("under rule D the propagated block is stored, even with ENFORCE asked for")
        .isPresent();
    assertThat(laggard.head.get().advance(bStar.getHash(), AereDecidedHead.Proof.Q2))
        .as("the child proof moves D onto it")
        .isEqualTo(AereDecidedHead.Outcome.ADVANCED);
    assertThat(laggard.head.get().decided().hash()).isEqualTo(bStar.getHash());

    final Node old = new Node(g, List.of(b1), true);
    PropagatedBlockAdoptionGate.install(
        AereD412DecidedWiringProbe.tipGate(
            AerePqIdentity.NEVER,
            old.vp,
            local,
            28001L,
            PqSealCache.instance(),
            (n, i, m, s) -> false,
            true,
            h -> true));
    old.propagate(bStar);
    assertThat(old.chain.getBlockHeader(bStar.getHash()))
        .as("control: the old ENFORCE gate refuses the block the fleet decided")
        .isEmpty();
    assertThat(old.head.get().advance(bStar.getHash(), AereDecidedHead.Proof.Q2))
        .as("control: and no proof can move D onto a block that is not stored (the D-419 wedge)")
        .isEqualTo(AereDecidedHead.Outcome.NOT_STORED);
  }

  // ------------------------------------------------------------------------------------------
  // fixtures
  // ------------------------------------------------------------------------------------------

  /** One node: its chain, the rule-D decision of AereD412DecidedWiring on it, and the upstream propagation manager. */
  private final class Node {
    private final MutableBlockchain chain;
    private final Optional<AereDecidedHead> head;
    private final ValidatorProvider vp;
    private final Deque<Runnable> queue = new ArrayDeque<>();
    private final BlockPropagationManager manager;
    private final List<String> alarms = new ArrayList<>();

    @SuppressWarnings({"unchecked", "rawtypes"})
    Node(final Block genesis, final List<Block> blocks, final boolean validator) {
      chain = InMemoryKeyValueStorageProvider.createInMemoryBlockchain(genesis);
      for (final Block b : blocks) {
        chain.appendBlock(b, List.of());
      }
      vp = mock(ValidatorProvider.class);
      when(vp.getValidatorsForBlock(any())).thenReturn(set);
      when(vp.getValidatorsAtHead()).thenReturn(set);
      when(vp.getValidatorsAfterBlock(any())).thenReturn(set);
      final Path dir = tmp.resolve("node" + (++tag));
      head =
          AereD412DecidedWiringProbe.installHead(
              chain,
              H_EV,
              AereD412DecidedWiringProbe.isValidatorNode(
                  false,
                  validator ? set : List.of(set.get(1)),
                  local,
                  chain.getChainHeadBlockNumber() + 1L),
              dir,
              alarms::add,
              f -> false);

      final ProtocolContext context = mock(ProtocolContext.class);
      when(context.getBlockchain()).thenReturn(chain);
      when(context.getBadBlockManager()).thenReturn(new BadBlockManager());
      final BlockHeaderValidator headerValidator = mock(BlockHeaderValidator.class);
      when(headerValidator.validateHeader(
              any(BlockHeader.class),
              any(BlockHeader.class),
              any(ProtocolContext.class),
              any(HeaderValidationMode.class)))
          .thenReturn(true);
      final BlockImporter importer = mock(BlockImporter.class);
      when(importer.importBlock(
              any(ProtocolContext.class), any(Block.class), any(HeaderValidationMode.class)))
          .thenAnswer(
              inv -> {
                final Block b = inv.getArgument(1);
                chain.appendBlock(b, List.of());
                return new BlockImportResult(true);
              });
      final ProtocolSpec spec = mock(ProtocolSpec.class);
      when(spec.getBlockHeaderValidator()).thenReturn(headerValidator);
      when(spec.getBlockImporter()).thenReturn(importer);
      final ProtocolSchedule schedule = mock(ProtocolSchedule.class);
      when(schedule.getByBlockHeader(any())).thenReturn(spec);

      final EthScheduler scheduler = mock(EthScheduler.class);
      when(scheduler.scheduleSyncWorkerTask(any(Supplier.class)))
          .thenAnswer(
              inv -> {
                final Supplier<CompletableFuture<Object>> task = inv.getArgument(0);
                final CompletableFuture<Object> promise = new CompletableFuture<>();
                queue.add(
                    () ->
                        task.get()
                            .whenComplete(
                                (r, t) -> {
                                  if (t != null) {
                                    promise.completeExceptionally(t);
                                  } else {
                                    promise.complete(r);
                                  }
                                }));
                return promise;
              });
      doAnswer(
              inv -> {
                queue.add(inv.getArgument(0));
                return null;
              })
          .when(scheduler)
          .scheduleSyncWorkerTask(any(Runnable.class));
      when(scheduler.scheduleServiceTask(any(Supplier.class))).thenReturn(new CompletableFuture<>());
      final EthContext ethContext = mock(EthContext.class);
      when(ethContext.getScheduler()).thenReturn(scheduler);
      when(ethContext.getEthPeers()).thenReturn(mock(EthPeers.class));
      when(ethContext.getEthMessages()).thenReturn(mock(EthMessages.class));

      final SynchronizerConfiguration config = SynchronizerConfiguration.builder().build();
      manager =
          new BlockPropagationManager(
              config,
              schedule,
              context,
              ethContext,
              mock(SyncState.class),
              new PendingBlocksManager(config),
              new NoOpMetricsSystem(),
              mock(BlockBroadcaster.class));
      manager.start();
    }

    /** A block arrives by propagation (NewBlock), then the sync workers run to completion. */
    void propagate(final Block block) {
      final EthPeer peer = mock(EthPeer.class);
      when(peer.nodeId()).thenReturn(Bytes.of(7));
      manager.importOrSavePendingBlock(block, peer);
      Runnable r;
      int guard = 0;
      while ((r = queue.poll()) != null && guard++ < 10_000) {
        r.run();
      }
    }
  }

  private Block block(final Block parent, final long difficulty) {
    tag++;
    final long number = parent == null ? 0L : parent.getHeader().getNumber() + 1;
    final Hash parentHash = parent == null ? Hash.ZERO : parent.getHash();
    return new Block(
        new BlockHeaderTestFixture()
            .number(number)
            .parentHash(parentHash)
            .difficulty(Difficulty.of(difficulty))
            .extraData(Bytes.ofUnsignedLong(tag))
            .timestamp(number)
            .buildHeader(),
        BlockBody.empty());
  }
}
