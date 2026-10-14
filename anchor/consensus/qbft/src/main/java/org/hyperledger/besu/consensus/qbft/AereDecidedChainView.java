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
package org.hyperledger.besu.consensus.qbft;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockAdaptor;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedConsensus;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedHook;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;

import java.time.Clock;
import java.util.Collection;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongPredicate;
import java.util.function.LongSupplier;
import java.util.function.ToLongFunction;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 3: the Besu side of the wiring. It answers {@link
 * AereDecidedConsensus.Chain} over the node's {@link MutableBlockchain}, its {@link AereDecidedHead},
 * its {@link ValidatorProvider} and a multicaster WITHOUT the send-once filter (the echo re-sends
 * messages the node already gossiped), and {@link #install} connects the pieces the way the builder
 * needs them, in one place, so that the proofs build exactly what production builds:
 *
 * <ul>
 *   <li>every move of D posts a new chain head event for D (the QBFT controller starts D+1 from it);
 *   <li>every block added to the chain (canonical, fork, reorg) is told to the wiring;
 *   <li>the wiring is installed as the process hook ({@link AereDecidedHook#install}).
 * </ul>
 */
public final class AereDecidedChainView implements AereDecidedConsensus.Chain {

  private static final Logger LOG = LoggerFactory.getLogger(AereDecidedChainView.class);

  private final MutableBlockchain blockchain;
  private final AereDecidedHead head;
  private final ValidatorProvider validatorProvider;
  private final ValidatorMulticaster echoMulticaster;
  private final LongPredicate anchorHeight;
  private final Function<BlockHeader, Optional<AereDecidedHead.Decided>> certifiedDecision;
  private final Clock clock;

  /**
   * The view.
   *
   * @param blockchain the node's chain
   * @param head the node's decided head
   * @param validatorProvider the node's validator provider
   * @param echoMulticaster sends to every validator, without the send-once filter
   * @param anchorHeight whether a height carries an anchor certificate
   * @param certifiedDecision the block a stored anchor's certificate proves decided
   *     (AereCertifiedDecision; teza Q3, 2026-10-01), empty when it proves nothing
   * @param clock the clock of the echo rate limit
   */
  public AereDecidedChainView(
      final MutableBlockchain blockchain,
      final AereDecidedHead head,
      final ValidatorProvider validatorProvider,
      final ValidatorMulticaster echoMulticaster,
      final LongPredicate anchorHeight,
      final Function<BlockHeader, Optional<AereDecidedHead.Decided>> certifiedDecision,
      final Clock clock) {
    this.blockchain = Objects.requireNonNull(blockchain, "blockchain");
    this.head = Objects.requireNonNull(head, "head");
    this.validatorProvider = Objects.requireNonNull(validatorProvider, "validatorProvider");
    this.echoMulticaster = Objects.requireNonNull(echoMulticaster, "echoMulticaster");
    this.anchorHeight = Objects.requireNonNull(anchorHeight, "anchorHeight");
    this.certifiedDecision = Objects.requireNonNull(certifiedDecision, "certifiedDecision");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /**
   * The executor of production: one daemon thread, never the QBFT thread.
   *
   * @return the executor
   */
  public static ExecutorService singleThreadExecutor() {
    return Executors.newSingleThreadExecutor(
        r -> {
          final Thread t = new Thread(r, "aere-decided-head");
          t.setDaemon(true);
          return t;
        });
  }

  /**
   * Build the wiring of one validator and connect it: D's moves post the new chain head event, the
   * chain's added blocks reach the wiring, and the wiring becomes the process hook.
   *
   * @param blockchain the node's chain
   * @param head the node's decided head (already restored)
   * @param validatorProvider the node's validator provider
   * @param blockInterface the QBFT block interface
   * @param echoMulticaster sends to every validator, without the send-once filter
   * @param newHeadPoster posts a new chain head event for a header (production: the BFT event queue)
   * @param anchorHeight whether a height carries an anchor certificate
   * @param certifiedDecision the block a stored anchor's certificate proves decided
   *     (AereCertifiedDecision; teza Q3, 2026-10-01), empty when it proves nothing
   * @param enforcement the node's PQ commit enforcement, or null
   * @param verifierGeneration changes whenever the registry may have changed state
   * @param sizeOf the bytes a proposed block is charged
   * @param executor where evaluations run (production: {@link #singleThreadExecutor()})
   * @param clock the clock of the echo rate limit
   * @return the installed wiring
   */
  public static AereDecidedConsensus install(
      final MutableBlockchain blockchain,
      final AereDecidedHead head,
      final ValidatorProvider validatorProvider,
      final QbftBlockInterface blockInterface,
      final ValidatorMulticaster echoMulticaster,
      final Consumer<BlockHeader> newHeadPoster,
      final LongPredicate anchorHeight,
      final Function<BlockHeader, Optional<AereDecidedHead.Decided>> certifiedDecision,
      final PqCommitEnforcement enforcement,
      final LongSupplier verifierGeneration,
      final ToLongFunction<QbftBlock> sizeOf,
      final Executor executor,
      final Clock clock) {
    final AereDecidedChainView view =
        new AereDecidedChainView(
            blockchain,
            head,
            validatorProvider,
            echoMulticaster,
            anchorHeight,
            certifiedDecision,
            clock);
    final AereDecidedConsensus wiring =
        new AereDecidedConsensus(
            view,
            blockInterface,
            enforcement,
            verifierGeneration,
            sizeOf,
            executor,
            AereDecidedHead.DEFAULT_MAX_WALK);
    head.onAdvanced(
        d -> {
          final Optional<BlockHeader> header = blockchain.getBlockHeader(d.hash());
          if (header.isPresent()) {
            newHeadPoster.accept(header.get());
          } else {
            LOG.warn("AERE D-412: the decided head {} is not stored; no new chain head posted", d);
          }
        });
    blockchain.observeBlockAdded(
        event -> {
          final BlockHeader h = event.getHeader();
          if (h != null) {
            wiring.blockStored(h.getHash(), h.getNumber(), h.getParentHash());
          }
        });
    AereDecidedHook.install(wiring);
    LOG.info(
        "AERE D-412 rule D: wiring installed; H_ev={}, D={}, window={}",
        head.activationHeight(),
        head.decided(),
        AereDecidedHead.DEFAULT_MAX_WALK);
    return wiring;
  }

  @Override
  public boolean active(final long height) {
    return head.active(height);
  }

  @Override
  public boolean provable(final long height) {
    return head.provable(height);
  }

  @Override
  public AereDecidedHead.Outcome resolveFloor() {
    return head.resolveFloor();
  }

  @Override
  public AereDecidedHead.Decided decided() {
    return head.decided();
  }

  @Override
  public Optional<QbftBlock> storedBlock(final Hash onchainHash) {
    return blockchain.getBlockByHash(onchainHash).map(QbftBlockAdaptor::new);
  }

  @Override
  public Optional<Hash> canonicalHash(final long height) {
    return blockchain.getBlockHashByNumber(height);
  }

  @Override
  public long canonicalHeadNumber() {
    return blockchain.getChainHeadBlockNumber();
  }

  @Override
  public Optional<Collection<Address>> validatorsAfter(final Hash onchainHash) {
    return blockchain.getBlockHeader(onchainHash).map(validatorProvider::getValidatorsAfterBlock);
  }

  @Override
  public Collection<Address> validatorsAtHead() {
    return validatorProvider.getValidatorsAtHead();
  }

  @Override
  public Optional<Collection<Address>> validatorsDeciding(final long height) {
    return blockchain.getBlockHeader(height).map(validatorProvider::getValidatorsForBlock);
  }

  @Override
  public AereDecidedHead.Outcome advance(final Hash onchainHash, final AereDecidedHead.Proof proof) {
    return head.advance(onchainHash, proof);
  }

  @Override
  public boolean anchorHeight(final long height) {
    return anchorHeight.test(height);
  }

  @Override
  public Optional<AereDecidedHead.Decided> certifiedDecision(final Hash onchainHash) {
    final Optional<BlockHeader> header = blockchain.getBlockHeader(onchainHash);
    if (header.isEmpty() || !anchorHeight.test(header.get().getNumber())) {
      return Optional.empty();
    }
    return certifiedDecision.apply(header.get());
  }

  @Override
  public void multicast(final MessageData message) {
    echoMulticaster.send(message);
  }

  @Override
  public long nowMillis() {
    return clock.millis();
  }
}
