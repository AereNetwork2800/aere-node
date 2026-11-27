/*
 * Copyright ConsenSys AG.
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
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0003-aere-pq-anchor.patch.
 */
package org.hyperledger.besu.controller;

import static com.google.common.base.Preconditions.checkNotNull;

import org.hyperledger.besu.config.BftConfigOptions;
import org.hyperledger.besu.config.BftFork;
import org.hyperledger.besu.config.JsonGenesisConfigOptions;
import org.hyperledger.besu.config.QbftConfigOptions;
import org.hyperledger.besu.config.QbftFork;
import org.hyperledger.besu.consensus.common.BftValidatorOverrides;
import org.hyperledger.besu.consensus.common.EpochManager;
import org.hyperledger.besu.consensus.common.ForksSchedule;
import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqFinalityTags;
import org.hyperledger.besu.consensus.common.bft.AerePqHeaderSeal;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.BftEventQueue;
import org.hyperledger.besu.consensus.common.bft.BftExecutors;
import org.hyperledger.besu.consensus.common.bft.BftProcessor;
import org.hyperledger.besu.consensus.common.bft.BftProtocolSchedule;
import org.hyperledger.besu.consensus.common.bft.BftRoundExpiryTimeCalculator;
import org.hyperledger.besu.consensus.common.bft.BlockTimer;
import org.hyperledger.besu.consensus.common.bft.EthSynchronizerUpdater;
import org.hyperledger.besu.consensus.common.bft.EventMultiplexer;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.HybridSealSupport;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorSyncModeGuard;
import org.hyperledger.besu.consensus.common.bft.PqAnchorThresholdGuard;
import org.hyperledger.besu.consensus.common.bft.PqRegistryHash;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.RoundTimer;
import org.hyperledger.besu.consensus.common.bft.UniqueMessageMulticaster;
import org.hyperledger.besu.consensus.common.bft.blockcreation.BftMiningCoordinator;
import org.hyperledger.besu.consensus.common.bft.blockcreation.BftProposerSelector;
import org.hyperledger.besu.consensus.common.bft.blockcreation.ProposerSelector;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorPeers;
import org.hyperledger.besu.consensus.common.bft.protocol.BftProtocolManager;
import org.hyperledger.besu.consensus.common.bft.statemachine.BftEventHandler;
import org.hyperledger.besu.consensus.common.bft.statemachine.FutureMessageBuffer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.common.validator.blockbased.BlockValidatorProvider;
import org.hyperledger.besu.consensus.qbft.FutureMessageSynchronizerHandler;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.consensus.qbft.QbftForksSchedulesFactory;
import org.hyperledger.besu.consensus.qbft.QbftProtocolScheduleBuilder;
import org.hyperledger.besu.consensus.qbft.adaptor.AdaptorUtil;
import org.hyperledger.besu.consensus.qbft.adaptor.BftEventHandlerAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockCodecAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockCreatorFactoryAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockInterfaceAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockchainAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftFinalStateImpl;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftProtocolScheduleAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftValidatorModeTransitionLoggerAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftValidatorProviderAdaptor;
import org.hyperledger.besu.consensus.qbft.blockcreation.QbftBlockCreatorFactory;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereFutureMessageBuffer;
import org.hyperledger.besu.consensus.qbft.core.statemachine.QbftBlockHeightManagerFactory;
import org.hyperledger.besu.consensus.qbft.core.statemachine.QbftController;
import org.hyperledger.besu.consensus.qbft.core.statemachine.QbftRoundFactory;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereVerificationMemo;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.types.QbftEventHandler;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMinedBlockObserver;
import org.hyperledger.besu.consensus.qbft.core.types.QbftProtocolSchedule;
import org.hyperledger.besu.consensus.qbft.core.types.QbftValidatorProvider;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidatorFactory;
import org.hyperledger.besu.consensus.qbft.core.validation.PqFinalityLayersGuard;
import org.hyperledger.besu.consensus.qbft.jsonrpc.QbftJsonRpcMethods;
import org.hyperledger.besu.consensus.qbft.network.QbftGossiperImpl;
import org.hyperledger.besu.consensus.qbft.protocol.Istanbul100SubProtocol;
import org.hyperledger.besu.consensus.qbft.validator.ForkingValidatorProvider;
import org.hyperledger.besu.consensus.qbft.validator.TransactionValidatorProvider;
import org.hyperledger.besu.consensus.qbft.validator.ValidatorContractController;
import org.hyperledger.besu.consensus.qbft.validator.ValidatorModeTransitionLogger;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.api.jsonrpc.methods.JsonRpcMethods;
import org.hyperledger.besu.ethereum.blockcreation.MiningCoordinator;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.chain.MinedBlockObserver;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.MiningConfiguration;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.eth.EthProtocol;
import org.hyperledger.besu.ethereum.eth.SnapProtocol;
import org.hyperledger.besu.ethereum.eth.manager.EthProtocolManager;
import org.hyperledger.besu.ethereum.eth.manager.snap.SnapProtocolManager;
import org.hyperledger.besu.ethereum.eth.sync.PropagatedBlockAdoptionGate;
import org.hyperledger.besu.ethereum.eth.sync.state.SyncState;
import org.hyperledger.besu.ethereum.eth.transactions.TransactionPool;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSchedule;
import org.hyperledger.besu.ethereum.p2p.config.SubProtocolConfiguration;
import org.hyperledger.besu.ethereum.worldstate.WorldStateArchive;
import org.hyperledger.besu.util.Subscribers;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** The Qbft Besu controller builder. */
public class QbftBesuControllerBuilder extends BesuControllerBuilder {

  private static final Logger LOG = LoggerFactory.getLogger(QbftBesuControllerBuilder.class);
  private BftEventQueue bftEventQueue;
  private QbftConfigOptions qbftConfig;
  private ForksSchedule<QbftConfigOptions> qbftForksSchedule;
  private ValidatorPeers peers;
  private TransactionValidatorProvider transactionValidatorProvider;
  private BftConfigOptions bftConfigOptions;
  private QbftExtraDataCodec qbftExtraDataCodec;
  private BftBlockInterface bftBlockInterface;

  /** Default Constructor. */
  public QbftBesuControllerBuilder() {}

  @Override
  protected void prepForBuild() {
    qbftConfig = genesisConfigOptions.getQbftConfigOptions();
    bftEventQueue = new BftEventQueue(qbftConfig.getMessageQueueLimit());
    qbftForksSchedule = QbftForksSchedulesFactory.create(genesisConfigOptions);
    bftConfigOptions = qbftConfig;
    qbftExtraDataCodec = new QbftExtraDataCodec();
    bftBlockInterface = new BftBlockInterface(qbftExtraDataCodec);
  }

  @Override
  protected JsonRpcMethods createAdditionalJsonRpcMethodFactory(
      final ProtocolContext protocolContext,
      final ProtocolSchedule protocolSchedule,
      final MiningConfiguration miningConfiguration) {

    return new QbftJsonRpcMethods(
        protocolContext,
        protocolSchedule,
        miningConfiguration,
        createReadOnlyValidatorProvider(protocolContext.getBlockchain()),
        bftConfigOptions);
  }

  private ValidatorProvider createReadOnlyValidatorProvider(final Blockchain blockchain) {
    checkNotNull(
        transactionValidatorProvider, "transactionValidatorProvider should have been initialised");
    final long startBlock =
        qbftConfig.getStartBlock().isPresent() ? qbftConfig.getStartBlock().getAsLong() : 0;
    final EpochManager epochManager = new EpochManager(qbftConfig.getEpochLength(), startBlock);
    // Must create our own voteTallyCache as using this would pollute the main voteTallyCache
    final BlockValidatorProvider readOnlyBlockValidatorProvider =
        BlockValidatorProvider.nonForkingValidatorProvider(
            blockchain, epochManager, bftBlockInterface);
    return new ForkingValidatorProvider(
        blockchain,
        qbftForksSchedule,
        readOnlyBlockValidatorProvider,
        transactionValidatorProvider);
  }

  @Override
  protected SubProtocolConfiguration createSubProtocolConfiguration(
      final EthProtocolManager ethProtocolManager,
      final Optional<SnapProtocolManager> maybeSnapProtocolManager) {
    final SubProtocolConfiguration subProtocolConfiguration =
        new SubProtocolConfiguration()
            .withSubProtocol(EthProtocol.get(), ethProtocolManager)
            .withSubProtocol(
                Istanbul100SubProtocol.get(),
                new BftProtocolManager(
                    bftEventQueue,
                    peers,
                    Istanbul100SubProtocol.ISTANBUL_100,
                    Istanbul100SubProtocol.get().getName()));
    maybeSnapProtocolManager.ifPresent(
        snapProtocolManager ->
            subProtocolConfiguration.withSubProtocol(SnapProtocol.get(), snapProtocolManager));
    return subProtocolConfiguration;
  }

  @Override
  protected MiningCoordinator createMiningCoordinator(
      final ProtocolSchedule protocolSchedule,
      final ProtocolContext protocolContext,
      final TransactionPool transactionPool,
      final MiningConfiguration miningConfiguration,
      final SyncState syncState,
      final EthProtocolManager ethProtocolManager) {
    final MutableBlockchain blockchain = protocolContext.getBlockchain();

    // AERE GARDA-ACTIVARE (2026-08-01): the CHAIN-RELATIVE half of the Falcon seal-attachment guard.
    //
    // FalconSealSupport is constructed eagerly while the protocol schedule is built, which is early
    // enough to validate the configuration against ITSELF but too early to see a chain. That left a
    // measured hole: attachmentArmed() only ever required blockNumber >= attachBlock, so a validator
    // restarted with an activation height the chain had ALREADY PASSED started with no complaint and
    // armed on its first commit, emitting Falcon-carrying Commits into a fleet that had not armed.
    //
    // This is the first point in startup where a chain head exists, and it is still before the
    // network and the QBFT state machine are started, so an abort here is a clean refusal to start
    // rather than a mid-flight halt. The predicate answers "does the header at this height carry at
    // least one Falcon seal", which is the on-chain proof that the fleet legitimately armed and is
    // what lets a crashed validator restart into a live activation instead of being locked out.
    FalconSealSupport.instance()
        .verifyAttachHeightAgainstChainHeadOrAbort(
            blockchain.getChainHeadBlockNumber(),
            n ->
                blockchain
                    .getBlockHeader(n)
                    .map(h -> !qbftExtraDataCodec.decode(h).getFalconSeals().isEmpty())
                    .orElse(false),
            dataDirectory);

    // D-334 (2026-09-03): the HYBRID configuration (scheme schedule, registry, SLH-DSA key) is
    // loaded HERE, at startup, and not on first use. Measured on mainnet 2800: a registry the
    // container user could not read passed every configuration gate (the file existed) and blew up
    // inside the QBFT state machine at every anchor parent on three armed validators; with a fourth
    // node restarting the chain stood 125 s. A defect in this configuration must refuse to START,
    // exactly like the Falcon key above; QbftRound.hybridExtrasOrEmpty is the second net.
    HybridSealSupport.instance();

    // AERE GARDA-CHEIE-MASINA (2026-08-07): the Falcon key loaded must be THIS machine's own.
    //
    // Measured on seven test nodes with a single variable changed: node 0 was handed index 1's key.
    // It started cleanly, logged index 1 -- the very same line the node that REALLY is index 1
    // writes -- and the chain crossed the K=3 step without a pause, with zero rejected blocks and
    // zero divergence, because the seals VERIFY. What was lost in silence: index 0 disappeared from
    // the signer set and index 1 was counted twice.
    //
    // This is the first point in startup where the node knows its own validator address, and it is
    // still before the network and the QBFT state machine, so a refusal here is a clean refusal to
    // start. The guard is INERT for as long as there is no aere.falcon.key and no address-bound
    // registry, so on 2800 as it stands today it cannot fire.
    FalconSealSupport.instance()
        .verifyLocalKeyBelongsToThisNodeOrAbort(Util.publicKeyToAddress(nodeKey.getPublicKey()));

    // AERE BLOCAJ-REPORNIRE (2026-08-05): activate the late anchor FROM THE CHAIN HEAD STATE, at
    // startup, and not only when a block is imported.
    //
    // WHY, and this is a measured chain death, not a supposition. The full activation rehearsal, on
    // a seven-node test network, found a CIRCULAR DEADLOCK nobody had been looking for:
    //   activateLateAnchor() was called ONLY from FalconSealValidationRule, that is only while
    //   validating an IMPORTED block. After a simultaneous restart of the whole fleet no block is
    //   imported, because nobody proposes. So lateActivated stays false, attachmentArmed() answers
    //   false, no seal is attached, no certificate reaches K, and nobody can propose. Seals come
    //   from Commits, Commits come from proposals, and proposals need seals.
    //   The node's exact message, verbatim from the run: "refusing to propose ... holds 0 valid
    //   eligible Falcon seal(s) ... threshold is 3", over "Attachment stays OFF (fail-safe)".
    //   With K=0 the chain heals itself. With K>0 it NEVER heals.
    //
    // A simultaneous restart of the whole fleet is not an exotic scenario: it is a power cut, a
    // scheduled
    // kernel update, or any procedure that starts the fleet all at once.
    //
    // The repair invents nothing and weakens no check: it does here, once, exactly what the import
    // path already did, reading the same slot 0 of the same contract, out of the chain head state.
    // activateLateAnchor stays idempotent and fail-closed: on a hash mismatch the registry stays
    // EMPTY and the path is terminally failed, exactly as before. If the head state cannot be read,
    // nothing changes and the import path remains the second chance.
    //
    // Deliberately placed before the registry guard and before the QBFT machine starts, so that a
    // refusal here is still a clean refusal to start.
    if (FalconSealSupport.instance().anchorAddress() != null) {
      // AERE-D619 (2026-11-10): the startup read goes through FalconSealValidationRule
      // .readLateAnchorSlot0, which CLOSES the world state it opens (on Bonsai each unclosed one
      // pinned a cached snapshot for ever), and its body (the try/catch that stood here, verbatim:
      // same read, same activation, same INFO and WARN lines on THIS logger) now lives in
      // FalconSealValidationRule.lateAnchorActivateAtStartup, which AereD619SnapshotCloseTest
      // runs.
      org.hyperledger.besu.consensus.qbft.headervalidationrules.FalconSealValidationRule
          .lateAnchorActivateAtStartup(blockchain, protocolContext, LOG);

      // AERE-D358 (2026-09-10, measured on validator 8 of chain 2800): the "import path" named above
      // is FalconSealValidationRule, and on 2800 that rule is RETIRED from the anchor block
      // (PqAnchorConfig.legacyFalconRuleRetirementBlock), so it never runs. The startup attempt
      // above is therefore the ONLY attempt, and it is silent when the head world state is not yet
      // readable at that instant: after a plain container restart at 15:41Z the manifest loaded as
      // PENDING, no STARTUP line was logged at all, and the node stayed PENDING for 55 minutes -
      // refusing every peer Commit and Prepare as "NO post-quantum seal", emitting nothing, timing
      // out its proposer slot every rotation, and slowing the whole chain from 0.56 to 1.07 s/block.
      // A second restart activated at once, which is exactly what a race looks like.
      //
      // The repair: while the late anchor is PENDING, retry the same read (same contract, same
      // slot 0, same activateLateAnchor) on every block added to the chain, and stop retrying once
      // it is activated or terminally failed. It invents nothing and weakens no check.
      if (FalconSealSupport.instance().anchorAddress() != null
          && FalconSealSupport.instance().lateAnchorPending()) {
        final java.util.concurrent.atomic.AtomicLong aereD358Retries =
            new java.util.concurrent.atomic.AtomicLong();
        // AERE-D619 (2026-11-10): this retry runs on EVERY imported block while the registry is
        // PENDING (a node from genesis: up to its anchor, 13,889,290 on 2800), and the unclosed
        // world state it read pinned one Bonsai snapshot per block until the heap filled. Its body
        // (verbatim: same pending check, same read, now through readLateAnchorSlot0 which closes
        // it, same counter, same activation, same INFO and DEBUG lines on THIS logger) lives in
        // FalconSealValidationRule.lateAnchorRetryOnBlockAdded, which AereD619SnapshotCloseTest
        // runs on 640 and 1280 imported blocks.
        blockchain.observeBlockAdded(
            event ->
                org.hyperledger.besu.consensus.qbft.headervalidationrules.FalconSealValidationRule
                    .lateAnchorRetryOnBlockAdded(event, protocolContext, aereD358Retries, LOG));
        LOG.info(
            "AERE-D358: late anchor is PENDING after the startup attempt; activation will be "
                + "retried on every imported block until it succeeds or terminally fails.");
      }
    }

    // AERE A8 (2026-08-01): bind the Falcon registry to consensus.
    //
    // Deliberately placed immediately after the attachment guard and before BftExecutors, for the
    // same reason: a chain head exists here, and the network and the QBFT state machine have not
    // been started, so a refusal is a clean refusal to start.
    //
    // Deliberately placed BEFORE the attachment guard would ever let a seal be emitted: a node whose
    // registry disagrees with its peers must not reach the point of signing or verifying anything.
    // The two guards answer different questions - "is the activation height sane relative to this
    // chain" and "is this the registry this chain requires" - and both have to be true.
    //
    // AERE A8 (2026-08-02): the SCHEDULE comes from the genesis configuration BESU BOOTED WITH, not
    // from a genesis file re-opened by path from a system property. Re-reading a file would have
    // reproduced the defect one level up: the enforced binding would again depend on a local file a
    // node can be pointed at wrongly, and a node reading a stale copy would enforce a stale
    // schedule, or none, in silence. Read from GenesisConfigOptions there is no second file: the
    // value enforced comes out of the same object that produced this node's genesis hash, so a node
    // that disagrees about the schedule already disagrees about the chain.
    //
    // MEASURED, and it is the input that decides the hash: the live chain 2800 genesis carries
    // config.chainId = 2800, so getChainId() is PRESENT and the 0L fallback below is not the value
    // in play. That had been recorded as unmeasured, and any registry hash pinned into genesis has
    // to be computed under the same chain id the guard will use.
    final PqRegistryHash.Schedule pqRegistrySchedule =
        PqRegistryHash.parseSchedule(
            aereGenesisConfigNode("pqRegistryHash"), "booted genesis config.pqRegistryHash");
    FalconSealSupport.instance()
        .verifyRegistryBindingOrAbort(
            blockchain.getChainHeadBlockNumber(),
            genesisConfigOptions
                .getChainId()
                .map(java.math.BigInteger::longValue)
                .orElse(0L),
            pqRegistrySchedule);

    // AERE SINCRONIZARE (2026-08-02): the anchor is only a defence if it applies to the history this
    // node ACCEPTS, and not only to the blocks it is offered as proposals. Outside FULL sync the
    // header import path never instantiates a header validator at all, so both anchor rules would be
    // skipped for the entire span between checkpoint and pivot. Refuse to start rather than run a
    // node that believes it is protected and is not.
    //
    // Placed with the other two startup guards and for the same reason: a chain head exists here, the
    // network is not up and the QBFT state machine has not been created, so this is a clean refusal
    // to start. Inert when aere.pq.anchorBlock is unset, which is chain 2800 as it stands today.
    // AERE GARDA-PRAG (2026-08-02): read the anchor configuration ONCE, here, and hand the SAME
    // object to every guard that needs it. Two calls to fromSystemConfiguration would print the
    // ARMED banner twice and, worse, would give two guards two independent chances to disagree
    // about what is actually configured on this node.
    final PqAnchorConfig aereAnchorConfig = PqAnchorConfig.fromSystemConfiguration();

    // AERE AIP-22 stage 3: the post-quantum identity switch, read ONCE here beside the anchor
    // configuration; the schemes every v3 row must carry are the ones the scheme schedule names at
    // H_id. Inert when aere.pq.identityBlock is unset.
    AerePqIdentity.installFromSystemProperties(
        aereAnchorConfig.chainId(),
        hId ->
            HybridSealSupport.instance()
                .schedule()
                .map(s -> (java.util.List<String>) new java.util.ArrayList<>(s.schemesAt(hId)))
                .orElse(java.util.List.of("falcon-512")));
    // AERE AIP-22 stage 3b: at H_k the SOURCE of the keys that seal moves to the v3 epochs; the continuity
    // guard proves, before the node joins anything, that no key moves with it (every key of the epoch at
    // H_k equals the key the existing registries give at H_k - 1). Inert when H_k is not configured.
    AerePqIdentity.verifyKeyContinuity(
        (index, scheme) -> {
          final long before =
              AerePqIdentity.installed()
                  .map(c -> c.keysFrom() - 1L)
                  .orElseThrow(() -> new IllegalStateException("identity not installed"));
          return "falcon-512".equals(scheme)
              ? FalconSealSupport.instance().publicKeyBytesAtHistoric(before, index)
              : HybridSealSupport.instance().registry().flatMap(r -> r.publicKey(index, scheme));
        });
    // AERE AIP-22 stage 3b-ii: in every v3 epoch from H_k where this node is a registered validator it must
    // hold its row's keys, or it would go mute at that epoch; refuse to start instead. Inert without H_k.
    FalconSealSupport.instance()
        .verifyLocalKeysCoverV3EpochsOrAbort(Util.publicKeyToAddress(nodeKey.getPublicKey()));
    HybridSealSupport.instance()
        .verifyLocalKeysCoverV3EpochsOrAbort(Util.publicKeyToAddress(nodeKey.getPublicKey()));
    // AERE AIP-22 stage 4: H_fin (aere.pq.finalityBlock), from which a message's author is the id of its post-quantum seal's
    // index once that seal verifies, and the envelope's ECDSA is not read; refuses unless the keys are read from the v3 epochs
    // at or below it (AERE-PQC-FIN-01). Inert when unset, which is every chain today.
    AerePqFinality.installFromSystemProperties(aereAnchorConfig.chainId());
    // ...and the four seal layers must be armed at or below it (AERE-PQC-FIN-02): the commit layer is the one that judges a
    // COMMIT's seal (its author is bound to the commit seal's signer), and the layers stay the second judge of the rest.
    PqFinalityLayersGuard.verifyOrAbort(AerePqFinality.finalityBlock());
    // ...and a node that seals must seal all four messages from H_fin, or it would be mute there (AERE-PQC-FIN-03)
    PqFinalityLayersGuard.verifyEmissionOrAbort(
        AerePqFinality.finalityBlock(),
        FalconSealSupport.instance().signingEnabled(),
        FalconSealSupport.instance().attachBlock(),
        FalconSealSupport.proposalAttachBlock(),
        FalconSealSupport.prepareAttachBlock(),
        FalconSealSupport.roundChangeAttachBlock());
    // AERE 1(b) (2026-10-01, project section 2.3): H_r, the height from which the post-quantum commit seal binds its
    // round. ROUND-02 beside FIN-02: with H_fin armed and H_r unset or above it, the round of a commit would be bound by
    // ECDSA only between the two; refused unless confirmed with lateAfterFinality EQUAL to H_fin (28001 and the
    // rehearsal chains, where H_fin came first). ROUND-03: from H_r the commit seal binds the chain id, which must be the
    // genesis chain id. Both inert without H_fin / H_r (L1). The COMMIT-ROUND line is the second source the gates read
    // (the first is the live process).
    final long aereGenesisChainId =
        genesisConfigOptions.getChainId().map(java.math.BigInteger::longValue).orElse(0L);
    // 1(b) step 11 (2026-10-09): the H_r checks of startup (ROUND-02 with its brake exception, the late confirmation,
    // ROUND-03, the COMMIT-ROUND line) live in ONE method of this class, which build() calls here and the probes call
    // too (AereCommitRoundStartupTest), so the startup path itself is measured and not a copy of it.
    verifyCommitRoundAtStartup(AerePqFinality.finalityBlock(), aereAnchorConfig, aereGenesisChainId);
    // AERE AIP-22 stage 5: H_hdr (aere.pq.headerBlock), from which a header carries the proposer's post-quantum seal
    // and no ECDSA committed seal; refuses unless H_fin is at or below it (AERE-PQC-HDR-01). Inert when unset.
    AerePqHeaderSeal.installFromSystemProperties();
    if (AerePqHeaderSeal.headerBlock() != AerePqIdentity.NEVER) {
      LOG.info(
          "AERE PQ HEADER: H_hdr armed at {}; from it a header carries the proposer's post-quantum seal and NO ECDSA"
              + " committed seal",
          AerePqHeaderSeal.headerBlock());
    }
    // AERE AIP-22 stage E (b), package E06 (2026-11-01): H_e (aere.pq.ecdsaFreeBlock), read from its own property OUTSIDE the
    // anchor brake, as H_fin and H_hdr above (a braked configuration keeps it, draft 10.2 (i)); refuses unless H_e > H_hdr,
    // H_e >= H_fin, H_e >= H_r (inert under the brake, on the ROUND-02 predicate) and FIN-02 holds (AERE-PQC-E-01). Inert when
    // unset, which is every chain today; nothing in the message path reads H_e yet (packages E07, E09).
    // 2026-11-08 (review of E07): the decoding reads H_e from E07 on, the emission still does not (E09), so H_e set on a
    // binary without every Besu package of stage E refuses to start (AERE-PQC-E-06, judged on the genesis chain id: the
    // rehearsal waiver is refused on 2800 and 28001).
    verifyEcdsaFreeAtStartup(
        AerePqHeaderSeal.headerBlock(),
        AerePqFinality.finalityBlock(),
        aereAnchorConfig,
        PqFinalityLayersGuard::fromSystemConfig,
        aereGenesisChainId);
    if (AerePqFinality.finalityBlock() != AerePqIdentity.NEVER) {
      LOG.info(
          "AERE PQ FINALITY: H_fin armed at {}; from it a message's author is the id of its VERIFIED post-quantum seal and the"
              + " envelope's ECDSA is not read (four seal layers armed at or below it, this node seals: {})",
          AerePqFinality.finalityBlock(),
          FalconSealSupport.instance().signingEnabled());
    }

    PqAnchorSyncModeGuard.verifySyncModeOrAbort(
        syncConfig == null || syncConfig.getSyncMode() == null
            ? null
            : syncConfig.getSyncMode().name(),
        aereAnchorConfig);

    // AERE PERSISTENTA-SIGILII (2026-08-05): THE SECOND HALF of the chain death on a whole-fleet
    // restart. The first half is repaired above (BLOCAJ-REPORNIRE): the registry now arms at startup
    // from the chain head state, and all seven nodes reported SUCCEEDED. The chain died anyway, the
    // refusal only changing shape: "registry address-bound=TRUE ... Heard 0 seal(s)", frozen 150 s
    // on the first restart and 298 s on the second.
    //
    // WHY. Falcon seals over M(head) travel ONLY on the Commit messages of the head block. Those
    // messages are never repeated after a restart, and they exist nowhere else: the head block
    // carries in element 6 the certificate over its PARENT, not over itself. So every node started
    // with zero seals, nobody reached K, nobody could propose, and so nobody sent another Commit.
    // The same circular deadlock, one level down.
    //
    // WHY THIS IS NOT A8 IN NEW CLOTHES, and this is the whole security argument: the seal is
    // SELF-VERIFYING. Every seal read from the file is cryptographically verified again against the
    // anchored registry, over an M rebuilt from the head header this very process has just loaded,
    // exactly as the producer does at selection time. A forged file cannot inject a seal without
    // forging a Falcon-512 signature; all it can obtain is the empty cache an absent file already
    // gives. A8 was a REGISTRY of keys trusted because it sat in a file.
    //
    // Deliberately here: the registry is already armed by the block above (otherwise no seal could
    // resolve and the restore would have gone quiet for nothing), the chain head exists, and the
    // network and the QBFT machine have not started. Inert when the anchor is not armed, so chain
    // 2800 as it stands today sees nothing.
    if (aereAnchorConfig.everActive()) {
      PqSealCache.instance().enablePersistence(dataDirectory, aereAnchorConfig.chainId());
      // D-479 (2026-10-12, form 5): the seal file is written off the consensus thread, by a writer thread started
      // here (a failure to start it falls here, at startup, and leaves the writes where they were); fsync kept; at
      // most two head writes wait per height (the first and the newest) of the two highest heights. Measured on 2800,
      // the synchronous write cost 6-16 ms per heard Commit on the data volumes.
      // aere.pq.sealStore.background=false keeps the behaviour before.
      PqSealCache.instance().writeInBackground();
      try {
        final BlockHeader aereCapSigilii = blockchain.getChainHeadHeader();
        final int aereSigiliiRestaurate =
            PqSealCache.instance()
                .restoreFromDisk(
                    aereCapSigilii.getNumber(),
                    aereCapSigilii.getHash(),
                    PqSignerRegistry.falconSealSupport());
        LOG.info(
            "AERE PERSISTENTA-SIGILII: {} VERIFIED seal(s) restored for chain head {} ({}). The "
                + "threshold demanded at the next height is K={}. Zero means this node cannot "
                + "propose until it hears a Commit, which after a fleet restart with K>0 never "
                + "happens again on its own.",
            aereSigiliiRestaurate,
            aereCapSigilii.getNumber(),
            aereCapSigilii.getHash(),
            aereAnchorConfig.minSealsAt(aereCapSigilii.getNumber() + 1L));
      } catch (final Exception e) {
        LOG.warn(
            "AERE PERSISTENTA-SIGILII: restoring the chain head seals could not be done ({}); the "
                + "node starts with an empty cache, exactly as before this repair.",
            e.toString());
      }
      // AIP-21, SECOND HALF (2026-09-18): the finality WINDOW survives the restart too. Same
      // security argument as above, one step further: a journal frame counts only if its hash is
      // the canonical hash THIS chain holds at that height, and each seal only if it verifies now
      // against the registry epoch bound there. A forged journal buys an empty window.
      try {
        final BlockHeader aereCapFereastra = blockchain.getChainHeadHeader();
        final int aereFereastraRestaurata =
            PqSealCache.instance()
                .restoreWindowFromDisk(
                    aereCapFereastra.getNumber(),
                    aereInaltime ->
                        blockchain.getBlockHeader(aereInaltime).map(BlockHeader::getHash),
                    PqSignerRegistry.falconSealSupport());
        LOG.info(
            "AERE FEREASTRA-SIGILII (AIP-21): {} VERIFIED seal(s) restored into the finality window "
                + "below chain head {}; aere_getPqFinality answers for those blocks again.",
            aereFereastraRestaurata,
            aereCapFereastra.getNumber());
      } catch (final Exception e) {
        LOG.warn(
            "AERE FEREASTRA-SIGILII (AIP-21): the finality window could not be restored ({}); the "
                + "node answers 'unavailable' for blocks heard before this restart, as before.",
            e.toString());
      }
    }

    final BftExecutors bftExecutors =
        BftExecutors.create(metricsSystem, BftExecutors.ConsensusType.QBFT);
    final QbftBlockCodec blockEncoder = new QbftBlockCodecAdaptor(qbftExtraDataCodec);
    // AERE 1(b): the producer resolves the pending round-bound seals (D-339 at r > 0) of an anchor's parent by
    // rebuilding the parent's round-r hash, which needs this chain's extraData codec.
    org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.useExtraDataCodec(
        qbftExtraDataCodec);

    final Address localAddress = Util.publicKeyToAddress(nodeKey.getPublicKey());
    final BftProtocolSchedule bftProtocolSchedule = (BftProtocolSchedule) protocolSchedule;
    QbftProtocolSchedule qbftProtocolSchedule =
        new QbftProtocolScheduleAdaptor(bftProtocolSchedule, protocolContext);
    final QbftBlockCreatorFactory blockCreatorFactory =
        new QbftBlockCreatorFactory(
            transactionPool,
            protocolContext,
            bftProtocolSchedule,
            qbftForksSchedule,
            miningConfiguration,
            localAddress,
            qbftExtraDataCodec,
            ethProtocolManager.ethContext().getScheduler());

    final ValidatorProvider validatorProvider;
    if (qbftConfig.getStartBlock().isPresent()) {
      validatorProvider =
          protocolContext
              .getConsensusContext(BftContext.class, qbftConfig.getStartBlock().getAsLong())
              .getValidatorProvider();
    } else {
      validatorProvider =
          protocolContext.getConsensusContext(BftContext.class).getValidatorProvider();
    }

    // AERE D-412 (2026-09-26), Rule C: arm the propagation adoption gate. From AIP-22 stage 5 a valid
    // header carries only the proposer's single Falcon seal, so it no longer proves a quorum agreed the
    // block; a single key could forge one and, until this gate, honest validators adopted it via NewBlock
    // and built on top (measured on rep28098). The gate lets this node refuse to ADOPT such a propagated
    // block at the tip of its own consensus height unless it holds a post-quantum commit quorum for it
    // (heard on AIP-21 Commit seals). Block VALIDITY is unchanged (sync still imports it); only
    // ADOPTION-at-the-tip is gated, only for a validator, only from H_hdr. Inert here on any chain whose
    // H_hdr is unset, which is chain 2800 today. Placed after the validator set is resolved (localAddress
    // and validatorProvider both exist) and before the network and the QBFT machine start.
    // D-419 (2026-09-27): the gate defaults to OBSERVE (logs every block it would refuse, adopts it); ENFORCE
    // wedged a validator that missed one height's commits on testnet 28001 and must be asked for explicitly.
    // AERE D-412 rule D (step 3, 2026-09-30): H_ev (aere.d412.hev) UNSET keeps everything below exactly as
    // it was. SET: the gate is ALLOW (kept as an OBSERVE counter, never refusing) because the decided head
    // replaces it, and ENFORCE asked for explicitly refuses to start (AERE-D412-CONF-02).
    final long aereD412Hev = AereD412DecidedWiring.activationHeightFromSystem();
    AereD412DecidedWiring.verifyGateModeFromSystemOrAbort(aereD412Hev);
    LOG.info("AERE D-412: {}", AereD412DecidedWiring.describe(aereD412Hev));
    if (aereAnchorConfig.everActive()) {
      final PqTipAdoptionGate tipGate =
          AereD412DecidedWiring.tipGate(
              aereD412Hev, validatorProvider, localAddress, aereAnchorConfig.chainId());
      PropagatedBlockAdoptionGate.install(tipGate);
      LOG.info(
          "AERE D-412: propagation adoption gate armed in {} mode; a propagated block at the tip {} "
              + "without a post-quantum commit quorum from H_hdr={} (unset means never on this node).",
          tipGate.isEnforcing() ? "ENFORCE" : "OBSERVE",
          tipGate.isEnforcing() ? "is NOT adopted" : "is adopted and logged",
          AerePqHeaderSeal.headerBlock());
    }

    // AERE D-412 (2026-09-26), Rule B1: post-quantum FINALITY TAGS (see AerePqFinalityTags). finalized/safe = the block the
    // last canonical anchor's certificate DECIDES; monotonic; never moved back by a reorg (AERE-PQC-FIN-01). No validity,
    // fork-choice or import is touched. Proven live on rep28098 2026-09-26.
    // AERE-Q3-BUNIC (teza Q3, D-470, 2026-10-01): "decides" has ONE answer, AereCertifiedDecision, read here, by Q3 and by the
    // restart: below H_hdr the anchor's parent (as before), from H_hdr its grandparent on f + 1 re-verified seals of distinct
    // members with the parent at or above H_ev. The post-quantum commit seal carries no round, so K seals over the parent
    // never showed the parent decided (Teorema 1, AereRoundFreeCertificateTest). With H_ev unset the tags do not move above
    // H_hdr on this node: nothing there proves a block decided.
    final AereCertifiedDecision aereCertifiedDecision =
        AereD412DecidedWiring.certifiedDecision(
            aereAnchorConfig, qbftExtraDataCodec, validatorProvider, aereD412Hev);
    if (aereAnchorConfig.everActive()) {
      AerePqFinalityTags.installDecided(
          aereAnchorConfig, blockchain, aereCertifiedDecision.over(blockchain));
      LOG.info(
          "AERE D-412 B1: finalized/safe tags follow what the last certified anchor decides (interval {} at the head).",
          aereAnchorConfig.intervalAt(blockchain.getChainHeadBlockNumber()));
    }

    // AERE D-412 rule D (step 3): the DECIDED HEAD, on validators only. Its block choice rule is installed on
    // the chain (a head compatible with D beats an incompatible one, whatever its difficulty), D is restored
    // from the durable file and the finalized tag (B1, set just above), and D is handed to the adaptor and the
    // final state below, so this node's consensus runs on D, not on a provisional canonical head. A reader, or
    // any node with H_ev unset, gets nothing here and stays exactly as before. The durable D is taken FIRST; the
    // finalized tag counts at this restart only when it is what a canonical anchor's certificate decides
    // (AereCertifiedDecision) and it is on the durable D's line. A durable D whose block was lost stays a floor
    // below which the node neither proposes nor votes. 2026-10-01 (teza Q3, D-470): the head proved by the
    // restored post-quantum commit seals is NO LONGER taken (sealedHeadEvidence is gone): those seals carry no
    // round, so a quorum of them never showed a block decided (RF1-4b took an undecided sibling with it).
    final AereDecidedHead aereDecidedHead =
        AereD412DecidedWiring.installHead(
                blockchain,
                aereD412Hev,
                AereD412DecidedWiring.configured(aereD412Hev)
                    && AereD412DecidedWiring.isValidatorNode(
                        FalconSealSupport.instance().signingEnabled(),
                        validatorProvider.getValidatorsAtHead(),
                        localAddress,
                        // D-571: the set at the head seals head + 1, so the node is looked for as it is named there
                        blockchain.getChainHeadBlockNumber() + 1L),
                dataDirectory,
                AereD412DecidedWiring.alarm(),
                AereD412DecidedWiring.finalizedProves(
                    blockchain, aereAnchorConfig, aereCertifiedDecision),
                // AERE D-587: the node's address, recorded and compared by the rule-D state directory
                localAddress.toHexString())
            .orElse(null);

    // AERE GARDA-PRAG (2026-08-02): refuse to start on a seal threshold that STOPS the chain.
    //
    // Measured before this line was written: nothing anywhere refused a threshold value. Searched
    // the whole fork tree for any occurrence of minSeals near quorum, throw, refuse, abort or
    // Illegal, and there were ZERO. PqAnchorConfig rejects a negative K and a step scheduled below
    // the activation height, and nothing else; the only other check, PqAnchorProducer's
    // warnIfActivationHeightCanRefuse, writes one LOG.error and returns. So a value at or above the
    // QBFT quorum was a configuration a node accepted in silence and then halted on.
    //
    // Placed here rather than beside the other three startup guards because this is the FIRST point
    // at which the validator set is resolved, and the bound is a function of its size. It is still
    // before the network exists (ValidatorPeers is built below) and before the QBFT state machine is
    // created, so a refusal here is a clean refusal to start rather than a mid-flight halt.
    PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(
        aereAnchorConfig, validatorProvider.getValidatorsAtHead().size());
    final QbftValidatorProvider qbftValidatorProvider =
        new QbftValidatorProviderAdaptor(validatorProvider);

    final QbftBlockInterface qbftBlockInterface = new QbftBlockInterfaceAdaptor(bftBlockInterface);

    final ProposerSelector proposerSelector =
        new BftProposerSelector(blockchain, bftBlockInterface, true, validatorProvider);

    // NOTE: peers should not be used for accessing the network as it does not enforce the
    // "only send once" filter applied by the UniqueMessageMulticaster.
    peers = new ValidatorPeers(validatorProvider, Istanbul100SubProtocol.NAME);

    final UniqueMessageMulticaster uniqueMessageMulticaster =
        new UniqueMessageMulticaster(peers, qbftConfig.getGossipedHistoryLimit());

    final QbftGossiperImpl gossiper = new QbftGossiperImpl(uniqueMessageMulticaster, blockEncoder);

    final QbftFinalState finalState =
        new QbftFinalStateImpl(
            validatorProvider,
            nodeKey,
            Util.publicKeyToAddress(nodeKey.getPublicKey()),
            proposerSelector,
            uniqueMessageMulticaster,
            new RoundTimer(
                bftEventQueue,
                new BftRoundExpiryTimeCalculator(
                    Duration.ofSeconds(qbftConfig.getRequestTimeoutSeconds())),
                bftExecutors),
            new BlockTimer(bftEventQueue, qbftForksSchedule, bftExecutors, clock),
            new QbftBlockCreatorFactoryAdaptor(blockCreatorFactory, qbftExtraDataCodec),
            clock,
            aereDecidedHead,
            // D-571: the head's number, so that isLocalNodeValidator looks for this node as local() names it at the height the
            // set it compares with seals (head + 1, or D + 1 under rule D)
            blockchain::getChainHeadBlockNumber);

    final MessageValidatorFactory messageValidatorFactory =
        new MessageValidatorFactory(
            proposerSelector, qbftProtocolSchedule, qbftValidatorProvider, qbftBlockInterface);

    final Subscribers<QbftMinedBlockObserver> minedBlockObservers = Subscribers.create();
    minedBlockObservers.subscribe(
        qbftBlock -> ethProtocolManager.blockMined(AdaptorUtil.toBesuBlock(qbftBlock)));
    minedBlockObservers.subscribe(
        qbftBlock ->
            blockLogger(transactionPool, localAddress)
                .blockMined(AdaptorUtil.toBesuBlock(qbftBlock)));

    final EthSynchronizerUpdater synchronizerUpdater =
        new EthSynchronizerUpdater(ethProtocolManager.ethContext().getEthPeers());
    // AERE stage E (b), E04 (2026-11-04, AIP-22 10.6 entry 9): QBFT's future buffer is AereFutureMessageBuffer (membership before
    // the buffer, (author, envelope class) places, per-class pools, each side of H_e its own); upstream's FutureMessageBuffer is
    // generic and stays as it is for IBFT
    final FutureMessageBuffer<QbftMessage> futureMessageBuffer =
        new AereFutureMessageBuffer(
            qbftConfig.getFutureMessagesMaxDistance(),
            qbftConfig.getFutureMessagesLimit(),
            blockchain.getChainHeadBlockNumber(),
            new FutureMessageSynchronizerHandler(synchronizerUpdater));
    final MessageTracker duplicateMessageTracker =
        new MessageTracker(qbftConfig.getDuplicateMessageLimit());

    final MessageFactory messageFactory = new MessageFactory(nodeKey, blockEncoder);

    QbftRoundFactory qbftRoundFactory =
        new QbftRoundFactory(
            finalState,
            qbftBlockInterface,
            qbftProtocolSchedule,
            minedBlockObservers,
            messageValidatorFactory,
            messageFactory);
    QbftBlockHeightManagerFactory qbftBlockHeightManagerFactory =
        new QbftBlockHeightManagerFactory(
            finalState,
            qbftRoundFactory,
            messageValidatorFactory,
            messageFactory,
            qbftValidatorProvider,
            new QbftValidatorModeTransitionLoggerAdaptor(
                new ValidatorModeTransitionLogger(qbftForksSchedule)));

    qbftBlockHeightManagerFactory.isEarlyRoundChangeEnabled(isEarlyRoundChangeEnabled);

    final QbftEventHandler qbftController =
        new QbftController(
            new QbftBlockchainAdaptor(blockchain, aereDecidedHead),
            finalState,
            qbftBlockHeightManagerFactory,
            gossiper,
            duplicateMessageTracker,
            futureMessageBuffer,
            blockEncoder);
    // AERE D-606 (2026-11-07): the future buffer names an outsider voted in by a known block of the height in progress (the set
    // after that block, from the vote tally), and holds it out of reach of a flood of outsiders
    if (qbftController instanceof QbftController aereController) {
      aereController.aereSetAfter(qbftValidatorProvider::getValidatorsAfterBlock);
      // AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 "The verification memo"): the memo of positive verdicts of Falcon-512
      // seals, consulted only for messages of height H_e or above (inert with H_e unset), pruned by the controller with the
      // windows of 10.8 step 1 when a height starts
      final AereVerificationMemo aereMemo = new AereVerificationMemo();
      AerePqFinality.installMemo(aereMemo);
      aereController.aereUseMemo(aereMemo);
      // AERE stage E (b), E13 (2026-11-22; AIP-22 10.8 "A per-peer rate bound", "While the node itself judges nothing"): what
      // the per-peer bound of the controller cannot know by itself: the registry of this node PENDING (D-358: nothing is verified,
      // so nothing is charged) and this node out of sync (everything it receives is outside its windows). While either holds, the
      // state refusals are counted and charged to nobody. The bound itself reads its sizes at construction (aere.pq.peerBound.*)
      // and refuses the start on a size that is not a positive number (AERE-PQC-E13-01).
      aereController.aereJudgesUnless(
          () -> FalconSealSupport.instance().lateAnchorPending(), () -> !syncState.isInSync());
    }
    // AERE D-412 rule D (step 3): the wiring (collector, echo, replay, own-round decision, advance of D on its own
    // executor, NewChainHead(D) into this event queue) becomes the process hook of the controller and the rounds.
    // The echo goes through the validator peers directly: the gossip multicaster sends a message only once.
    if (aereDecidedHead != null) {
      AereD412DecidedWiring.installConsensus(
          blockchain,
          aereDecidedHead,
          validatorProvider,
          qbftBlockInterface,
          peers,
          bftEventQueue,
          aereAnchorConfig,
          aereCertifiedDecision,
          blockEncoder,
          qbftExtraDataCodec,
          dataDirectory,
          qbftProtocolSchedule);
    }
    final BftEventHandler bftEventHandler = new BftEventHandlerAdaptor(qbftController);

    final EventMultiplexer eventMultiplexer = new EventMultiplexer(bftEventHandler);
    final BftProcessor bftProcessor = new BftProcessor(bftEventQueue, eventMultiplexer);

    final MiningCoordinator miningCoordinator =
        new BftMiningCoordinator(
            bftExecutors,
            bftEventHandler,
            bftProcessor,
            blockCreatorFactory,
            blockchain,
            bftEventQueue,
            syncState);

    // Update the next block period in seconds according to the transition schedule
    protocolContext
        .getBlockchain()
        .observeBlockAdded(
            o -> {
              miningConfiguration.setBlockPeriodSeconds(
                  qbftForksSchedule
                      .getFork(o.getHeader().getNumber() + 1, o.getHeader().getTimestamp())
                      .getValue()
                      .getBlockPeriodSeconds());
              miningConfiguration.setEmptyBlockPeriodSeconds(
                  qbftForksSchedule
                      .getFork(o.getHeader().getNumber() + 1, o.getHeader().getTimestamp())
                      .getValue()
                      .getEmptyBlockPeriodSeconds());
            });

    return miningCoordinator;
  }

  @Override
  protected PluginServiceFactory createAdditionalPluginServices(
      final Blockchain blockchain, final ProtocolContext protocolContext) {
    final ValidatorProvider validatorProvider =
        protocolContext.getConsensusContext(BftContext.class).getValidatorProvider();
    return new BftQueryPluginServiceFactory(
        blockchain, qbftExtraDataCodec, validatorProvider, nodeKey, "qbft");
  }

  @Override
  protected ProtocolSchedule createProtocolSchedule() {
    return QbftProtocolScheduleBuilder.create(
        genesisConfigOptions,
        qbftForksSchedule,
        isRevertReasonEnabled,
        qbftExtraDataCodec,
        evmConfiguration,
        miningConfiguration,
        badBlockManager,
        isParallelTxProcessingEnabled,
        balConfiguration,
        metricsSystem);
  }

  @Override
  protected void validateContext(final ProtocolContext context) {
    final BlockHeader genesisBlockHeader = context.getBlockchain().getGenesisBlock().getHeader();

    if (usingValidatorContractModeButSignersExistIn(genesisBlockHeader)) {
      LOG.warn(
          "Using validator contract mode but genesis block contains signers - the genesis block signers will not be used.");
    }

    if (usingValidatorBlockHeaderModeButNoSignersIn(genesisBlockHeader)) {
      LOG.warn("Genesis block contains no signers - chain will not progress.");
    }
  }

  private boolean usingValidatorContractModeButSignersExistIn(
      final BlockHeader genesisBlockHeader) {
    return isValidatorContractMode() && signersExistIn(genesisBlockHeader);
  }

  private boolean usingValidatorBlockHeaderModeButNoSignersIn(
      final BlockHeader genesisBlockHeader) {
    return !isValidatorContractMode() && !signersExistIn(genesisBlockHeader);
  }

  private boolean isValidatorContractMode() {
    return genesisConfigOptions.getQbftConfigOptions().isValidatorContractMode();
  }

  private boolean signersExistIn(final BlockHeader genesisBlockHeader) {
    return !bftBlockInterface.validatorsInBlock(genesisBlockHeader).isEmpty();
  }

  @Override
  protected BftContext createConsensusContext(
      final Blockchain blockchain,
      final WorldStateArchive worldStateArchive,
      final ProtocolSchedule protocolSchedule) {
    final long startBlock =
        qbftConfig.getStartBlock().isPresent() ? qbftConfig.getStartBlock().getAsLong() : 0;
    final EpochManager epochManager = new EpochManager(qbftConfig.getEpochLength(), startBlock);

    final BftValidatorOverrides validatorOverrides =
        convertBftForks(genesisConfigOptions.getTransitions().getQbftForks());
    final BlockValidatorProvider blockValidatorProvider =
        BlockValidatorProvider.forkingValidatorProvider(
            blockchain, epochManager, bftBlockInterface, validatorOverrides);

    transactionValidatorProvider =
        new TransactionValidatorProvider(
            blockchain, new ValidatorContractController(transactionSimulator), qbftForksSchedule);

    final ValidatorProvider validatorProvider =
        new ForkingValidatorProvider(
            blockchain, qbftForksSchedule, blockValidatorProvider, transactionValidatorProvider);

    return new BftContext(validatorProvider, epochManager, bftBlockInterface);
  }

  private BftValidatorOverrides convertBftForks(final List<QbftFork> bftForks) {
    final Map<Long, List<Address>> result = new HashMap<>();

    for (final BftFork fork : bftForks) {
      fork.getValidators()
          .ifPresent(
              validators ->
                  result.put(
                      fork.getForkBlock(),
                      validators.stream()
                          .map(Address::fromHexString)
                          .collect(Collectors.toList())));
    }

    return new BftValidatorOverrides(result);
  }

  /**
   * AERE A8: read a genesis {@code config.*} value that Besu itself does not model, out of the
   * genesis configuration THIS NODE BOOTED WITH.
   *
   * <p>Besu's {@code GenesisConfigOptions.asMap()} cannot be used for this: it is an allow-list of
   * the keys Besu knows about, so a key of ours is simply absent from it and the guard would read
   * "no schedule" on a genesis that plainly carries one. That failure would be silent and would
   * disarm the binding on exactly the fleet that had configured it, which is worse than not having
   * written it.
   *
   * <p>MEASURED, and it is why the lookup is done twice: Besu normalises every genesis config key
   * to lower case in {@code GenesisReader} via {@code JsonUtil.normalizeKeys}, so {@code
   * pqRegistryHash} as written by an operator arrives here as {@code pqregistryhash}. Looking up
   * only the camel-case spelling would find nothing on a real genesis file. Both spellings are
   * tried so the guard cannot be switched off by a rebase that changes the normalisation.
   *
   * <p>Returns null when the key is absent, which {@code PqRegistryHash.parseSchedule} turns into
   * the empty schedule, i.e. nothing is enforced and the existing chain is untouched.
   */
  private com.fasterxml.jackson.databind.JsonNode aereGenesisConfigNode(final String key) {
    if (!(genesisConfigOptions instanceof JsonGenesisConfigOptions)) {
      LOG.warn(
          "AERE PQC A8: the genesis configuration is a {}, not the JSON-backed implementation, so "
              + "config.{} cannot be read and the Falcon registry binding is NOT ENFORCED on this "
              + "node. A binding everybody believes is on and is not is worse than no binding.",
          genesisConfigOptions.getClass().getName(),
          key);
      return null;
    }
    final JsonGenesisConfigOptions json = (JsonGenesisConfigOptions) genesisConfigOptions;
    final com.fasterxml.jackson.databind.JsonNode exact = json.aereRawConfigValue(key);
    return exact != null
        ? exact
        : json.aereRawConfigValue(key.toLowerCase(java.util.Locale.ROOT));
  }

  /**
   * AERE 1(b): the H_r checks of startup, called by {@code build()} with the anchor configuration it read ONCE and the
   * genesis chain id; refuses (throws) or returns, and writes the startup lines the gates read.
   *
   * <ul>
   *   <li>ROUND-02 (project section 2.3): with H_fin armed and H_r unset or above it, the round of a commit would be
   *       bound by ECDSA only between the two; refused unless confirmed with lateAfterFinality EQUAL to H_fin (28001 and
   *       the rehearsal chains, where H_fin came first). It takes the configuration OBJECT, not its H_r alone, and is
   *       inert under the anchor brake on this node (1(b) step 11, 2026-10-09, nm-consens-02): under the brake every
   *       commit seal signs the round-specific ECDSA committed-seal hash, so the gap ROUND-02 guards does not exist
   *       (the reasoning is written at {@link PqFinalityLayersGuard#roundGapClosedByEcdsaForm}). Until that date a
   *       braked node with H_fin armed (2800 from T4) was refused here, because the braked configuration carries no
   *       H_r: the brake could not engage. The exception is the BRAKE only (2026-10-10, review of consensus M1): a node
   *       with no anchor at all and no brake, H_fin armed, is refused, as in the second client.
   *   <li>ROUND-03: from H_r the commit seal binds the chain id, which must be the genesis chain id.
   *   <li>The line {@code AERE PQ COMMIT-ROUND: H_r=...}, the second source the gates read (the first is the live
   *       process); its text is unchanged since step 3.
   * </ul>
   *
   * <p>All inert without H_fin / H_r (L1).
   *
   * @param hFin H_fin as armed on this node ({@code AerePqFinality.finalityBlock()}), or NEVER
   * @param anchorConfig the anchor configuration build() read once
   * @param genesisChainId the genesis chain id of this node
   * @throws IllegalStateException AERE-PQC-ROUND-02 or AERE-PQC-ROUND-03
   */
  static void verifyCommitRoundAtStartup(
      final long hFin, final PqAnchorConfig anchorConfig, final long genesisChainId) {
    PqFinalityLayersGuard.verifyRoundOrAbort(hFin, anchorConfig, genesisChainId);
    if (hFin != AerePqIdentity.NEVER && PqFinalityLayersGuard.roundGapClosedByEcdsaForm(anchorConfig)) {
      // deliberately without the refusal codes in the text: the tools that read this log for a refusal match them
      LOG.warn(
          "AERE PQ ANCHOR: not in force on this node (the brake) while H_fin={} is armed: every commit seal signs the"
              + " round-specific ECDSA committed-seal hash, so the H_fin / H_r order is not checked here. The brake"
              + " goes on every node: alone on it, this node's seals sign a form the others do not verify.",
          hFin);
    } else if (PqFinalityLayersGuard.roundLateConfirmed(
        hFin,
        anchorConfig.commitRoundBlock(),
        PqFinalityLayersGuard.lateAfterFinalityFromSystemConfig(),
        genesisChainId)) {
      LOG.warn(
          "AERE PQ COMMIT-ROUND ({}): H_fin={} came before H_r ({}); between them the round of a commit was bound"
              + " by the ECDSA commit seal only (history, confirmed with {}).",
          PqFinalityLayersGuard.CODE_ROUND_02,
          hFin,
          anchorConfig.commitRoundBlock() == PqAnchorConfig.NEVER
              ? "unset"
              : anchorConfig.commitRoundBlock(),
          PqFinalityLayersGuard.PROPERTY_ROUND_LATE_AFTER_FINALITY);
    }
    final java.util.Optional<String> aereRound03 = anchorConfig.roundChainIdRefusal(genesisChainId);
    if (aereRound03.isPresent()) {
      throw new IllegalStateException(aereRound03.get());
    }
    final long aereHr = anchorConfig.commitRoundBlock();
    LOG.info(
        "AERE PQ COMMIT-ROUND: H_r={}, COMMIT-2 from block {}, certificate v3 from anchor {}",
        aereHr == PqAnchorConfig.NEVER ? "unset" : Long.toString(aereHr),
        aereHr == PqAnchorConfig.NEVER ? "never" : Long.toString(aereHr - 1L),
        aereHr == PqAnchorConfig.NEVER ? "never" : Long.toString(aereHr));
  }

  /**
   * AERE AIP-22 stage E (b), package E06 (2026-11-01): the H_e step of startup, called by {@code build()} right after H_hdr
   * is installed, with the anchor configuration it read ONCE; the probe (AereEcdsaFreeStartupTest) calls the same method,
   * so the startup path is measured and not a copy of it.
   *
   * <ul>
   *   <li>H_e is read from {@code aere.pq.ecdsaFreeBlock} alone ({@link AerePqEcdsaFree#installFromSystemProperties}),
   *       never through the anchor configuration: the anchor brake does not drop it (draft 10.2 (i));
   *   <li>E14 (2026-11-17): the end height ({@code aere.pq.ecdsaFreeEndBlock}, read beside H_e) is judged first, with H_e
   *       set or not, by AERE-PQC-E-07 ({@link AerePqEcdsaFree#endRefusal}: not without H_e, above it, every row of the
   *       epochs in force from it with an ECDSA link); on a refusal both heights are uninstalled and the refusal thrown;
   *   <li>AERE-PQC-E-01 ({@link PqFinalityLayersGuard#ecdsaFreeRefusal}): H_e > H_hdr, H_e >= H_fin, H_e >= H_r
   *       (inert under the brake) and FIN-02 over the layers {@code build()} hands in (the ones FIN-02 judged above);
   *       on a refusal H_e is uninstalled and the refusal thrown;
   *   <li>AERE-PQC-E-06 ({@link PqFinalityLayersGuard#stageEBinaryRefusal}, 2026-11-08, review of E07): after E-01, H_e
   *       refuses on a binary that does not declare every Besu package of stage E ({@link
   *       AerePqEcdsaFree#PACKAGES_IN_THIS_BINARY}); the rehearsal waiver ({@link
   *       AerePqEcdsaFree#PROPERTY_REHEARSAL_PARTIAL}) is judged on the GENESIS chain id and refused on 2800 and 28001; a
   *       start under the waiver writes an ERROR line naming the missing packages;
   *   <li>the line {@code AERE PQ ECDSA-FREE: H_e=...}, the second source a fleet gate reads (the first is the live
   *       process), written only when H_e is set; with it unset nothing is read, judged or logged (today's startup).
   * </ul>
   *
   * @param hHdr H_hdr as armed on this node, or NEVER
   * @param hFin H_fin as armed on this node, or NEVER
   * @param anchorConfig the anchor configuration build() read once
   * @param layers the four seal layers ({@code PqFinalityLayersGuard::fromSystemConfig} in build()), asked only with H_e set
   * @param genesisChainId the chain id of the genesis (0 when it names none)
   * @throws IllegalStateException AERE-PQC-E-07 (the end height, judged first), AERE-PQC-E-01, AERE-PQC-E-06
   */
  static void verifyEcdsaFreeAtStartup(
      final long hHdr,
      final long hFin,
      final PqAnchorConfig anchorConfig,
      final java.util.function.Supplier<java.util.List<PqFinalityLayersGuard.Layer>> layers,
      final long genesisChainId) {
    AerePqEcdsaFree.installFromSystemProperties();
    final long hE = AerePqEcdsaFree.ecdsaFreeBlock();
    // E14 (2026-11-17, draft 10.2 "Ending stage E"): the end height is judged before anything else and with H_e unset too (an end
    // height without H_e refuses), against the registry the identity installed above (AERE-PQC-E-07); on a refusal both heights
    // are uninstalled and the refusal thrown
    final long hEnd = AerePqEcdsaFree.ecdsaFreeEndBlock();
    final java.util.Optional<String> aereEnd = AerePqEcdsaFree.endRefusal(hE, hEnd);
    if (aereEnd.isPresent()) {
      AerePqEcdsaFree.uninstall();
      throw new IllegalStateException(aereEnd.get());
    }
    if (hE == AerePqIdentity.NEVER) {
      return;
    }
    final java.util.Optional<String> refusal =
        PqFinalityLayersGuard.ecdsaFreeRefusal(hE, hHdr, hFin, anchorConfig, layers);
    if (refusal.isPresent()) {
      AerePqEcdsaFree.uninstall();
      throw new IllegalStateException(refusal.get());
    }
    final java.util.Optional<String> partial =
        PqFinalityLayersGuard.stageEBinaryRefusal(
            hE,
            genesisChainId,
            System.getProperty(AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL),
            AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY);
    if (partial.isPresent()) {
      AerePqEcdsaFree.uninstall();
      throw new IllegalStateException(partial.get());
    }
    final java.util.List<String> missing = AerePqEcdsaFree.missingPackages(AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY);
    if (!missing.isEmpty()) {
      LOG.error(
          "AERE PQ ECDSA-FREE: REHEARSAL BINARY with H_e={} on chain {}: this binary lacks the stage-E packages {} (the"
              + " startup refusal E-06 is waived by {}=true, which chains 2800 and 28001 refuse); it MUST NOT run with H_e"
              + " on a public chain",
          hE,
          genesisChainId,
          missing,
          AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL);
    }
    // E14 (2026-11-17): the line names the end height too ("end=never" when unset); the fleet gate reads it as the second
    // source, after the live process
    LOG.info(
        "AERE PQ ECDSA-FREE: H_e={}; from it a consensus message carries no ECDSA (stage-E packages in this binary: {});"
            + " H_hdr={}, H_fin={}, anchor brake {}; end={}",
        hE,
        AerePqEcdsaFree.STAGE_E_BESU_PACKAGES.stream()
            .filter(AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY::contains)
            .toList(),
        hHdr,
        hFin,
        PqFinalityLayersGuard.roundGapClosedByEcdsaForm(anchorConfig) ? "ON (H_e kept, the H_r clause inert)" : "off",
        hEnd == AerePqIdentity.NEVER
            ? "never"
            : hEnd + " (from it every height is judged with the envelope again, the class of D-454 included)");
  }

  private static MinedBlockObserver blockLogger(
      final TransactionPool transactionPool, final Address localAddress) {
    return block ->
        LOG.info(
            String.format(
                "%s %s #%,d / %d tx / %d pending / %,d (%01.1f%%) gas / (%s)",
                block.getHeader().getCoinbase().equals(localAddress) ? "Produced" : "Imported",
                block.getBody().getTransactions().isEmpty() ? "empty block" : "block",
                block.getHeader().getNumber(),
                block.getBody().getTransactions().size(),
                transactionPool.count(),
                block.getHeader().getGasUsed(),
                (block.getHeader().getGasUsed() * 100.0) / block.getHeader().getGasLimit(),
                block.getHash().getBytes().toHexString()));
  }
}
