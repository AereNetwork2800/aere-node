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
package org.hyperledger.besu.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;

import org.hyperledger.besu.components.BesuComponent;
import org.hyperledger.besu.config.CheckpointConfigOptions;
import org.hyperledger.besu.config.GenesisConfig;
import org.hyperledger.besu.config.GenesisConfigOptions;
import org.hyperledger.besu.config.JsonQbftConfigOptions;
import org.hyperledger.besu.config.TransitionsConfigOptions;
import org.hyperledger.besu.consensus.common.bft.AereDecidedBlockChoiceRule;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.Vote;
import org.hyperledger.besu.consensus.common.bft.blockcreation.BftMiningCoordinator;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.MutableQbftConfigOptions;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.consensus.qbft.adaptor.BftEventHandlerAdaptor;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedConsensus;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedHook;
import org.hyperledger.besu.consensus.qbft.core.statemachine.QbftController;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.api.ImmutableApiConfiguration;
import org.hyperledger.besu.ethereum.blockcreation.MiningCoordinator;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;
import org.hyperledger.besu.ethereum.core.MiningConfiguration;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.eth.EthProtocolConfiguration;
import org.hyperledger.besu.ethereum.eth.sync.SyncMode;
import org.hyperledger.besu.ethereum.eth.sync.SynchronizerConfiguration;
import org.hyperledger.besu.ethereum.eth.sync.snapsync.SnapSyncConfiguration;
import org.hyperledger.besu.ethereum.eth.transactions.TransactionPoolConfiguration;
import org.hyperledger.besu.ethereum.mainnet.MainnetBlockHeaderFunctions;
import org.hyperledger.besu.ethereum.p2p.config.NetworkingConfiguration;
import org.hyperledger.besu.ethereum.storage.StorageProvider;
import org.hyperledger.besu.ethereum.storage.keyvalue.KeyValueStoragePrefixedKeyBlockchainStorage;
import org.hyperledger.besu.ethereum.storage.keyvalue.VariablesKeyValueStorage;
import org.hyperledger.besu.ethereum.trie.forest.storage.ForestWorldStateKeyValueStorage;
import org.hyperledger.besu.ethereum.worldstate.DataStorageConfiguration;
import org.hyperledger.besu.ethereum.worldstate.WorldStateStorageCoordinator;
import org.hyperledger.besu.evm.internal.EvmConfiguration;
import org.hyperledger.besu.metrics.noop.NoOpMetricsSystem;
import org.hyperledger.besu.plugin.services.storage.WorldStatePreimageStorage;
import org.hyperledger.besu.services.kvstore.InMemoryKeyValueStorage;

import java.lang.reflect.Field;
import java.math.BigInteger;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Optional;

import com.google.common.collect.Range;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 3, after the adversarial review of 2026-09-30: the REAL
 * {@link QbftBesuControllerBuilder}, run through {@code build()} and so through {@code
 * createMiningCoordinator}, the method that hands D to the adaptor and to the final state, installs the
 * wiring and decides who is a validator. Until this proof nothing executed those lines: the three
 * upstream probes that run {@code build()} on a BFT builder fail before it, on a snap configuration
 * their fixture does not give ({@code SnapProtocolManager.java:93}, the D-434h patch).
 *
 * <p>The fixture is the upstream one ({@code AbstractBftBesuControllerBuilderTest}) with two
 * differences: the synchronizer configuration GIVES the default snap configuration (what every real
 * node has), and the genesis validators and H_ev ({@code aere.d412.hev}) are chosen per proof. What is
 * read after the build is what the node runs: the QBFT controller behind the mining coordinator (by
 * reflection, three fields), its adaptor and its final state, the process hook, the chain's block
 * choice rule.
 *
 * <ul>
 *   <li>a VALIDATOR with H_ev = 1: after a provisional block 1 that votes a second validator in, the
 *       controller's head is D (genesis) and its set is the set after D, the wiring is the hook and the
 *       decided head's rule is on the chain;
 *   <li>a READER with H_ev = 1: nothing of rule D, the controller follows the canonical head;
 *   <li>a validator with H_ev UNSET: today's node, nothing of rule D;
 *   <li>(2026-10-01, second review of step 3) H_ev = 1 with ENFORCE of the old propagation gate asked
 *       for: the builder itself refuses to start (CONF-02), not only the helper it calls.
 * </ul>
 *
 * <p>What this fixture cannot run: the builder's branch for an ARMED anchor ({@code
 * aereAnchorConfig.everActive()}), where the propagation gate is built. Arming the anchor needs the
 * Falcon registry (the startup guards refuse an anchor without it) and touches process-wide singletons
 * ({@code FalconSealSupport}, {@code PqAnchorProducer.config()}, the seal cache's persistence) that the
 * other test classes of the same JVM would inherit. What decides that branch at the builder is the
 * CONF-02 call (measured here); the gate's own refusal to be ENFORCE under rule D is measured on the
 * helper ({@code AereD412DecidedWiringTest}).
 */
@ExtendWith(MockitoExtension.class)
public class AereD412BuilderTest {

  @Mock private GenesisConfig genesisConfig;
  @Mock private GenesisConfigOptions genesisConfigOptions;
  @Mock private SynchronizerConfiguration synchronizerConfiguration;
  @Mock private EthProtocolConfiguration ethProtocolConfiguration;
  @Mock private CheckpointConfigOptions checkpointConfigOptions;
  @Mock private Clock clock;
  @Mock private StorageProvider storageProvider;
  @Mock private WorldStatePreimageStorage worldStatePreimageStorage;
  @TempDir Path tempDir;

  private final NodeKey nodeKey = NodeKeyUtils.generate();
  private final Address local = Util.publicKeyToAddress(nodeKey.getPublicKey());
  private final Address other = Address.fromHexString("0x00000000000000000000000000000000000000c2");
  private final Address voted = Address.fromHexString("0x00000000000000000000000000000000000000c3");
  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();

  @BeforeEach
  public void setUp() {
    System.clearProperty(AereD412DecidedWiring.PROPERTY_HEV);
    System.clearProperty(PqTipAdoptionGate.PROPERTY_MODE);
    AereDecidedHook.reset();
    final ForestWorldStateKeyValueStorage worldStateKeyValueStorage =
        mock(ForestWorldStateKeyValueStorage.class);
    final WorldStateStorageCoordinator worldStateStorageCoordinator =
        new WorldStateStorageCoordinator(worldStateKeyValueStorage);
    lenient().when(genesisConfig.getParentHash()).thenReturn(Hash.ZERO.getBytes().toHexString());
    lenient().when(genesisConfig.getDifficulty()).thenReturn(Bytes.of(0).toHexString());
    lenient().when(genesisConfig.getMixHash()).thenReturn(Hash.ZERO.getBytes().toHexString());
    lenient().when(genesisConfig.getNonce()).thenReturn(Long.toHexString(1));
    lenient().when(genesisConfig.getConfigOptions()).thenReturn(genesisConfigOptions);
    lenient().when(genesisConfigOptions.getCheckpointOptions()).thenReturn(checkpointConfigOptions);
    lenient()
        .when(genesisConfigOptions.getQbftConfigOptions())
        .thenReturn(new MutableQbftConfigOptions(JsonQbftConfigOptions.DEFAULT));
    lenient().when(genesisConfigOptions.getTransitions()).thenReturn(TransitionsConfigOptions.DEFAULT);
    lenient()
        .when(storageProvider.createBlockchainStorage(any(), any(), any()))
        .thenReturn(
            new KeyValueStoragePrefixedKeyBlockchainStorage(
                new InMemoryKeyValueStorage(),
                new VariablesKeyValueStorage(new InMemoryKeyValueStorage()),
                new MainnetBlockHeaderFunctions(),
                false));
    lenient()
        .when(
            storageProvider.createWorldStateStorageCoordinator(
                DataStorageConfiguration.DEFAULT_FOREST_CONFIG))
        .thenReturn(worldStateStorageCoordinator);
    lenient().when(worldStateKeyValueStorage.isWorldStateAvailable(any())).thenReturn(true);
    lenient()
        .when(worldStateKeyValueStorage.updater())
        .thenReturn(mock(ForestWorldStateKeyValueStorage.Updater.class));
    lenient()
        .when(worldStatePreimageStorage.updater())
        .thenReturn(mock(WorldStatePreimageStorage.Updater.class));
    lenient()
        .when(storageProvider.createWorldStatePreimageStorage())
        .thenReturn(worldStatePreimageStorage);
    lenient().when(synchronizerConfiguration.getDownloaderParallelism()).thenReturn(1);
    lenient().when(synchronizerConfiguration.getTransactionsParallelism()).thenReturn(1);
    lenient().when(synchronizerConfiguration.getComputationParallelism()).thenReturn(1);
    lenient().when(synchronizerConfiguration.getSyncMode()).thenReturn(SyncMode.FULL);
    lenient()
        .when(synchronizerConfiguration.getBlockPropagationRange())
        .thenReturn(Range.closed(1L, 2L));
    // the one difference from the upstream fixture: a real node always has a snap configuration
    lenient()
        .when(synchronizerConfiguration.getSnapSyncConfiguration())
        .thenReturn(SnapSyncConfiguration.getDefault());
    lenient()
        .when(ethProtocolConfiguration.getMaxEthCapability())
        .thenReturn(EthProtocolConfiguration.DEFAULT_MAX_CAPABILITY);
  }

  @AfterEach
  public void tearDown() {
    System.clearProperty(AereD412DecidedWiring.PROPERTY_HEV);
    System.clearProperty(PqTipAdoptionGate.PROPERTY_MODE);
    AereDecidedHook.reset();
  }

  @Test
  public void theRealBuilderRefusesEnforceOfTheOldGateUnderRuleD() {
    assertThat(System.getenv(PqTipAdoptionGate.ENV_MODE))
        .as("control: the gate mode is not set in the environment")
        .isNull();
    System.setProperty(PqTipAdoptionGate.PROPERTY_MODE, "enforce");
    System.setProperty(AereD412DecidedWiring.PROPERTY_HEV, "1");
    assertThatThrownBy(() -> build(List.of(local)))
        .as("the builder refuses ENFORCE of the old gate on a node with rule D, before it builds anything")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining(AereD412DecidedWiring.CODE_CONF_02);
    assertThat(AereDecidedHook.current())
        .as("and nothing of rule D was installed")
        .isSameAs(AereDecidedHook.INERT);
  }

  @Test
  public void theRealBuilderGivesAValidatorDInItsAdaptorAndFinalStateAndInstallsTheWiring() {
    System.setProperty(AereD412DecidedWiring.PROPERTY_HEV, "1");
    final BesuController controller = build(List.of(local));
    final MutableBlockchain chain = chainOf(controller);
    final ValidatorProvider vp = validatorProviderOf(controller);
    assertThat(AereDecidedHook.current())
        .as("the builder installed the wiring as the process hook")
        .isInstanceOf(AereDecidedConsensus.class);
    assertThat(chain.getBlockChoiceRule())
        .as("and the decided head's block choice rule on the chain")
        .isInstanceOf(AereDecidedBlockChoiceRule.class);
    final BlockHeader genesis = chain.getChainHeadHeader();
    chain.appendBlock(blockOne(genesis, local, Optional.of(Vote.authVote(voted)), List.of(local)), List.of());
    assertThat(chain.getChainHeadBlockNumber())
        .as("control: the canonical head is the provisional block 1")
        .isEqualTo(1L);
    assertThat(vp.getValidatorsAtHead())
        .as("control: block 1 voted a second validator in, so the set at the head is another set")
        .containsExactlyInAnyOrder(local, voted);
    final QbftController qbft = controllerOf(controller);
    final QbftBlockchain adaptor = (QbftBlockchain) field(qbft, "blockchain");
    final QbftFinalState finalState = (QbftFinalState) field(qbft, "finalState");
    assertThat(adaptor.getChainHeadBlockNumber())
        .as("the controller the builder built runs on D (genesis), not on the provisional block 1")
        .isZero();
    assertThat(adaptor.getChainHeadHeader().getHash()).isEqualTo(genesis.getHash());
    assertThat(finalState.getValidators())
        .as("and judges with the set after D, not with the set at the canonical head")
        .containsExactly(local);
    assertThat(finalState.isLocalNodeValidator()).isTrue();
  }

  @Test
  public void theRealBuilderGivesAReaderNothingOfRuleD() {
    assertThat(FalconSealSupport.instance().signingEnabled())
        .as("control: this JVM does not seal, so only the set decides the role")
        .isFalse();
    System.setProperty(AereD412DecidedWiring.PROPERTY_HEV, "1");
    final BesuController controller = build(List.of(other));
    final MutableBlockchain chain = chainOf(controller);
    final ValidatorProvider vp = validatorProviderOf(controller);
    assertThat(vp.getValidatorsAtHead()).as("control: this node is not in the set").doesNotContain(local);
    assertThat(AereDecidedHook.current())
        .as("a reader gets no wiring")
        .isSameAs(AereDecidedHook.INERT);
    assertThat(chain.getBlockChoiceRule())
        .as("and keeps the chain's own rule")
        .isNotInstanceOf(AereDecidedBlockChoiceRule.class);
    chain.appendBlock(
        blockOne(chain.getChainHeadHeader(), other, Optional.empty(), List.of(other)), List.of());
    final QbftController qbft = controllerOf(controller);
    final QbftBlockchain adaptor = (QbftBlockchain) field(qbft, "blockchain");
    final QbftFinalState finalState = (QbftFinalState) field(qbft, "finalState");
    assertThat(adaptor.getChainHeadBlockNumber())
        .as("the reader's controller follows the canonical head")
        .isEqualTo(1L);
    assertThat(finalState.getValidators()).containsExactlyElementsOf(vp.getValidatorsAtHead());
  }

  @Test
  public void theRealBuilderWithHevUnsetIsTodaysNode() {
    assertThat(System.getenv(AereD412DecidedWiring.ENV_HEV))
        .as("control: H_ev is not set in the environment either")
        .isNull();
    final BesuController controller = build(List.of(local));
    final MutableBlockchain chain = chainOf(controller);
    final ValidatorProvider vp = validatorProviderOf(controller);
    assertThat(AereDecidedHook.current()).as("no wiring").isSameAs(AereDecidedHook.INERT);
    assertThat(chain.getBlockChoiceRule())
        .as("the chain's own rule")
        .isNotInstanceOf(AereDecidedBlockChoiceRule.class);
    chain.appendBlock(
        blockOne(chain.getChainHeadHeader(), local, Optional.of(Vote.authVote(voted)), List.of(local)),
        List.of());
    assertThat(vp.getValidatorsAtHead())
        .as("control: block 1 voted a second validator in")
        .containsExactlyInAnyOrder(local, voted);
    final QbftController qbft = controllerOf(controller);
    final QbftBlockchain adaptor = (QbftBlockchain) field(qbft, "blockchain");
    final QbftFinalState finalState = (QbftFinalState) field(qbft, "finalState");
    assertThat(adaptor.getChainHeadBlockNumber())
        .as("the controller follows the canonical head, as today")
        .isEqualTo(1L);
    assertThat(finalState.getValidators())
        .as("with the set at the canonical head, as today")
        .containsExactlyInAnyOrder(local, voted);
  }

  // ------------------------------------------------------------------------------------------
  // fixtures
  // ------------------------------------------------------------------------------------------

  private BesuController build(final List<Address> genesisValidators) {
    lenient()
        .when(genesisConfig.getExtraData())
        .thenReturn(QbftExtraDataCodec.createGenesisExtraDataString(genesisValidators));
    return new QbftBesuControllerBuilder()
        .genesisConfig(genesisConfig)
        .synchronizerConfiguration(synchronizerConfiguration)
        .ethProtocolConfiguration(ethProtocolConfiguration)
        .networkId(BigInteger.ONE)
        .miningParameters(MiningConfiguration.newDefault())
        .metricsSystem(new NoOpMetricsSystem())
        .dataDirectory(tempDir)
        .clock(clock)
        .transactionPoolConfiguration(TransactionPoolConfiguration.DEFAULT)
        .dataStorageConfiguration(DataStorageConfiguration.DEFAULT_FOREST_CONFIG)
        .nodeKey(nodeKey)
        .storageProvider(storageProvider)
        .evmConfiguration(EvmConfiguration.DEFAULT)
        .besuComponent(mock(BesuComponent.class))
        .networkConfiguration(NetworkingConfiguration.DEFAULT)
        .apiConfiguration(ImmutableApiConfiguration.builder().build())
        .build();
  }

  private static MutableBlockchain chainOf(final BesuController controller) {
    return controller.getProtocolContext().getBlockchain();
  }

  private static ValidatorProvider validatorProviderOf(final BesuController controller) {
    return controller
        .getProtocolContext()
        .getConsensusContext(BftContext.class)
        .getValidatorProvider();
  }

  /** The QBFT controller the builder built: mining coordinator -> event handler -> controller. */
  private static QbftController controllerOf(final BesuController controller) {
    final MiningCoordinator coordinator = controller.getMiningCoordinator();
    assertThat(coordinator).as("control: the builder's coordinator").isInstanceOf(BftMiningCoordinator.class);
    final Object handler = field(coordinator, "eventHandler");
    assertThat(handler).as("control: its event handler").isInstanceOf(BftEventHandlerAdaptor.class);
    final Object qbft = field(handler, "qbftEventHandler");
    assertThat(qbft).as("control: the QBFT controller behind it").isInstanceOf(QbftController.class);
    return (QbftController) qbft;
  }

  private static Object field(final Object target, final String name) {
    Class<?> c = target.getClass();
    while (c != null) {
      try {
        final Field f = c.getDeclaredField(name);
        f.setAccessible(true);
        return f.get(target);
      } catch (final NoSuchFieldException e) {
        c = c.getSuperclass();
      } catch (final IllegalAccessException e) {
        throw new IllegalStateException(e);
      }
    }
    throw new IllegalStateException("no field " + name + " on " + target.getClass().getName());
  }

  /** Block 1 over the genesis, proposed by {@code proposer}, with real QBFT extra data. */
  private Block blockOne(
      final BlockHeader genesis,
      final Address proposer,
      final Optional<Vote> vote,
      final List<Address> validators) {
    final BftExtraData extra = new BftExtraData(Bytes32.ZERO, List.of(), vote, 0, validators);
    final BlockHeader header =
        new BlockHeaderTestFixture()
            .number(1L)
            .parentHash(genesis.getHash())
            .difficulty(Difficulty.ONE)
            .extraData(codec.encode(extra))
            .coinbase(proposer)
            .timestamp(genesis.getTimestamp() + 1)
            .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(codec))
            .buildHeader();
    return new Block(header, BlockBody.empty());
  }
}
