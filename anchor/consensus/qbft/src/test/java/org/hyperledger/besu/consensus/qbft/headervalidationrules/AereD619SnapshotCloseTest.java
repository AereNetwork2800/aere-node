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
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.VALIDATORS;
import static org.mockito.AdditionalAnswers.delegatesTo;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqV2Fixture;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.chain.BlockAddedEvent;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;
import org.hyperledger.besu.ethereum.core.MutableWorldState;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.BonsaiWorldStateProvider;
import org.hyperledger.besu.ethereum.trie.pathbased.common.cache.PathBasedCachedWorldStorageManager;
import org.hyperledger.besu.ethereum.trie.pathbased.common.storage.PathBasedWorldStateKeyValueStorage;
import org.hyperledger.besu.ethereum.trie.pathbased.common.worldview.PathBasedWorldState;
import org.hyperledger.besu.ethereum.worldstate.WorldStateArchive;
import org.hyperledger.besu.evm.account.MutableAccount;
import org.hyperledger.besu.evm.worldstate.WorldState;
import org.hyperledger.besu.evm.worldstate.WorldUpdater;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.units.bigints.UInt256;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.quality.Strictness;
import org.mockito.stubbing.Answer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE-D619 (2026-11-10): the late-anchor reads must CLOSE the world state they open, measured on a
 * REAL in-memory Bonsai archive into which N real blocks are imported (a state change, a computed
 * state root, persist(header): the same path that fills the cache of layered snapshots on a node).
 *
 * <p>What is counted: the subscribers of the ROOT Bonsai storage, i.e. the cache manager plus every
 * snapshot not yet closed. The cache keeps the last {@link
 * PathBasedCachedWorldStorageManager#RETAINED_LAYERS} blocks, so a correct read leaves the count
 * BOUNDED (it stops growing once N passes that bound). A read that leaves its world state open pins
 * the snapshot of every block it read for ever: the count grows LINEARLY with N. Both measurement
 * points are above RETAINED_LAYERS on purpose: below it the two forms are indistinguishable (nothing
 * has been scrubbed yet), so a fixture with N under 512 could not express the defect at all.
 *
 * <p>Three tests: the fixture itself can express the leak (a raw unclosed read, written here, grows
 * linearly: the positive control of the metric); the shared read used by the rule, the startup read
 * and the D-358 per-block retry stays bounded; and the rule, driven through validate() with the
 * registry PENDING (the state of a node importing 2800 from genesis), stays bounded.
 *
 * <p>Three more (2026-11-10, after the adversarial review R-D619-1 and R-D619-2): the AERE-D358
 * per-block retry observer and the startup activation, RUN through the very methods the controller
 * now calls (FalconSealValidationRule.lateAnchorRetryOnBlockAdded and lateAnchorActivateAtStartup;
 * before, their bodies were lambdas in the controller's build method that no test executed); and a
 * read on the HEAD world state itself (what get() hands out for an uncached head block, e.g. right
 * after a restart), after which the importer must still be able to write.
 */
public class AereD619SnapshotCloseTest {

  private static final Logger LOG = LoggerFactory.getLogger(AereD619SnapshotCloseTest.class);

  private static final int N1 = 640;

  private static final int N2 = 1280;

  private static final long BOUND = PathBasedCachedWorldStorageManager.RETAINED_LAYERS + 4;

  private static final String ANCHOR_ADDRESS = "0x0000000000000000000000000000000000000fa1";

  private static final Address FILLER =
      Address.fromHexString("0x00000000000000000000000000000000000d0619");

  private static final UInt256 SLOT0 = UInt256.valueOf(0x619L);

  // the fixture of PqArmedWithoutRegistryTest: a v2 manifest, late-anchor mode, every height below
  private static final int N = 9;
  private static final long OBSERVE = 5_000L;
  private static final long ATTACH = 6_000L;
  private static final long FORK = 7_000L;
  private static final long CHAIN_ID = 2_800L;

  @TempDir private Path tmp;

  /** A real Bonsai archive and its head world state; each step imports one real block. */
  private static final class Chain {
    final BonsaiWorldStateProvider archive;
    final MutableWorldState head;
    final List<BlockHeader> headers = new ArrayList<>();
    final boolean withAnchorContract;
    Hash parentHash = Hash.ZERO;

    Chain(final boolean withAnchorContract) {
      this.archive =
          InMemoryKeyValueStorageProvider.createBonsaiInMemoryWorldStateArchive(
              mock(Blockchain.class));
      this.head = archive.getWorldState();
      this.withAnchorContract = withAnchorContract;
    }

    BlockHeader importOne() {
      final long number = headers.size() + 1L;
      final WorldUpdater updater = head.updater();
      final MutableAccount filler = updater.getOrCreate(FILLER);
      filler.setBalance(Wei.of(number));
      if (withAnchorContract && number == 1L) {
        final MutableAccount anchor = updater.getOrCreate(Address.fromHexString(ANCHOR_ADDRESS));
        anchor.setBalance(Wei.ONE);
        anchor.setStorageValue(UInt256.ZERO, SLOT0);
      }
      updater.commit();
      final Hash root = head.frontierRootHash();
      final BlockHeader header =
          new BlockHeaderTestFixture()
              .number(number)
              .parentHash(parentHash)
              .stateRoot(root)
              .buildHeader();
      head.persist(header);
      parentHash = header.getHash();
      headers.add(header);
      return header;
    }

    /** Snapshots not yet closed: the subscribers of the root storage (the cache manager is one). */
    int openSubscribers() throws Exception {
      final Field f = PathBasedWorldStateKeyValueStorage.class.getDeclaredField("subscribers");
      f.setAccessible(true);
      final Object subscribers = f.get(archive.getWorldStateKeyValueStorage());
      final java.lang.reflect.Method count =
          subscribers.getClass().getMethod("getSubscriberCount");
      count.setAccessible(true);
      return (Integer) count.invoke(subscribers);
    }

    /** Fixture control: the cache does return a world state for this header (closed again). */
    boolean readable(final BlockHeader header) throws Exception {
      final Optional<WorldState> ws = archive.get(header.getStateRoot(), header.getHash());
      if (ws.isEmpty()) {
        return false;
      }
      try (WorldState state = ws.get()) {
        return state.get(FILLER) != null;
      }
    }
  }

  @BeforeEach
  public void setUp() throws Exception {
    // a neighbouring class may leave an ARMED anchor config cached in this JVM
    // (PqFleetRestartArmingTest, 2026-08-20): start from an unarmed anchor, cache and properties
    // both
    for (final String p : System.getProperties().stringPropertyNames()) {
      if (p.startsWith("aere.pq.")) {
        System.clearProperty(p);
      }
    }
    PqAnchorProducer.useConfigForTesting(null);
    final StringBuilder m = new StringBuilder("{");
    m.append(PqV2Fixture.manifestHeader(N, CHAIN_ID, FORK));
    for (int i = 0; i < N; i++) {
      m.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, FORK));
    }
    m.append("}");
    final Path manifest = tmp.resolve("falcon-late-manifest.json");
    Files.writeString(manifest, m.toString());
    System.setProperty("aere.falcon.manifest", manifest.toAbsolutePath().toString());
    System.setProperty("aere.falcon.anchor.address", ANCHOR_ADDRESS);
    System.setProperty("aere.falcon.anchor.block", Long.toString(OBSERVE));
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));
    System.setProperty("aere.falcon.validatorCount", Integer.toString(N));
    forgetFalconSingleton();
  }

  @AfterEach
  public void tearDown() throws Exception {
    for (final String p :
        new String[] {
          "aere.falcon.manifest",
          "aere.falcon.anchor.address",
          "aere.falcon.anchor.block",
          "aere.falcon.attachBlock",
          "aere.falcon.forkBlock",
          "aere.falcon.validatorCount"
        }) {
      System.clearProperty(p);
    }
    forgetFalconSingleton();
  }

  /** The positive control of the metric: the fixture CAN express the defect. */
  @Test
  public void fixtureExpressesTheLeakOfAnUnclosedRead() throws Exception {
    final Chain chain = new Chain(false);
    int atN1 = -1;
    int present = 0;
    for (int i = 1; i <= N2; i++) {
      final BlockHeader h = chain.importOne();
      // the shape of the late-anchor reads before AERE-D619: the world state is never closed
      final Optional<WorldState> leaked = chain.archive.get(h.getStateRoot(), h.getHash());
      if (leaked.isPresent()) {
        present++;
      }
      if (i == N1) {
        atN1 = chain.openSubscribers();
      }
    }
    final int atN2 = chain.openSubscribers();
    System.out.println(
        "AERE-D619 raw unclosed read: open at " + N1 + " = " + atN1 + ", at " + N2 + " = " + atN2);
    assertThat(present)
        .describedAs("AERE-D619 fixture control: every imported block is in the cache")
        .isEqualTo(N2);
    assertThat(atN2 - atN1)
        .describedAs(
            "AERE-D619 fixture control: an unclosed read must leak one snapshot per block "
                + "(open %d at %d blocks, %d at %d)",
            atN1, N1, atN2, N2)
        .isGreaterThanOrEqualTo(N2 - N1 - 4);
  }

  /** The shared read (the rule, the startup read, the D-358 per-block retry) stays bounded. */
  @Test
  public void sharedLateAnchorReadClosesWhatItOpens() throws Exception {
    final Chain chain = new Chain(true);
    int atN1 = -1;
    int found = 0;
    for (int i = 1; i <= N2; i++) {
      final BlockHeader h = chain.importOne();
      final Optional<String> hex =
          FalconSealValidationRule.readLateAnchorSlot0(chain.archive, h, ANCHOR_ADDRESS);
      if (hex.isPresent() && hex.get().equals(SLOT0.toBytes().toUnprefixedHexString())) {
        found++;
      }
      if (i == N1) {
        atN1 = chain.openSubscribers();
      }
    }
    final int atN2 = chain.openSubscribers();
    System.out.println(
        "AERE-D619 shared read: open at " + N1 + " = " + atN1 + ", at " + N2 + " = " + atN2);
    assertThat(found)
        .describedAs(
            "AERE-D619 fixture control: every read went through a present world state and found "
                + "slot 0 of the contract")
        .isEqualTo(N2);
    assertThat(atN2)
        .describedAs(
            "AERE-D619: open snapshots after %d blocks must stay bounded (at %d blocks: %d)",
            N2, N1, atN1)
        .isLessThanOrEqualTo((int) BOUND);
    assertThat(atN2 - atN1)
        .describedAs("AERE-D619: open snapshots must not grow with the blocks read")
        .isLessThanOrEqualTo(2);
  }

  /** The rule, through validate(), with the registry PENDING (a node importing from genesis). */
  @Test
  public void ruleWithPendingRegistryClosesWhatItOpens() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.lateAnchorPending())
        .describedAs("AERE-D619 fixture control: the late-anchor registry must be PENDING")
        .isTrue();
    final Chain chain = new Chain(false);
    final ProtocolContext context = contextWith(chain.archive);
    final FalconSealValidationRule rule = new FalconSealValidationRule(Long.MAX_VALUE);
    int atN1 = -1;
    int readable = 0;
    for (int i = 1; i <= N2; i++) {
      final BlockHeader parent = chain.importOne();
      final BlockHeader block =
          new BlockHeaderTestFixture().number(i + 1L).parentHash(parent.getHash()).buildHeader();
      assertThat(rule.validate(block, parent, context)).isTrue();
      if (i % 160 == 0 && chain.readable(parent)) {
        readable++;
      }
      if (i == N1) {
        atN1 = chain.openSubscribers();
      }
    }
    final int atN2 = chain.openSubscribers();
    System.out.println(
        "AERE-D619 rule (PENDING): open at " + N1 + " = " + atN1 + ", at " + N2 + " = " + atN2);
    assertThat(readable)
        .describedAs(
            "AERE-D619 fixture control: the parent world state is readable from the cache")
        .isEqualTo(N2 / 160);
    assertThat(pqc.lateAnchorPending())
        .describedAs(
            "AERE-D619 fixture control: the registry stayed PENDING (the rule read every block)")
        .isTrue();
    assertThat(atN2)
        .describedAs(
            "AERE-D619: open snapshots after %d validated blocks must stay bounded (at %d: %d)",
            N2, N1, atN1)
        .isLessThanOrEqualTo((int) BOUND);
    assertThat(atN2 - atN1)
        .describedAs("AERE-D619: open snapshots must not grow with the validated blocks")
        .isLessThanOrEqualTo(2);
  }

  /**
   * R-D619-1: the AERE-D358 per-block retry observer, RUN on every imported block with the registry
   * PENDING and no contract below the anchor (a node importing 2800 from genesis), through the
   * method the controller's observeBlockAdded lambda calls.
   */
  @Test
  public void d358RetryObserverClosesWhatItOpens() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.lateAnchorPending())
        .describedAs("AERE-D619 fixture control: the late-anchor registry must be PENDING")
        .isTrue();
    final Chain chain = new Chain(false);
    final AtomicLong presentReads = new AtomicLong();
    final ProtocolContext context = contextWith(counting(chain.archive, presentReads));
    final AtomicLong retries = new AtomicLong();
    int atN1 = -1;
    for (int i = 1; i <= N2; i++) {
      final BlockHeader h = chain.importOne();
      FalconSealValidationRule.lateAnchorRetryOnBlockAdded(
          BlockAddedEvent.createForStoredOnly(new Block(h, BlockBody.empty())),
          context,
          retries,
          LOG);
      if (i == N1) {
        atN1 = chain.openSubscribers();
      }
    }
    final int atN2 = chain.openSubscribers();
    System.out.println(
        "AERE-D619 D-358 observer (PENDING): open at "
            + N1
            + " = "
            + atN1
            + ", at "
            + N2
            + " = "
            + atN2);
    assertThat(presentReads.get())
        .describedAs(
            "AERE-D619 fixture control: the observer got a world state for every imported block")
        .isEqualTo(N2);
    assertThat(pqc.lateAnchorPending())
        .describedAs("AERE-D619 fixture control: the registry stayed PENDING (no contract)")
        .isTrue();
    assertThat(retries.get())
        .describedAs("AERE-D619 fixture control: no contract, so no activation attempt counted")
        .isZero();
    assertThat(atN2)
        .describedAs(
            "AERE-D619: open snapshots after %d blocks seen by the D-358 observer must stay "
                + "bounded (at %d: %d)",
            N2, N1, atN1)
        .isLessThanOrEqualTo((int) BOUND);
    assertThat(atN2 - atN1)
        .describedAs("AERE-D619: open snapshots must not grow with the blocks the observer saw")
        .isLessThanOrEqualTo(2);
  }

  /**
   * R-D619-1: the startup activation, RUN once on a cached block (block 10), through the method
   * the controller calls: after that block left the cache, the chain must hold no more open
   * snapshots than the same chain without the read (an unclosed read leaves exactly one).
   */
  @Test
  public void startupReadClosesWhatItOpens() throws Exception {
    final int at = 10;
    final Chain withRead = new Chain(false);
    final Chain without = new Chain(false);
    final AtomicLong presentReads = new AtomicLong();
    final ProtocolContext context = contextWith(counting(withRead.archive, presentReads));
    for (int i = 1; i <= N2; i++) {
      final BlockHeader h = withRead.importOne();
      without.importOne();
      if (i == at) {
        final Blockchain blockchain = mock(Blockchain.class);
        when(blockchain.getChainHeadHeader()).thenReturn(h);
        FalconSealValidationRule.lateAnchorActivateAtStartup(blockchain, context, LOG);
      }
    }
    final int open = withRead.openSubscribers();
    final int baseline = without.openSubscribers();
    System.out.println(
        "AERE-D619 startup read: open at " + N2 + " = " + open + ", without the read " + baseline);
    assertThat(presentReads.get())
        .describedAs("AERE-D619 fixture control: the startup read got the world state of block 10")
        .isEqualTo(1);
    assertThat(open)
        .describedAs(
            "AERE-D619: the startup read must leave nothing open once its block left the cache "
                + "(%d open without the read)",
            baseline)
        .isLessThanOrEqualTo(baseline);
  }

  /**
   * R-D619-2: the read on the HEAD world state (get() hands it out for the head block when that
   * block is not cached, e.g. right after a restart). Closing the head is a no-op upstream; the
   * importer must still write it: ten more blocks, the same state roots as a chain without the
   * read, and the block before the head still served from the cache.
   */
  @Test
  public void readOnTheHeadStateLeavesTheHeadWritable() throws Exception {
    final Chain chain = new Chain(true);
    final Chain control = new Chain(true);
    BlockHeader head = null;
    for (int i = 1; i <= 5; i++) {
      head = chain.importOne();
      control.importOne();
    }
    final WorldStateArchive headArchive =
        mock(WorldStateArchive.class, withSettings().defaultAnswer(delegatesTo(chain.archive)));
    doReturn(Optional.of(chain.head)).when(headArchive).get(any(Hash.class), any(Hash.class));
    assertThat(((PathBasedWorldState) chain.head).isModifyingHeadWorldState())
        .describedAs("AERE-D619 fixture control: the world state handed out is the HEAD itself")
        .isTrue();
    Optional<String> hex = Optional.empty();
    final List<Hash> roots = new ArrayList<>();
    boolean previousReadable = false;
    Throwable failure = null;
    try {
      hex = FalconSealValidationRule.readLateAnchorSlot0(headArchive, head, ANCHOR_ADDRESS);
      for (int i = 0; i < 10; i++) {
        roots.add(chain.importOne().getStateRoot());
      }
      previousReadable = chain.readable(chain.headers.get(chain.headers.size() - 2));
    } catch (final Throwable t) {
      failure = t;
    }
    final List<Hash> expected = new ArrayList<>();
    for (int i = 0; i < 10; i++) {
      expected.add(control.importOne().getStateRoot());
    }
    System.out.println(
        "AERE-D619 head read: failure = "
            + failure
            + ", roots "
            + roots.size()
            + ", previous readable = "
            + previousReadable);
    assertThat(failure)
        .describedAs("AERE-D619: reading the HEAD world state must leave the importer writing")
        .isNull();
    assertThat(hex)
        .describedAs("AERE-D619 fixture control: the read on the head found slot 0")
        .contains(SLOT0.toBytes().toUnprefixedHexString());
    assertThat(roots)
        .describedAs("AERE-D619: the same state roots as a chain without the read")
        .isEqualTo(expected);
    assertThat(previousReadable)
        .describedAs("AERE-D619: the cache still serves the block before the head")
        .isTrue();
  }

  /** The real archive, behind a mock that counts the PRESENT world states get() handed out. */
  private static WorldStateArchive counting(
      final WorldStateArchive real, final AtomicLong presentReads) {
    final Answer<Object> delegate =
        invocation -> {
          final Object result;
          try {
            result = invocation.getMethod().invoke(real, invocation.getArguments());
          } catch (final InvocationTargetException e) {
            throw e.getCause();
          }
          if (invocation.getMethod().getName().equals("get")
              && invocation.getArguments().length == 2
              && result instanceof Optional<?> o
              && o.isPresent()) {
            presentReads.incrementAndGet();
          }
          return result;
        };
    return mock(WorldStateArchive.class, withSettings().defaultAnswer(delegate));
  }

  private static ProtocolContext contextWith(final WorldStateArchive archive) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(VALIDATORS);
    when(validatorProvider.getValidatorsAfterBlock(any())).thenReturn(VALIDATORS);
    final BftContext bftContext =
        mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bftContext.getValidatorProvider()).thenReturn(validatorProvider);
    when(bftContext.as(any())).thenReturn(bftContext);
    return new ProtocolContext.Builder()
        .withConsensusContext(bftContext)
        .withWorldStateArchive(archive)
        .build();
  }

  private static void forgetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
