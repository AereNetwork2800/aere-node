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

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.common.validator.VoteProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), step 11 (2026-10-09), besu-consens/R1: the propagation adoption gate (D-412 rule C) judges a block with the
 * set that DECIDES it, set(h), not with the set of the height below, set(p). The two differ exactly at the height after a
 * decisive vote in p: on 2800, block 18,083,403 voted 0xd38cb62a in, so set(18,083,403) has 9 members and
 * set(18,083,404) has 10, and Q goes from 6 to 7.
 *
 * <p>Why a provider that answers by the header's NUMBER: the older probes of the gate mock {@code
 * getValidatorsForBlock(any())} with one set, so they cannot tell set(p) from set(h) and stay green on both codes. Here
 * {@code getValidatorsForBlock(header n)} is the set listed in block n (set(n)) and {@code getValidatorsAfterBlock(header
 * n)} is set(n + 1), as BlockValidatorProvider gives them.
 *
 * <p>Only the cases where the two sets give DIFFERENT verdicts are probes (derived on the model of the review,
 * a separate model of the rule): six seals of members of set(h) after a removal (Q falls from 7 to 6:
 * adopt), six seals of the old members after an addition with the new member silent (Q rises from 6 to 7: refuse), in
 * the form below H_r (seals counted by index) and in the round-bound form (seals counted by member of the set); and the
 * question "is this node a validator here": the member that joined at h is gated at h, the one that left at h is not.
 * Seven seals including the new member's would adopt under both sets and measure nothing, so it is not a probe here.
 *
 * <p>Each refusal is read from the gate's own log line (the verified count m and the quorum Q it compared), so a red
 * says which m and which Q it judged with, not only that the verdict flipped.
 */
class PqTipAdoptionGateSetTest {

  private static final long CHAIN_ID = 28_097L;
  private static final long H = 1_000L;
  private static final long V2 = 1_005L;
  private static final long HR = 1_100L;
  /** Below H_r - 1: anchor form, round-free (COMMIT-1), seals counted by index. */
  private static final long FREE = 1_050L;
  /** At or above H_r - 1: round-bound (COMMIT-2), seals counted by distinct member of the set. */
  private static final long BOUND = HR + 20L;

  private static final AtomicLong TS = new AtomicLong(1_960_000_000L);

  /** Nine members v0..v8 (registry indices 0..8); X (index 9) joins, Y (index 10) leaves. */
  private static final List<Address> NINE = new ArrayList<>();

  private static final Address X = Address.fromHexString("0x00000000000000000000000000000000000000c9");
  private static final Address Y = Address.fromHexString("0x00000000000000000000000000000000000000ca");

  static {
    for (int i = 0; i < 9; i++) {
      NINE.add(Address.fromHexString(String.format("0x%040x", 0xC0 + i)));
    }
  }

  private static final List<Address> NINE_AND_X = with(NINE, X);
  private static final List<Address> NINE_AND_Y = with(NINE, Y);

  private LogTap log;

  @BeforeEach
  void setUp() throws Exception {
    AerePqIdentity.uninstall();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 3), OptionalInt.empty(), false, OptionalInt.empty(), OptionalInt.empty(), V2)
            .withCommitRoundBlock(HR));
    log = new LogTap("aere-r1b-pas11-poarta");
  }

  @AfterEach
  void tearDown() throws Exception {
    if (log != null) {
      log.close();
    }
    AerePqIdentity.uninstall();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
  }

  @Test
  void theFormsAreTheOnesThisProbeNeeds() {
    // control of the fixture: the two heights are in the two forms, and Q moves with the set
    assertThat(PqAnchorProducer.commitSealFormAt(PqAnchorProducer.config(), FREE))
        .isEqualTo(PqAnchorProducer.CommitSealForm.ROUND_FREE);
    assertThat(PqAnchorProducer.commitSealFormAt(PqAnchorProducer.config(), BOUND))
        .isEqualTo(PqAnchorProducer.CommitSealForm.ROUND_BOUND);
    assertThat(BftHelpers.calculateRequiredValidatorQuorum(9)).isEqualTo(6);
    assertThat(BftHelpers.calculateRequiredValidatorQuorum(10)).isEqualTo(7);
  }

  @Test
  void afterARemovalSixSealsOfTheNewSetAreAQuorumBelowHr() {
    adoptedAfterRemoval(FREE);
  }

  @Test
  void afterARemovalSixSealsOfTheNewSetAreAQuorumFromHr() {
    adoptedAfterRemoval(BOUND);
  }

  @Test
  void afterAnAdditionSixOldSealsAreNotAQuorumBelowHr() {
    refusedAfterAddition(FREE);
  }

  @Test
  void afterAnAdditionSixOldSealsAreNotAQuorumFromHr() {
    refusedAfterAddition(BOUND);
  }

  @Test
  void theMemberThatJoinedAtHIsGatedAtH() {
    // this node is X: not in set(p), in set(h); it decides h, hears its commits, so it is gated (no seals: refused)
    final BlockHeader p = header(BOUND - 1L);
    final BlockHeader h = header(BOUND);
    final PqTipAdoptionGate g = gate(X, provider(p, NINE, h, NINE_AND_X), h);
    final boolean adopted = g.mayAdopt(h, p);
    assertThat(adopted)
        .as(
            "X joined at h (set(p) = 9 without X, set(h) = 10 with X): the gate must judge X as a validator of h and "
                + "refuse a block with no verified seal; adopted=%s, wouldRefuse=%s, gate lines %s",
            adopted, g.wouldRefuseCount(), log.gateLines())
        .isFalse();
    assertThat(g.wouldRefuseCount()).isEqualTo(1);
    refusalLine(0, 7);
  }

  @Test
  void theMemberThatLeftAtHIsNotGatedAtH() {
    // this node is Y: in set(p), not in set(h); it does not decide h, hears no commits of h, so it is not gated
    final BlockHeader p = header(BOUND + 9L);
    final BlockHeader h = header(BOUND + 10L);
    final PqTipAdoptionGate g = gate(Y, provider(p, NINE_AND_Y, h, NINE), h);
    final boolean adopted = g.mayAdopt(h, p);
    assertThat(adopted)
        .as(
            "Y left at h (set(p) = 10 with Y, set(h) = 9 without Y): Y is not a validator of h and is not gated; "
                + "adopted=%s, wouldRefuse=%s, gate lines %s",
            adopted, g.wouldRefuseCount(), log.gateLines())
        .isTrue();
    assertThat(g.wouldRefuseCount()).as("gate lines %s", log.gateLines()).isZero();
  }

  // ------------------------------------------------------------------------------------------------------------------
  // D-571: "is this node a validator of h" is asked with this node's identity AT h (AerePqIdentity.local), not with its
  // link in any installed epoch. Epoch A (bind H = H_id) links id I0 to this node's key K; epoch B (bind BOUND) moves
  // that link to another key. set(h) is the ids, I0 among them.
  // ------------------------------------------------------------------------------------------------------------------

  private static final Address K = Address.fromHexString("0x00000000000000000000000000000000000000e0");
  private static final Address MOVED = Address.fromHexString("0x00000000000000000000000000000000000000e1");
  private static final Address I0 = Address.fromHexString("0x00000000000000000000000000000000000000d0");

  @Test
  void aNodeWhoseLinkANewerEpochMovedIsNotGatedFromThatEpoch() {
    armTwoEpochs();
    final BlockHeader p = header(BOUND - 1L);
    final BlockHeader h = header(BOUND);
    final PqTipAdoptionGate g = gate(K, provider(p, withI0(), h, withI0()), h);
    final boolean adopted = g.mayAdopt(h, p);
    assertThat(adopted)
        .as(
            "at h = BOUND epoch B links I0 to another key: this node (K) is no validator of h and is not gated; "
                + "adopted=%s, wouldRefuse=%s, gate lines %s",
            adopted, g.wouldRefuseCount(), log.gateLines())
        .isTrue();
  }

  @Test
  void aNodeIsGatedByItsLinkAtTheBlockJudged() {
    armTwoEpochs();
    final BlockHeader p = header(BOUND - 2L);
    final BlockHeader h = header(BOUND - 1L);
    final PqTipAdoptionGate g = gate(K, provider(p, withI0(), h, withI0()), h);
    final boolean adopted = g.mayAdopt(h, p);
    assertThat(adopted)
        .as(
            "at h = BOUND - 1 epoch A is in force and links I0 to this node's key K: K is a validator of h and is gated "
                + "(no verified seal: refused); adopted=%s, wouldRefuse=%s, gate lines %s",
            adopted, g.wouldRefuseCount(), log.gateLines())
        .isFalse();
  }

  private static List<Address> withI0() {
    final List<Address> s = new ArrayList<>(NINE.subList(1, 9));
    s.add(0, I0);
    return Collections.unmodifiableList(s);
  }

  /** Epochs A and B, built from the records: only the link rule of the identity is under test. */
  private static void armTwoEpochs() {
    final java.util.TreeMap<Long, PqRegistryV3.Registry> epochs = new java.util.TreeMap<>();
    epochs.put(H, epochLinking(H, K));
    epochs.put(BOUND, epochLinking(BOUND, MOVED));
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(H, epochs));
  }

  private static PqRegistryV3.Registry epochLinking(final long bindHeight, final Address link) {
    final PqRegistryV3.Row row =
        new PqRegistryV3.Row(
            0,
            I0.getBytes().toArrayUnsafe(),
            new java.util.TreeMap<>(),
            null,
            Map.of(),
            link.getBytes().toArrayUnsafe(),
            null);
    return new PqRegistryV3.Registry(
        CHAIN_ID,
        bindHeight,
        1,
        List.of(row),
        List.of(org.apache.tuweni.bytes.Bytes32.ZERO),
        org.apache.tuweni.bytes.Bytes32.ZERO,
        org.apache.tuweni.bytes.Bytes32.ZERO);
  }

  // ------------------------------------------------------------------------------------------------------------------

  /** set(p) = 10 with Y, set(h) = 9 without Y; six verified seals of members of set(h) (indices 0..5); ENFORCE. */
  private void adoptedAfterRemoval(final long at) {
    final BlockHeader p = header(at - 1L);
    final BlockHeader h = header(at);
    hear(h, 0, 0, 6);
    final PqTipAdoptionGate g = gate(NINE.get(0), provider(p, NINE_AND_Y, h, NINE), h);
    final boolean adopted = g.mayAdopt(h, p);
    assertThat(adopted)
        .as(
            "removal at h: six verified seals of members of set(h) (9 members, Q = 6) are a quorum and the block is adopted;"
                + " a refusal here means the gate judged with set(p) (10 members, Q = 7). adopted=%s, gate lines %s",
            adopted, log.gateLines())
        .isTrue();
    assertThat(g.wouldRefuseCount()).as("gate lines %s", log.gateLines()).isZero();
    assertThat(log.gateLines()).as("no refusal line").noneMatch(l -> l.contains("NOT adopting"));
  }

  /** set(p) = 9, set(h) = 10 with X; six verified seals of the old members (indices 0..5), X silent; ENFORCE. */
  private void refusedAfterAddition(final long at) {
    final BlockHeader p = header(at - 1L);
    final BlockHeader h = header(at);
    hear(h, 0, 0, 6);
    final PqTipAdoptionGate g = gate(NINE.get(0), provider(p, NINE, h, NINE_AND_X), h);
    final boolean adopted = g.mayAdopt(h, p);
    assertThat(adopted)
        .as(
            "addition at h: six verified seals out of set(h) (10 members, Q = 7) are NOT a quorum and the block is refused;"
                + " an adoption here means the gate judged with set(p) (9 members, Q = 6). adopted=%s, gate lines %s",
            adopted, log.gateLines())
        .isFalse();
    assertThat(g.wouldRefuseCount()).isEqualTo(1);
    refusalLine(6, 7);
  }

  /** The gate's refusal line names m verified and the quorum Q it compared them with. */
  private void refusalLine(final int m, final int q) {
    assertThat(log.gateLines())
        .as("the gate's own refusal line, with m = %s and Q = %s", m, q)
        .anyMatch(
            l -> l.contains("NOT adopting") && l.contains("holds " + m + " verified") && l.contains("quorum is " + q + ";"));
  }

  private static List<Address> with(final List<Address> base, final Address extra) {
    final List<Address> out = new ArrayList<>(base);
    out.add(extra);
    return Collections.unmodifiableList(out);
  }

  private static BlockHeader header(final long number) {
    return new BlockHeaderTestFixture().number(number).timestamp(TS.incrementAndGet()).buildHeader();
  }

  /** Seals of registry indices [from, to), made in {@code round} (byte 1 of the signature), recorded under it. */
  private static void hear(final BlockHeader h, final int round, final int from, final int to) {
    final List<FalconSeal> seals = new ArrayList<>();
    for (int i = from; i < to; i++) {
      seals.add(new FalconSeal(i, Bytes.of(0x29, round, i)));
    }
    PqSealCache.instance().record(h.getNumber(), h.getHash(), round, seals);
  }

  /**
   * A provider that answers by the header's NUMBER: getValidatorsForBlock(n) = set(n), getValidatorsAfterBlock(n) =
   * set(n + 1). Only the two heights of the probe are known; any other number is a fixture error and throws.
   */
  private static ValidatorProvider provider(
      final BlockHeader p, final List<Address> setP, final BlockHeader h, final List<Address> setH) {
    final Map<Long, List<Address>> sets = new HashMap<>();
    sets.put(p.getNumber(), setP);
    sets.put(h.getNumber(), setH);
    return new ValidatorProvider() {
      private List<Address> at(final long n) {
        final List<Address> s = sets.get(n);
        if (s == null) {
          throw new IllegalStateException("fixture: no set for block " + n);
        }
        return s;
      }

      @Override
      public Collection<Address> getValidatorsAtHead() {
        return at(h.getNumber());
      }

      @Override
      public Collection<Address> getValidatorsAfterBlock(final BlockHeader header) {
        return at(header.getNumber() + 1L);
      }

      @Override
      public Collection<Address> getValidatorsForBlock(final BlockHeader header) {
        return at(header.getNumber());
      }

      @Override
      public Optional<VoteProvider> getVoteProviderAtHead() {
        return Optional.empty();
      }
    };
  }

  /**
   * ENFORCE, stage 5 active everywhere; this node is {@code local}. A seal verifies only over the message of its own
   * form: M_r of the round in its byte 1 from H_r - 1, COMMIT-1 below. Registry index i is member i of the nine, 9 is X,
   * 10 is Y.
   */
  private static PqTipAdoptionGate gate(final Address local, final ValidatorProvider vp, final BlockHeader h) {
    return new PqTipAdoptionGate(
        vp,
        local,
        CHAIN_ID,
        PqSealCache.instance(),
        (n, i, m, s) ->
            PqAnchorProducer.commitSealFormAt(PqAnchorProducer.config(), n)
                    == PqAnchorProducer.CommitSealForm.ROUND_BOUND
                ? m.equals(PqAnchor.commitMessageRound(CHAIN_ID, n, s.get(1), h.getHash().getBytes()))
                : m.equals(PqAnchorProducer.roundFreeMessage(CHAIN_ID, n, h.getHash().getBytes())),
        true,
        x -> true,
        (n, i) -> i >= 0 && i < 9 ? NINE.get(i) : i == 9 ? X : i == 10 ? Y : null);
  }

  /**
   * A Log4j2 appender built as a dynamic proxy on the root logger (the PqInertBinaryTest method): reflective, so this
   * module takes no compile dependency on log4j, and the build's ban on LogManager in code stays honoured. It throws if
   * any step fails: a tap that quietly hears nothing would make every "no refusal line" assertion pass for nothing.
   */
  static final class LogTap implements AutoCloseable {
    private final List<String> lines = Collections.synchronizedList(new ArrayList<>());
    private final String name;
    private final Object rootLoggerConfig;
    private final Object ctx;
    private final Object priorLevel;
    private final Class<?> loggerConfigCls;
    private final Class<?> levelCls;
    private final Class<?> ctxCls;

    LogTap(final String name) throws Exception {
      this.name = name;
      final Class<?> appenderCls = Class.forName("org.apache.logging.log4j.core.Appender");
      final Class<?> eventCls = Class.forName("org.apache.logging.log4j.core.LogEvent");
      final Class<?> configCls = Class.forName("org.apache.logging.log4j.core.config.Configuration");
      final Class<?> filterCls = Class.forName("org.apache.logging.log4j.core.Filter");
      final Class<?> stateCls = Class.forName("org.apache.logging.log4j.core.LifeCycle$State");
      final Class<?> messageCls = Class.forName("org.apache.logging.log4j.message.Message");
      loggerConfigCls = Class.forName("org.apache.logging.log4j.core.config.LoggerConfig");
      levelCls = Class.forName("org.apache.logging.log4j.Level");
      ctxCls = Class.forName("org.apache.logging.log4j.core.LoggerContext");
      final Object c =
          Class.forName("org.apache.logging.log4j.LogManager")
              .getMethod("getContext", boolean.class)
              .invoke(null, Boolean.FALSE);
      if (!ctxCls.isInstance(c)) {
        throw new IllegalStateException("the SLF4J binding in this JVM is not log4j-core: " + c.getClass().getName());
      }
      ctx = c;
      rootLoggerConfig = configCls.getMethod("getRootLogger").invoke(ctxCls.getMethod("getConfiguration").invoke(c));
      final Method getMessage = eventCls.getMethod("getMessage");
      final Method getLoggerName = eventCls.getMethod("getLoggerName");
      final Method formatted = messageCls.getMethod("getFormattedMessage");
      Object startedState = null;
      for (final Object s : stateCls.getEnumConstants()) {
        if ("STARTED".equals(((Enum<?>) s).name())) {
          startedState = s;
        }
      }
      final Object started = startedState;
      final InvocationHandler handler =
          (proxy, method, args) -> {
            switch (method.getName()) {
              case "append":
                lines.add(getLoggerName.invoke(args[0]) + " | " + formatted.invoke(getMessage.invoke(args[0])));
                return null;
              case "getName":
              case "toString":
                return name;
              case "isStarted":
                return Boolean.TRUE;
              case "isStopped":
                return Boolean.FALSE;
              case "getState":
                return started;
              case "ignoreExceptions":
                return Boolean.TRUE;
              case "equals":
                return proxy == args[0];
              case "hashCode":
                return System.identityHashCode(proxy);
              default:
                return null;
            }
          };
      final Object appender =
          Proxy.newProxyInstance(LogTap.class.getClassLoader(), new Class<?>[] {appenderCls}, handler);
      final Object all = levelCls.getField("ALL").get(null);
      priorLevel = loggerConfigCls.getMethod("getLevel").invoke(rootLoggerConfig);
      loggerConfigCls.getMethod("addAppender", appenderCls, levelCls, filterCls).invoke(rootLoggerConfig, appender, all, null);
      loggerConfigCls.getMethod("setLevel", levelCls).invoke(rootLoggerConfig, all);
      ctxCls.getMethod("updateLoggers").invoke(ctx);
    }

    /** The lines the gate itself wrote. */
    List<String> gateLines() {
      synchronized (lines) {
        return lines.stream()
            .filter(l -> l.startsWith(PqTipAdoptionGate.class.getName() + " | "))
            .collect(Collectors.toList());
      }
    }

    @Override
    public void close() throws Exception {
      loggerConfigCls.getMethod("removeAppender", String.class).invoke(rootLoggerConfig, name);
      loggerConfigCls.getMethod("setLevel", levelCls).invoke(rootLoggerConfig, priorLevel);
      ctxCls.getMethod("updateLoggers").invoke(ctx);
    }
  }
}
