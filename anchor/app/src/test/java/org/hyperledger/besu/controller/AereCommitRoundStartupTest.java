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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.qbft.core.validation.PqFinalityLayersGuard;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), step 11 (2026-10-09), nm-consens-02, the Besu part, on the STARTUP PATH itself: the H_r checks build() runs
 * live in {@link QbftBesuControllerBuilder#verifyCommitRoundAtStartup}, the one method build() calls with the anchor
 * configuration it read; this probe reads that configuration with the same reader ({@link
 * PqAnchorConfig#fromSystemConfiguration()}, from system properties as on a node) and calls the same method, so a
 * regression in the builder (not only in the guard or in the reader) turns it red.
 *
 * <p>The defect: on 2800 from T4 (H_fin armed) a node with the anchor brake ({@code aere.pq.anchor.disable=true}) was
 * REFUSED at startup by AERE-PQC-ROUND-02, because the braked configuration carries no H_r and the builder handed the
 * guard that H_r alone ("H_fin armed, H_r unset"): the brake could not engage. Each case has its pair:
 *
 * <ul>
 *   <li>braked, H_fin armed, chain 2800: starts, writes the brake line WITHOUT any refusal code (the tools that read the
 *       log for a refusal match the codes) and the COMMIT-ROUND line with {@code H_r=unset}; the same node unbraked and
 *       without H_r: ROUND-02, with its reason;
 *   <li>unbraked, H_r at or below H_fin (2800's order): starts, no brake line, the COMMIT-ROUND line with H_r;
 *   <li>H_fin not armed: today's behaviour (L1), braked or not: no brake line.
 * </ul>
 *
 * <p>What this does not run: build() itself with H_fin armed (AerePqFinality needs the v3 identity and its epochs,
 * process-wide singletons, the limit AereD412BuilderTest names); the call from build() to this method is one line,
 * {@code verifyCommitRoundAtStartup(AerePqFinality.finalityBlock(), aereAnchorConfig, aereGenesisChainId)}.
 */
class AereCommitRoundStartupTest {

  private static final long MAINNET = 2_800L;
  private static final long H_FIN = 21_100_000L;
  private static final String BRAKE_LINE = "AERE PQ ANCHOR: not in force on this node";

  /** The names this probe sets (system property, environment twin), saved and put back around each case. */
  private static final String[][] NAMES = {
    {PqAnchorConfig.PROPERTY_CHAIN_ID, PqAnchorConfig.ENV_CHAIN_ID},
    {PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, PqAnchorConfig.ENV_ANCHOR_BLOCK},
    {PqAnchorConfig.PROPERTY_MIN_SEALS, PqAnchorConfig.ENV_MIN_SEALS},
    {PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, PqAnchorConfig.ENV_MIN_SEALS_CEILING},
    {PqAnchorConfig.PROPERTY_DISABLE, PqAnchorConfig.ENV_DISABLE},
    {PqAnchorConfig.PROPERTY_MAX_SEALS, PqAnchorConfig.ENV_MAX_SEALS},
    {PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL, PqAnchorConfig.ENV_ANCHOR_INTERVAL},
    {PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL_SCHEDULE, PqAnchorConfig.ENV_ANCHOR_INTERVAL_SCHEDULE},
    {PqAnchorConfig.PROPERTY_ANCHOR_V2_BLOCK, PqAnchorConfig.ENV_ANCHOR_V2_BLOCK},
    {PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, PqAnchorConfig.ENV_COMMIT_ROUND_BLOCK},
    {PqFinalityLayersGuard.PROPERTY_ROUND_LATE_AFTER_FINALITY, PqFinalityLayersGuard.ENV_ROUND_LATE_AFTER_FINALITY},
  };

  private final Map<String, String> before = new HashMap<>();
  private LogTap log;

  @BeforeEach
  void save() throws Exception {
    for (final String[] n : NAMES) {
      assertThat(System.getenv(n[1]))
          .as("control: %s is not set in this JVM's environment (the probe sets the properties only)", n[1])
          .isNull();
      before.put(n[0], System.getProperty(n[0]));
      System.clearProperty(n[0]);
    }
    log = new LogTap("aere-r1b-pas11-pornire");
  }

  @AfterEach
  void putBack() throws Exception {
    if (log != null) {
      log.close();
    }
    for (final String[] n : NAMES) {
      final String v = before.get(n[0]);
      if (v == null) {
        System.clearProperty(n[0]);
      } else {
        System.setProperty(n[0], v);
      }
    }
  }

  /** The 2800-shaped anchor of the reader's own probe (AereRoundBoundMessageTest), read as build() reads it. */
  private static PqAnchorConfig startupRead(final Map<String, String> extra) {
    System.setProperty(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "1000");
    System.setProperty(PqAnchorConfig.PROPERTY_MIN_SEALS, "1000:0,8200:1,15400:3");
    System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_V2_BLOCK, "1064");
    for (final Map.Entry<String, String> e : extra.entrySet()) {
      System.setProperty(e.getKey(), e.getValue());
    }
    return PqAnchorConfig.fromSystemConfiguration();
  }

  @Test
  void theBrakeStartsA2800NodeWhoseHfinIsArmed() {
    final PqAnchorConfig braked =
        startupRead(
            Map.of(
                PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, "2000",
                PqAnchorConfig.PROPERTY_DISABLE, "true"));
    assertThat(braked.disabled()).as("control: the reader braked").isTrue();
    assertThat(braked.commitRoundBlock())
        .as("control: the braked configuration carries no H_r (the cause of the refusal this probe measures)")
        .isEqualTo(PqAnchorConfig.NEVER);
    assertThatCode(() -> QbftBesuControllerBuilder.verifyCommitRoundAtStartup(H_FIN, braked, MAINNET))
        .as("the brake engages on a 2800 node after T4: the builder's startup checks must not refuse it")
        .doesNotThrowAnyException();
    final List<String> lines = log.builderLines();
    assertThat(lines)
        .as("the builder says why the H_fin / H_r order is not checked (lines %s)", lines)
        .anyMatch(l -> l.contains(BRAKE_LINE) && l.contains("H_fin=" + H_FIN));
    assertThat(lines)
        .as("the startup line says the truth of the process: H_r unset under the brake (lines %s)", lines)
        .anyMatch(l -> l.contains("AERE PQ COMMIT-ROUND: H_r=unset, COMMIT-2 from block never"));
    assertThat(lines)
        .as("no refusal code in any line of a node that starts (the tools match the codes; lines %s)", lines)
        .noneMatch(l -> l.contains("AERE-PQC-ROUND-0"));
  }

  @Test
  void withoutTheBrakeTheSameNodeWithoutHrIsRefusedByRound02() {
    final PqAnchorConfig armed = startupRead(Map.of());
    assertThat(armed.everActive()).as("control: the anchor is in force").isTrue();
    assertThat(armed.commitRoundBlock()).isEqualTo(PqAnchorConfig.NEVER);
    // positive control of the tap IN THIS PROBE (2026-10-10, review of probes m9): the refused call below throws before the
    // builder writes any line, so "no brake line" at the end would also pass on a tap that hears nothing; the same
    // configuration without H_fin starts and writes the COMMIT-ROUND line, which the tap must hear first
    assertThatCode(
            () -> QbftBesuControllerBuilder.verifyCommitRoundAtStartup(AerePqIdentity.NEVER, armed, MAINNET))
        .doesNotThrowAnyException();
    assertThat(log.builderLines())
        .as("control: the tap hears the builder in this probe (lines %s)", log.builderLines())
        .anyMatch(l -> l.contains("AERE PQ COMMIT-ROUND: H_r=unset"));
    assertThatThrownBy(() -> QbftBesuControllerBuilder.verifyCommitRoundAtStartup(H_FIN, armed, MAINNET))
        .as("the exception of the brake is not a hole: an armed 2800 node with H_fin and no H_r is refused")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith(PqFinalityLayersGuard.CODE_ROUND_02)
        .hasMessageContaining("aere.pq.commitRoundBlock is unset");
    assertThat(log.builderLines()).noneMatch(l -> l.contains(BRAKE_LINE));
  }

  @Test
  void withoutTheBrakeHrAtOrBelowHfinStartsWithItsLine() {
    final PqAnchorConfig armed = startupRead(Map.of(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, "2000"));
    assertThat(armed.commitRoundBlock()).as("control: H_r read at startup").isEqualTo(2_000L);
    assertThatCode(() -> QbftBesuControllerBuilder.verifyCommitRoundAtStartup(H_FIN, armed, MAINNET))
        .as("2800's order, H_r before H_fin")
        .doesNotThrowAnyException();
    final List<String> lines = log.builderLines();
    assertThat(lines)
        .as("lines %s", lines)
        .anyMatch(l -> l.contains("AERE PQ COMMIT-ROUND: H_r=2000, COMMIT-2 from block 1999, certificate v3 from anchor 2000"));
    assertThat(lines).as("not braked: no brake line (lines %s)", lines).noneMatch(l -> l.contains(BRAKE_LINE));
  }

  @Test
  void withoutHfinNothingChangesBrakedOrNot() {
    final PqAnchorConfig braked = startupRead(Map.of(PqAnchorConfig.PROPERTY_DISABLE, "true"));
    assertThat(braked.disabled()).as("control: the reader braked").isTrue();
    assertThatCode(
            () -> QbftBesuControllerBuilder.verifyCommitRoundAtStartup(AerePqIdentity.NEVER, braked, MAINNET))
        .doesNotThrowAnyException();
    final List<String> lines = log.builderLines();
    assertThat(lines)
        .as("H_fin not armed: today's startup (L1), no brake line (lines %s)", lines)
        .noneMatch(l -> l.contains(BRAKE_LINE));
    assertThat(lines).anyMatch(l -> l.contains("AERE PQ COMMIT-ROUND: H_r=unset"));
  }

  /**
   * A Log4j2 appender built as a dynamic proxy on the root logger (the PqInertBinaryTest method), fully reflective. It
   * throws if any step fails: a tap that quietly hears nothing would make every "no such line" assertion pass for
   * nothing; here the COMMIT-ROUND line every case requires is its positive control.
   */
  static final class LogTap implements AutoCloseable {
    private final List<String> heard = Collections.synchronizedList(new ArrayList<>());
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
                heard.add(getLoggerName.invoke(args[0]) + " | " + formatted.invoke(getMessage.invoke(args[0])));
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

    /** The lines the builder itself wrote. */
    List<String> builderLines() {
      synchronized (heard) {
        return heard.stream()
            .filter(l -> l.startsWith(QbftBesuControllerBuilder.class.getName() + " | "))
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
