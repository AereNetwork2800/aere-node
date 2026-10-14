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
import static org.assertj.core.api.Assertions.assertThatCode;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), step 11 (2026-10-09), besu-consens/R2: the ROUND-06 warning says what the v3 producer of THIS build does. Until
 * that date the line ended by saying the build's producer wrote no v3 certificate at all, true of the step-3 build only;
 * from step 4 (PqAnchorProducer.applyV3) the v3 producer carries {@code max(cap, Q)} seals of one round, which is what the
 * line now says (the second client's ROUND-06 says the same). Read from the real logging pipeline, at N = 10 (Q = 7,
 * N - f = 7) with a proposer cap of 5 and K = 5 from H_r; the ROUND-05 line of the same call is the positive control of the
 * tap (its text did not change), and the same configuration without the cap is the control that ROUND-06 is the cap's.
 */
public class PqAnchorThresholdGuardRound06Test {

  private static final int N = 10;

  private static PqAnchorConfig cfg(final OptionalInt cap) {
    return new PqAnchorConfig(2800L, 1_000L, Map.of(1_000L, 3, 2_000L, 5), OptionalInt.empty(), false)
        .withAnchorV2Block(1_000L)
        .withMaxSealsCarried(cap)
        .withCommitRoundBlock(2_000L);
  }

  private static List<String> guardLines(final PqAnchorConfig c) throws Exception {
    try (LogTap tap = new LogTap("aere-r1b-pas11-round06")) {
      assertThatCode(() -> PqAnchorThresholdGuard.verifyThresholdAgainstQuorumOrAbort(c, N))
          .as("K = 5 <= Q = 7 from H_r, and 5 <= N - f = 7: the node starts")
          .doesNotThrowAnyException();
      return tap.lines(PqAnchorThresholdGuard.class.getName());
    }
  }

  @Test
  public void round06SaysTheV3ProducerCarriesMaxOfCapAndQuorum() throws Exception {
    assertThat(BftHelpers.calculateRequiredValidatorQuorum(N)).isEqualTo(7);
    final List<String> lines = guardLines(cfg(OptionalInt.of(5)));
    assertThat(lines)
        .as("positive control of the tap: the ROUND-05 line of the same call is heard (lines %s)", lines)
        .anyMatch(l -> l.contains(PqAnchorThresholdGuard.CODE_ROUND_05));
    final List<String> r06 =
        lines.stream().filter(l -> l.contains(PqAnchorThresholdGuard.CODE_ROUND_06)).collect(Collectors.toList());
    assertThat(r06).as("exactly one ROUND-06 line (lines %s)", lines).hasSize(1);
    assertThat(r06.get(0))
        .as("ROUND-06 names what the v3 producer of this build carries: max(cap, quorum) = 7")
        .contains("the v3 producer carries max(cap, quorum) = 7 seals of one round")
        .doesNotContain("makes no v3");
  }

  @Test
  public void withoutTheCapThereIsNoRound06() throws Exception {
    final List<String> lines = guardLines(cfg(OptionalInt.empty()));
    assertThat(lines)
        .as("positive control of the tap: ROUND-05 is heard (lines %s)", lines)
        .anyMatch(l -> l.contains(PqAnchorThresholdGuard.CODE_ROUND_05));
    assertThat(lines)
        .as("no cap, no ROUND-06")
        .noneMatch(l -> l.contains(PqAnchorThresholdGuard.CODE_ROUND_06));
  }

  /**
   * A Log4j2 appender built as a dynamic proxy on the root logger (the PqInertBinaryTest method), fully reflective. It
   * throws if any step fails: a tap that quietly hears nothing would make every "no such line" assertion pass for
   * nothing, and here the ROUND-05 control would then fail first.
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

    /** The lines written by the named logger. */
    List<String> lines(final String logger) {
      synchronized (heard) {
        return heard.stream().filter(l -> l.startsWith(logger + " | ")).collect(Collectors.toList());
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
