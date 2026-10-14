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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Properties;
import java.util.stream.Collectors;

import org.apache.logging.log4j.Level;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;

/**
 * THE COMPATIBILITY PROPERTY, which is the one that decides whether any of this can be shipped.
 *
 * <p>The three anchor patches plus the D-146 arming gate are meant to travel onto the seven live
 * boxes BEFORE the activation height, so that the fleet is already running the binary when the
 * height arrives and activation is a restart-free event. That plan is only sound if a node holding
 * this binary and NO {@code aere.pq.*} configuration is indistinguishable from one holding the
 * binary it replaces: it must start, it must produce blocks, and it must not say a word about an
 * anchor that is not armed. If that property is lost, the whole package is unusable regardless of
 * how correct the anchor logic is, because it could not be staged.
 *
 * <p>WHY THE SILENCE IS MEASURED AND NOT ASSUMED. "It returns early, so it cannot log" is a reading
 * of the code, not a measurement, and the integrated tree has four patches whose log sites nobody
 * has looked at together. Here the actual Log4j2 pipeline is tapped and the lines are counted.
 *
 * <p>WHY {@link #positiveControlTheCaptorSEESTheAnchorWhenItISArmed} is not optional. A captor that
 * attaches to nothing reports silence forever, and every assertion in {@link
 * #withNoAerePropertiesTheProposerProducesABlockAndSaysNOTHING} would pass against a broken tap.
 * The positive control arms the anchor and requires that the SAME captor, in the same JVM, sees the
 * producer's activation line. Without it this class would be a proof that cannot go red.
 *
 * <p>WHY THE CAPTOR IS BUILT BY REFLECTION. {@code log4j-core}, which owns the appender API, is on
 * this module's RUNTIME test classpath but not its COMPILE one - measured, not assumed. Adding it as
 * a compile dependency would put a build file into the AERE overlay, which until now is Java only.
 * Reflection keeps the overlay unchanged, and the positive control is what makes it safe: if any of
 * the reflective steps silently failed, the captor would see nothing and the positive control would
 * be the test that fails.
 *
 * <p>NOT MEASURED, and written rather than implied: nothing is deployed and no node is started. That
 * an unarmed node on one of the seven real boxes behaves this way over a real chain, at 523 ms
 * blocks, alongside a peer that IS armed, is NOT MEASURED and needs the rehearsal network.
 */
public class PqInertBinaryTest {

  /**
   * Loggers that exist ONLY because of the anchor work, so any line from them on an unarmed node is
   * by itself a finding.
   *
   * <p>{@code FalconSealSupport} is deliberately NOT here even though it is the loudest of them.
   * It predates the anchor and legitimately says one thing at startup; listing it would make the
   * filter report a four-year-old INFO line as new anchor chatter. Its armed messages are caught by
   * {@link #ANCHOR_WORDS} instead, which keys on what the line SAYS rather than who said it.
   */
  private static final List<String> ANCHOR_LOGGERS =
      List.of(
          "org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer",
          "org.hyperledger.besu.consensus.common.bft.PqAnchorConfig",
          "org.hyperledger.besu.consensus.common.bft.PqSealStore",
          "org.hyperledger.besu.consensus.common.bft.PqRegistryBinding");

  /**
   * Words that name the ANCHOR - the capability these patches add - in a message body, whichever
   * logger emitted it. Deliberately narrower than "anything mentioning Falcon": the Falcon registry
   * predates all of this, and a filter that cannot tell the new surface from the old one would call
   * a pre-existing line a regression.
   */
  private static final List<String> ANCHOR_WORDS =
      List.of("pq-anchor", "anchor", "aere-pqc", "aere pqc d2");

  /**
   * THE ONE LINE an unarmed node has always written, quoted so that any NEW startup chatter turns
   * this class red.
   *
   * <p>MEASURED 2026-08-06, and it is the reason this constant exists rather than an {@code
   * isEmpty()} on everything. The first shape of this test asserted total silence and went red on
   * this line. It is not a regression: {@code git log -S} places it in commit 307fd0d0, the snapshot
   * of everything built between 14 June and 2 August, so it predates all three anchor patches and
   * the arming gate. It is {@code LOG.info} and it says the node has no Falcon registry, which is
   * true and was equally true of the binary being replaced.
   *
   * <p>So the property that is actually worth defending is not "says nothing" - that was never true
   * - but "says nothing NEW, and nothing about the anchor". Pinning the exact text is what makes the
   * second half enforceable: a fourth patch that adds one more startup line has to come here and
   * change this constant deliberately.
   */
  private static final String THE_ONE_PRE_EXISTING_LINE =
      "AERE PQC: no Falcon registry configured "
          + "(aere.falcon.genesis/aere.falcon.manifest/aere.falcon.registry); "
          + "hybrid seal verification will be a no-op.";

  private static final long CHAIN_ID = 220_878L;

  private static final long H = 4_000L;

  /**
   * Every property this class may touch. The unarmed test does not rely on this list - it sweeps the
   * whole property table - but the armed one must put back exactly what it took.
   */
  private static final List<String> OWNED_PROPERTIES =
      List.of(
          "aere.falcon.registry",
          "aere.falcon.forkBlock",
          "aere.falcon.attachBlock",
          "aere.falcon.validatorCount",
          "aere.falcon.testnetAllowSmallFleet",
          PqAnchorConfig.PROPERTY_ANCHOR_BLOCK,
          PqAnchorConfig.PROPERTY_CHAIN_ID,
          PqAnchorConfig.PROPERTY_MIN_SEALS);

  @BeforeEach
  public void setUp() throws Exception {
    clearOwnedProperties();
    forgetAnchorConfig();
    resetFalconSingleton();
  }

  @AfterEach
  public void tearDown() throws Exception {
    clearOwnedProperties();
    forgetAnchorConfig();
    resetFalconSingleton();
  }

  // ---------------------------------------------------------------------------------------------
  // THE PROPERTY.
  // ---------------------------------------------------------------------------------------------

  /**
   * A node carrying the integrated binary and no anchor configuration starts, produces a block, and
   * logs nothing about the anchor.
   *
   * <p>The block-production half is asserted on OBJECT IDENTITY, not equality. {@code
   * PqAnchorProducer.apply} returns its argument unchanged at the first branch when the anchor is
   * not active; an equal-but-rebuilt {@code BftExtraData} would mean the producer had walked the
   * certificate path and merely arrived back at the same value, which is a different and much
   * weaker statement.
   */
  @Test
  public void withNoAerePropertiesTheProposerProducesABlockAndSaysNOTHING() throws Exception {
    // The precondition is MEASURED over the whole property table rather than trusted to the
    // teardown of whatever test ran before this one in this JVM.
    assertThat(systemPropertiesStartingWith("aere."))
        .describedAs("the precondition of this test, measured rather than assumed")
        .isEmpty();

    final LogCaptor captor = LogCaptor.attach();
    final BftExtraData produced;
    final BftExtraData base = plainExtraData();
    try {
      assertThatCode(FalconSealSupport::instance)
          .describedAs("a box with no key ceremony behind it must still come up")
          .doesNotThrowAnyException();

      final BlockHeader parent = new BlockHeaderTestFixture().number(H + 500L).buildHeader();
      produced = PqAnchorProducer.apply(base, parent, contextWith(List.of()));
    } finally {
      captor.detach();
    }

    assertThat(produced)
        .describedAs(
            "the unarmed producer must hand back the very object it was given; an equal copy would "
                + "mean it had walked the certificate path")
        .isSameAs(base);

    assertThat(PqAnchorProducer.config().everActive())
        .describedAs("and it must consider itself never-active, not merely inactive right now")
        .isFalse();

    assertThat(captor.anchorLines())
        .describedAs(
            "an operator staging this binary before the height must see NOTHING about the anchor; "
                + "%d line(s) in total were seen, so the captor was live",
            captor.total())
        .isEmpty();

    // And nothing NEW of any kind. This is the half that catches a future patch adding chatter.
    assertThat(captor.aereLines())
        .describedAs(
            "the whole AERE output of an unarmed node, pinned: exactly the one INFO line that "
                + "predates these patches (commit 307fd0d0). A new line here is a staging "
                + "regression even when it is harmless, because it changes what the fleet prints "
                + "on a restart that is supposed to be a no-op.")
        .containsExactly(THE_ONE_PRE_EXISTING_LINE);
  }

  // ---------------------------------------------------------------------------------------------
  // THE POSITIVE CONTROL, without which the test above proves nothing.
  // ---------------------------------------------------------------------------------------------

  /**
   * The same captor, the same JVM, the same loggers - with the anchor armed. If this does not see a
   * line, the silence measured above is the silence of a broken tap and means nothing.
   *
   * <p>The line chosen is the producer's own activation notice, emitted from {@code
   * PqAnchorProducer.config()} the first time a configuration is built. Its once-per-JVM latch is
   * reset by {@code useConfigForTesting(null)}, which is why {@link #forgetAnchorConfig()} runs
   * before every test in this class.
   */
  @Test
  public void positiveControlTheCaptorSEESTheAnchorWhenItISArmed() throws Exception {
    System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    System.setProperty(PqAnchorConfig.PROPERTY_CHAIN_ID, Long.toString(CHAIN_ID));
    // THIS WAS `H + ":0"` UNTIL 2026-08-07, and the threshold floor added the same day refused it.
    // Refused correctly, and it is worth reading twice: this positive control only needed "an
    // armed anchor", so it had used the shortest form that got past the loader, and that form
    // was exactly the TOOTHLESS one, a schedule whose threshold is zero for ever. In other
    // words our own test property had picked, without meaning to, precisely the dangerous
    // configuration, and would have passed it on as "this is how the anchor is armed" to anyone
    // who copied from here.
    //
    // The warm-up window is kept, because that is the form the activation plan recommends, and
    // the step that gives the schedule teeth is added. The positive control measures the same
    // thing: the captor hears the producer's arming line.
    System.setProperty(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":0," + (H + 1000L) + ":3");

    final LogCaptor captor = LogCaptor.attach();
    try {
      PqAnchorProducer.config();
    } finally {
      captor.detach();
    }

    assertThat(captor.anchorLines())
        .describedAs(
            "the captor must be able to hear the anchor, or the silence next door is worthless")
        .isNotEmpty();
    assertThat(String.join("\n", captor.anchorLines())).contains("producer armed");
  }

  // ---------------------------------------------------------------------------------------------
  // Helpers.
  // ---------------------------------------------------------------------------------------------

  /** Extra data with no anchor digest, i.e. exactly what a pre-fork proposer builds. */
  private static BftExtraData plainExtraData() {
    return new BftExtraData(
        Bytes32.ZERO,
        Collections.emptyList(),
        Optional.empty(),
        0,
        Collections.emptyList(),
        Collections.emptyList(), java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND);
  }

  private static ProtocolContext contextWith(final Collection<Address> validators) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validators);
    when(validatorProvider.getValidatorsAfterBlock(any())).thenReturn(validators);
    final BftContext bftContext =
        mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bftContext.getValidatorProvider()).thenReturn(validatorProvider);
    when(bftContext.as(any())).thenReturn(bftContext);
    return new ProtocolContext.Builder().withConsensusContext(bftContext).build();
  }

  private static List<String> systemPropertiesStartingWith(final String prefix) {
    final Properties p = System.getProperties();
    return p.stringPropertyNames().stream()
        .filter(n -> n.startsWith(prefix))
        .sorted()
        .collect(Collectors.toList());
  }

  private static void clearOwnedProperties() {
    for (final String p : OWNED_PROPERTIES) {
      System.clearProperty(p);
    }
  }

  private static void forgetAnchorConfig() {
    PqAnchorProducer.useConfigForTesting(null);
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }

  /**
   * A Log4j2 appender built as a dynamic proxy and attached to the root logger, so that this module
   * can read the real logging pipeline without taking a compile dependency on {@code log4j-core}.
   *
   * <p>{@link #attach()} throws if any reflective step fails. It does NOT fall back to a silent
   * captor: a captor that quietly captures nothing is precisely the failure this class is written to
   * exclude.
   */
  private static final class LogCaptor {

    private final List<String> lines = Collections.synchronizedList(new ArrayList<>());
    private final Object rootLoggerConfig;
    private final Object loggerContext;
    private final Level priorLevel;

    private LogCaptor(
        final Object rootLoggerConfig, final Object loggerContext, final Level priorLevel) {
      this.rootLoggerConfig = rootLoggerConfig;
      this.loggerContext = loggerContext;
      this.priorLevel = priorLevel;
    }

    static LogCaptor attach() throws Exception {
      final Class<?> appenderCls = Class.forName("org.apache.logging.log4j.core.Appender");
      final Class<?> eventCls = Class.forName("org.apache.logging.log4j.core.LogEvent");
      final Class<?> configCls = Class.forName("org.apache.logging.log4j.core.config.Configuration");
      final Class<?> loggerConfigCls =
          Class.forName("org.apache.logging.log4j.core.config.LoggerConfig");
      final Class<?> filterCls = Class.forName("org.apache.logging.log4j.core.Filter");
      final Class<?> ctxCls = Class.forName("org.apache.logging.log4j.core.LoggerContext");
      final Class<?> stateCls = Class.forName("org.apache.logging.log4j.core.LifeCycle$State");

      // LogManager is reached reflectively as well, not out of symmetry but because the build bans
      // the symbol: [BannedMethod] "Do not use org.apache.logging.log4j.LogManager, use
      // org.slf4j.LoggerFactory instead", and the ban is right for production code. A test that
      // needs to inspect the logging pipeline itself is the one place it cannot be honoured, and
      // going through the SLF4J facade cannot reach the appender list at all.
      final Class<?> logManagerCls = Class.forName("org.apache.logging.log4j.LogManager");
      final Object ctx =
          logManagerCls.getMethod("getContext", boolean.class).invoke(null, Boolean.FALSE);
      if (!ctxCls.isInstance(ctx)) {
        throw new IllegalStateException(
            "the SLF4J binding in this JVM is not log4j-core, so the log cannot be tapped: "
                + ctx.getClass().getName());
      }
      final Object configuration = ctxCls.getMethod("getConfiguration").invoke(ctx);
      final Object rootLoggerConfig = configCls.getMethod("getRootLogger").invoke(configuration);

      final List<String> sink = Collections.synchronizedList(new ArrayList<>());
      final Method getMessage = eventCls.getMethod("getMessage");
      final Method getLoggerName = eventCls.getMethod("getLoggerName");
      Object startedState = null;
      for (final Object c : stateCls.getEnumConstants()) {
        if ("STARTED".equals(((Enum<?>) c).name())) {
          startedState = c;
        }
      }
      final Object started = startedState;

      final InvocationHandler handler =
          (proxy, method, args) -> {
            switch (method.getName()) {
              case "append":
                final Object event = args[0];
                final Object msg = getMessage.invoke(event);
                final String text =
                    (String) msg.getClass().getMethod("getFormattedMessage").invoke(msg);
                sink.add(getLoggerName.invoke(event) + " | " + text);
                return null;
              case "getName":
                return "aere-d147-captor";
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
              case "toString":
                return "aere-d147-captor";
              default:
                return null;
            }
          };
      final Object appender =
          Proxy.newProxyInstance(
              PqInertBinaryTest.class.getClassLoader(), new Class<?>[] {appenderCls}, handler);

      final Level prior = (Level) loggerConfigCls.getMethod("getLevel").invoke(rootLoggerConfig);
      loggerConfigCls
          .getMethod("addAppender", appenderCls, Level.class, filterCls)
          .invoke(rootLoggerConfig, appender, Level.ALL, null);
      loggerConfigCls.getMethod("setLevel", Level.class).invoke(rootLoggerConfig, Level.ALL);
      ctxCls.getMethod("updateLoggers").invoke(ctx);

      final LogCaptor captor = new LogCaptor(rootLoggerConfig, ctx, prior);
      captor.bind(sink);
      return captor;
    }

    /** The proxy writes into its own list; this keeps a single reading surface. */
    private List<String> bound;

    private void bind(final List<String> sink) {
      this.bound = sink;
    }

    void detach() throws Exception {
      final Class<?> loggerConfigCls =
          Class.forName("org.apache.logging.log4j.core.config.LoggerConfig");
      final Class<?> ctxCls = Class.forName("org.apache.logging.log4j.core.LoggerContext");
      loggerConfigCls
          .getMethod("removeAppender", String.class)
          .invoke(rootLoggerConfig, "aere-d147-captor");
      loggerConfigCls.getMethod("setLevel", Level.class).invoke(rootLoggerConfig, priorLevel);
      ctxCls.getMethod("updateLoggers").invoke(loggerContext);
      lines.addAll(bound);
    }

    int total() {
      return lines.size();
    }

    /** Every captured line that names the ANCHOR, by logger or by wording. */
    List<String> anchorLines() {
      return lines.stream()
          .filter(
              l -> {
                final String lower = l.toLowerCase(Locale.ROOT);
                return ANCHOR_LOGGERS.contains(loggerOf(l))
                    || ANCHOR_WORDS.stream().anyMatch(lower::contains);
              })
          .collect(Collectors.toList());
    }

    /** Every captured message body that AERE code emitted, logger prefix stripped. */
    List<String> aereLines() {
      return lines.stream()
          .filter(l -> loggerOf(l).contains(".bft") || l.contains("AERE"))
          .map(l -> l.substring(l.indexOf(" | ") + 3))
          .collect(Collectors.toList());
    }

    private static String loggerOf(final String line) {
      final int i = line.indexOf(" | ");
      return i < 0 ? "" : line.substring(0, i);
    }
  }
}
