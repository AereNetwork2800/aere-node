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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The height gate, the staged threshold, and the two emergency de-arm controls. */
public class PqAnchorConfigTest {

  /** The activation height used throughout, so H appears as one number in every message. */
  private static final long H = 10_141_734L;

  /**
   * A reader over two maps instead of over the JVM and the process environment.
   *
   * <p>Two reasons this exists rather than {@code System.setProperty} everywhere. First, hermetic
   * tests: an operator or a CI image that happens to export {@code AERE_PQ_ANCHOR_BLOCK} would
   * otherwise change what these tests measure, which is precisely the class of accident under
   * examination. Second, it records every access, and the count of accesses is what proves that the
   * unconfigured path decodes nothing.
   */
  private static final class RecordingReader implements PqAnchorConfig.NameReader {
    private final Map<String, String> properties = new HashMap<>();
    private final Map<String, String> environment = new HashMap<>();
    private final List<String> accesses = new ArrayList<>();

    @Override
    public String property(final String name) {
      accesses.add("property:" + name);
      return properties.get(name);
    }

    @Override
    public String environment(final String name) {
      accesses.add("environment:" + name);
      return environment.get(name);
    }
  }

  /** The negative control: a reader that reports every name as absent, whatever is really set. */
  private static final class BlindReader implements PqAnchorConfig.NameReader {
    @Override
    public String property(final String name) {
      return null;
    }

    @Override
    public String environment(final String name) {
      return null;
    }
  }

  private RecordingReader reader;

  @BeforeEach
  public void installReader() {
    reader = new RecordingReader();
    PqAnchorConfig.useNameReaderForTesting(reader);
  }

  @AfterEach
  public void restoreReader() {
    PqAnchorConfig.useNameReaderForTesting(null);
  }

  private void set(final String property, final String value) {
    reader.properties.put(property, value);
  }

  private void setEnvironment(final String variable, final String value) {
    reader.environment.put(variable, value);
  }

  /** A schedule that is correct: a step exactly at H, then two staged raises. */
  private void armCorrectly() {
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":0," + (H + 7200) + ":1," + (H + 14400) + ":3");
  }

  private static Map<Long, Integer> schedule() {
    final Map<Long, Integer> steps = new LinkedHashMap<>();
    steps.put(1000L, 0);
    steps.put(2000L, 1);
    steps.put(3000L, 3);
    steps.put(4000L, 5);
    return steps;
  }

  private static PqAnchorConfig armed() {
    return new PqAnchorConfig(2800L, 1000L, schedule(), OptionalInt.empty(), false);
  }

  // ===============================================================================================
  // 1. The value object. Unchanged behaviour, kept as the floor under everything below.
  // ===============================================================================================

  @Test
  public void unconfiguredMeansInertAtEveryHeight() {
    final PqAnchorConfig config = PqAnchorConfig.never(2800L);
    assertThat(config.everActive()).isFalse();
    assertThat(config.activeAt(0L)).isFalse();
    assertThat(config.activeAt(11_800_000L)).isFalse();
    assertThat(config.activeAt(Long.MAX_VALUE)).isFalse();
    // And the legacy Falcon rule never retires, so the whole rule set behaves exactly as today.
    assertThat(config.legacyFalconRuleRetirementBlock()).isEqualTo(Long.MAX_VALUE);
  }

  @Test
  public void theGateIsOnTheBlockNumberAndNothingBelowHIsTouched() {
    final PqAnchorConfig config = armed();
    assertThat(config.activeAt(0L)).isFalse();
    assertThat(config.activeAt(999L)).isFalse();
    assertThat(config.activeAt(1000L)).isTrue();
    assertThat(config.activeAt(1001L)).isTrue();
  }

  @Test
  public void thresholdFollowsTheStagedScheduleAndIsZeroAtActivation() {
    final PqAnchorConfig config = armed();
    assertThat(config.minSealsAt(1000L)).isEqualTo(0);
    assertThat(config.minSealsAt(1999L)).isEqualTo(0);
    assertThat(config.minSealsAt(2000L)).isEqualTo(1);
    assertThat(config.minSealsAt(2999L)).isEqualTo(1);
    assertThat(config.minSealsAt(3000L)).isEqualTo(3);
    assertThat(config.minSealsAt(4000L)).isEqualTo(5);
    assertThat(config.minSealsAt(9_999_999L)).isEqualTo(5);
  }

  @Test
  public void emergencyCeilingLowersTheThresholdAndCanNeverRaiseIt() {
    // D1, the only de-arm that works when the chain is ALREADY STOPPED: a halted chain cannot
    // deliver a height-scheduled configuration change, so the control has to be local to the node.
    final PqAnchorConfig lowered =
        new PqAnchorConfig(2800L, 1000L, schedule(), OptionalInt.of(1), false);
    assertThat(lowered.minSealsAt(4000L)).isEqualTo(1);
    assertThat(lowered.minSealsAt(1000L)).isEqualTo(0);

    final PqAnchorConfig raiseAttempt =
        new PqAnchorConfig(2800L, 1000L, schedule(), OptionalInt.of(99), false);
    assertThat(raiseAttempt.minSealsAt(2000L)).isEqualTo(1);
    assertThat(raiseAttempt.minSealsAt(4000L)).isEqualTo(5);

    final PqAnchorConfig floored =
        new PqAnchorConfig(2800L, 1000L, schedule(), OptionalInt.of(0), false);
    assertThat(floored.minSealsAt(4000L)).isEqualTo(0);
  }

  @Test
  public void emergencyDisableSwitchesBothRulesOff() {
    final PqAnchorConfig disabled =
        new PqAnchorConfig(2800L, 1000L, schedule(), OptionalInt.empty(), true);
    assertThat(disabled.everActive()).isFalse();
    assertThat(disabled.activeAt(5000L)).isFalse();
    assertThat(disabled.legacyFalconRuleRetirementBlock()).isEqualTo(Long.MAX_VALUE);
  }

  @Test
  public void invalidConfigurationsAreRefusedAtConstruction() {
    // H must leave room for a parent.
    assertThatThrownBy(
            () ->
                new PqAnchorConfig(
                    2800L, 0L, Collections.emptyMap(), OptionalInt.empty(), false))
        .isInstanceOf(IllegalArgumentException.class);
    // A threshold step cannot take effect before the rules do.
    assertThatThrownBy(
            () ->
                new PqAnchorConfig(
                    2800L, 1000L, Map.of(500L, 3), OptionalInt.empty(), false))
        .isInstanceOf(IllegalArgumentException.class);
    // A negative threshold is meaningless.
    assertThatThrownBy(
            () ->
                new PqAnchorConfig(
                    2800L, 1000L, Map.of(1000L, -1), OptionalInt.empty(), false))
        .isInstanceOf(IllegalArgumentException.class);
  }

  // ===============================================================================================
  // 2. THE COMPATIBILITY PROPERTY. This is the one the whole design is built around: a binary
  //    carrying this code, put on a live node that has none of these names set, must behave exactly
  //    as today. Not approximately. The assertion is on the ACCESS LOG, because "no decode, no
  //    allocation" is a claim about what the loader touched, not about what it returned.
  // ===============================================================================================

  @Test
  public void withNoAnchorNameSetAnywhereTheLoaderTouchesNothingAndReturnsTodaysBehaviour() {
    final PqAnchorConfig config = PqAnchorConfig.fromSystemConfiguration();

    assertThat(config.everActive()).isFalse();
    assertThat(config.anchorConfigured()).isFalse();
    assertThat(config.disabled()).isFalse();
    assertThat(config.chainId()).isEqualTo(0L);
    assertThat(config.anchorBlock()).isEqualTo(PqAnchorConfig.NEVER);
    assertThat(config.minSealsSchedule()).isEmpty();
    assertThat(config.minSealsCeiling()).isEmpty();
    assertThat(config.legacyFalconRuleRetirementBlock()).isEqualTo(PqAnchorConfig.NEVER);
    assertThat(config.toString()).isEqualTo(PqAnchorConfig.never(0L).toString());
    for (final long height : new long[] {0L, 1L, H - 1, H, H + 1, Long.MAX_VALUE}) {
      assertThat(config.activeAt(height)).isFalse();
      assertThat(config.minSealsAt(height)).isEqualTo(0);
      assertThat(config.emergencyCeilingLowersAt(height)).isFalse();
    }

    // THE LOAD-BEARING ASSERTION of this test. SEVEN names, each probed exactly once as a system
    // property and once as an environment variable, and then nothing: fourteen accesses, not
    // fifteen. A loader that went any further and decoded would read the same names a second time
    // and this number would be 28.
    //
    // IT WAS TEN UNTIL 2026-08-07, and it went up TWICE on the same day, for
    // `aere.pq.anchor.maxSeals` and then for `aere.pq.anchorInterval`. Each time the test failed
    // and forced somebody to look, which is exactly what it was asked to do. The number is raised
    // DELIBERATELY, with the reason written next to it; the assertion is never weakened and never
    // deleted.
    //
    // The consequence of adding a name, and it is intended: a node that has ONLY a cost control
    // set, with no anchor height, is no longer "a node with no anchor configuration"; it becomes
    // one with an incomplete configuration, and it refuses to start. A cap or an interval with no
    // anchor means nothing, and it is better for it to shout than to keep quiet.
    // 16 since 2026-09-03: the v2 activation height (property + environment) joined the names
    // 18 since 2026-09-04: the interval SCHEDULE (D-336, disk) joined them, between the interval and the v2 height
    // 20 since 2026-10-01: H_r of 1(b), aere.pq.commitRoundBlock (D-470), between the v2 height and the disarm; this
    // test went red on the first run of the 1(b) harness exactly as it was written to, and is raised here, not weakened
    assertThat(reader.accesses).hasSize(20);
    assertThat(reader.accesses)
        .containsExactly(
            "property:" + PqAnchorConfig.PROPERTY_ANCHOR_BLOCK,
            "environment:" + PqAnchorConfig.ENV_ANCHOR_BLOCK,
            "property:" + PqAnchorConfig.PROPERTY_MIN_SEALS,
            "environment:" + PqAnchorConfig.ENV_MIN_SEALS,
            "property:" + PqAnchorConfig.PROPERTY_CHAIN_ID,
            "environment:" + PqAnchorConfig.ENV_CHAIN_ID,
            "property:" + PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING,
            "environment:" + PqAnchorConfig.ENV_MIN_SEALS_CEILING,
            // added 2026-08-07 together with the cost cap; the ORDER matters and it is the one in
            // ANCHOR_NAMES, where maxSeals sits between the emergency ceiling and the disarm
            "property:" + PqAnchorConfig.PROPERTY_MAX_SEALS,
            "environment:" + PqAnchorConfig.ENV_MAX_SEALS,
            "property:" + PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL,
            "environment:" + PqAnchorConfig.ENV_ANCHOR_INTERVAL,
            "property:" + PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL_SCHEDULE,
            "environment:" + PqAnchorConfig.ENV_ANCHOR_INTERVAL_SCHEDULE,
            // added 2026-09-03 with the scheme-tagged (v2) certificate: its activation height sits
            // between the interval and the disarm, as in ANCHOR_NAMES
            "property:" + PqAnchorConfig.PROPERTY_ANCHOR_V2_BLOCK,
            "environment:" + PqAnchorConfig.ENV_ANCHOR_V2_BLOCK,
            // added 2026-10-01 with 1(b): H_r, between the v2 height and the disarm, as in ANCHOR_NAMES
            "property:" + PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK,
            "environment:" + PqAnchorConfig.ENV_COMMIT_ROUND_BLOCK,
            "property:" + PqAnchorConfig.PROPERTY_DISABLE,
            "environment:" + PqAnchorConfig.ENV_DISABLE);
  }

  // ===============================================================================================
  // 3. THE ARMED PATH. A correct configuration still starts, and the threshold in force is the one
  //    that was asked for. Without this, "refuses everything" would score as a pass.
  // ===============================================================================================

  @Test
  public void aCorrectConfigurationStartsAndTheThresholdIsTheOneThatWasAskedFor() {
    armCorrectly();
    final PqAnchorConfig config = PqAnchorConfig.fromSystemConfiguration();

    assertThat(config.everActive()).isTrue();
    assertThat(config.anchorConfigured()).isTrue();
    assertThat(config.chainId()).isEqualTo(2800L);
    assertThat(config.anchorBlock()).isEqualTo(H);
    assertThat(config.activeAt(H - 1)).isFalse();
    assertThat(config.activeAt(H)).isTrue();
    assertThat(config.minSealsAt(H)).isEqualTo(0);
    assertThat(config.minSealsAt(H + 7199)).isEqualTo(0);
    assertThat(config.minSealsAt(H + 7200)).isEqualTo(1);
    assertThat(config.minSealsAt(H + 14400)).isEqualTo(3);
    assertThat(config.minSealsAt(H + 10_000_000)).isEqualTo(3);
    assertThat(config.legacyFalconRuleRetirementBlock()).isEqualTo(H);
  }

  @Test
  public void theEnvironmentFormIsReadTheSameWayAsTheProperty() {
    setEnvironment(PqAnchorConfig.ENV_CHAIN_ID, "2800");
    setEnvironment(PqAnchorConfig.ENV_ANCHOR_BLOCK, Long.toString(H));
    setEnvironment(PqAnchorConfig.ENV_MIN_SEALS, H + ":3");
    final PqAnchorConfig config = PqAnchorConfig.fromSystemConfiguration();
    assertThat(config.everActive()).isTrue();
    assertThat(config.minSealsAt(H)).isEqualTo(3);
  }

  @Test
  public void aCorrectConfigurationReadThroughTheREALSystemPropertiesAlsoStarts() {
    // The map reader above is hermetic, which is why it is used everywhere else. This one case goes
    // through System.getProperty itself, so that the seam cannot be hiding a difference between the
    // reader the tests use and the reader the node uses.
    PqAnchorConfig.useNameReaderForTesting(null);
    final String[] keys = {
      PqAnchorConfig.PROPERTY_CHAIN_ID,
      PqAnchorConfig.PROPERTY_ANCHOR_BLOCK,
      PqAnchorConfig.PROPERTY_MIN_SEALS,
      PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING,
      PqAnchorConfig.PROPERTY_DISABLE
    };
    final String[] saved = new String[keys.length];
    for (int i = 0; i < keys.length; i++) {
      saved[i] = System.getProperty(keys[i]);
    }
    try {
      System.setProperty(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
      System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "12000000");
      System.setProperty(
          PqAnchorConfig.PROPERTY_MIN_SEALS, "12000000:0,12007200:1,12014400:3,12021600:5");
      System.clearProperty(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING);
      System.clearProperty(PqAnchorConfig.PROPERTY_DISABLE);

      final PqAnchorConfig config = PqAnchorConfig.fromSystemConfiguration();
      assertThat(config.chainId()).isEqualTo(2800L);
      assertThat(config.anchorBlock()).isEqualTo(12_000_000L);
      assertThat(config.activeAt(11_999_999L)).isFalse();
      assertThat(config.activeAt(12_000_000L)).isTrue();
      assertThat(config.minSealsAt(12_000_000L)).isEqualTo(0);
      assertThat(config.minSealsAt(12_021_600L)).isEqualTo(5);

      System.setProperty(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, "1");
      assertThat(PqAnchorConfig.fromSystemConfiguration().minSealsAt(12_021_600L)).isEqualTo(1);

      System.setProperty(PqAnchorConfig.PROPERTY_DISABLE, "true");
      final PqAnchorConfig off = PqAnchorConfig.fromSystemConfiguration();
      assertThat(off.everActive()).isFalse();
      assertThat(off.activeAt(12_021_600L)).isFalse();
      // The anchor is still CONFIGURED, which is what keeps the per-block disarm shout alive.
      assertThat(off.anchorConfigured()).isTrue();
    } finally {
      for (int i = 0; i < keys.length; i++) {
        if (saved[i] == null) {
          System.clearProperty(keys[i]);
        } else {
          System.setProperty(keys[i], saved[i]);
        }
      }
    }
  }

  // ===============================================================================================
  // 4. THE NINE WAYS THE ANCHOR USED TO GO QUIETLY DISARMED. One case each, every one of them a
  //    startup refusal now, and every assertion names the code and the field so that a message that
  //    stops telling the operator which knob to turn goes red here.
  // ===============================================================================================

  private void assertRefusesNaming(final String field) {
    assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining(PqAnchorConfig.REFUSAL_CODE)
        .hasMessageContaining("REFUSING TO START")
        .hasMessageContaining("FIELD     " + field)
        .hasMessageContaining("never in parallel");
  }

  /** P1: the emptied shell variable. The quietest path in the whole file until today. */
  @Test
  public void p1_anEmptyAnchorBlockIsAMistakeNotAnAbsence() {
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK);
  }

  /** P2: an unreadable H used to log a number nobody reads as "the anchor is off". */
  @Test
  public void p2_anUnparseableAnchorBlockRefusesInsteadOfRunningInert() {
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "10_141_734");
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK);
  }

  /** P3: the discarded schedule. The node armed, and K was 0, and the banner said ARMED. */
  @Test
  public void p3_aBrokenStepNoLongerDiscardsTheWholeScheduleAndArmsAtZero() {
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3," + (H + 7200) + ":");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_MIN_SEALS);
    assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
        .hasMessageContaining("has no threshold after the ':'");
  }

  /** P3, the other shape: one comma too many. */
  @Test
  public void p3_aStrayCommaIsARefusalNotASkippedStep() {
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3,," + (H + 7200) + ":4");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_MIN_SEALS);
  }

  /** P3, the emptiest shape: armed with no schedule at all means armed at K=0. */
  @Test
  public void p3_anArmedAnchorWithAnEmptyScheduleIsRefused() {
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, "");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_MIN_SEALS);
  }

  /**
   * P4: syntactically perfect, semantically wrong. One digit too many in the first height and K
   * stays 0 for ten million blocks, with no log line and no guard anywhere. The rule that kills it
   * is a property, not a heuristic: the threshold must be defined AT the activation height.
   */
  @Test
  public void p4_aScheduleThatDoesNotDefineKAtTheActivationHeightIsRefused() {
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, (H * 10) + ":3");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_MIN_SEALS);
    assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
        .hasMessageContaining("no step at the activation height " + H);
  }

  /**
   * P5: every value the constructor would have rejected used to be caught, logged once and turned
   * into {@code never()}, so the node ran with the anchor completely inert and nothing said so
   * again. All four shapes refuse now, and each one names the field that is actually wrong rather
   * than the first field the loader happened to be holding.
   */
  @Test
  public void p5_aConfigurationTheConstructorWouldRejectRefusesInsteadOfReturningNever() {
    // H with no room for a parent.
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "0");
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, "0:3");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK);

    // A negative threshold.
    installReader();
    armCorrectly();
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":-1");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_MIN_SEALS);

    // A step that would take effect before the rules do. This is the common one: H is pushed back
    // and the schedule is left where it was.
    installReader();
    armCorrectly();
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, (H - 1000) + ":0," + H + ":3");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_MIN_SEALS);
  }

  /** P6: a negative ceiling disarmed the WHOLE anchor while the banner said "threshold capped". */
  @Test
  public void p6_aNegativeCeilingRefusesInsteadOfSilentlyKillingTheAnchor() {
    armCorrectly();
    set(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, "-1");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING);
  }

  /** P7: an unreadable ceiling was IGNORED, and announced as being in force anyway. */
  @Test
  public void p7_anUnparseableCeilingRefusesInsteadOfBeingIgnored() {
    armCorrectly();
    set(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, "three");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING);
  }

  /**
   * P8: the Holesky field, by name. An absent chain id took the default zero, the domain separation
   * left the D and M pre-images, and nothing anywhere refused. Holesky ran for months on exactly
   * this before it lost finality for two weeks.
   */
  @Test
  public void p8_anArmedAnchorWithoutAnExplicitChainIdIsRefused() {
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_CHAIN_ID);
  }

  /** P8, the explicit zero: written down, still meaningless. */
  @Test
  public void p8_anExplicitChainIdOfZeroIsRefused() {
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "0");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_CHAIN_ID);
  }

  /** A schedule with no activation height can never do anything, and used to say nothing. */
  @Test
  public void aScheduleWithoutAnActivationHeightIsRefused() {
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_MIN_SEALS);
  }

  /** The same height twice with two different thresholds: whichever wins, it is not a decision. */
  @Test
  public void aDuplicateHeightWithTwoThresholdsIsRefused() {
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3," + H + ":5");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_MIN_SEALS);
  }

  // ===============================================================================================
  // 5. THE BRAKE. It is the one control that has to work when the chain is already stopped, so it
  //    is the one place where "refuse to start" would be the wrong answer.
  // ===============================================================================================

  /** P9: Boolean.parseBoolean made "1", "yes" and "on" into a silent FALSE. A pressed brake. */
  @Test
  public void p9_theBrakeUnderstandsTheWordsAnOperatorActuallyTypes() {
    for (final String yes : new String[] {"true", "TRUE", "1", "yes", "YES", "on", "On"}) {
      installReader();
      armCorrectly();
      set(PqAnchorConfig.PROPERTY_DISABLE, yes);
      final PqAnchorConfig config = PqAnchorConfig.fromSystemConfiguration();
      assertThat(config.disabled()).as("disarm value %s", yes).isTrue();
      assertThat(config.everActive()).isFalse();
      assertThat(config.activeAt(H + 1)).isFalse();
      // Still CONFIGURED, so PqEmergencyShoutRule keeps shouting at every block.
      assertThat(config.anchorConfigured()).isTrue();
      assertThat(config.anchorBlock()).isEqualTo(H);
    }
    for (final String no : new String[] {"false", "FALSE", "0", "no", "off"}) {
      installReader();
      armCorrectly();
      set(PqAnchorConfig.PROPERTY_DISABLE, no);
      final PqAnchorConfig config = PqAnchorConfig.fromSystemConfiguration();
      assertThat(config.disabled()).as("disarm value %s", no).isFalse();
      assertThat(config.everActive()).isTrue();
    }
  }

  /** A brake value nobody can read is the one thing worse than no brake: refuse. */
  @Test
  public void p9_anUnreadableBrakeValueIsRefused() {
    armCorrectly();
    set(PqAnchorConfig.PROPERTY_DISABLE, "maybe");
    assertRefusesNaming(PqAnchorConfig.PROPERTY_DISABLE);
  }

  /**
   * THE BRAKE IS ABSOLUTE. A node whose anchor configuration is broken in every other way must
   * still start when the operator has asked for the anchor to be off, because that request is the
   * only way back from an activation that stopped the chain.
   */
  @Test
  public void theBrakeStartsTheNodeEvenOverAConfigurationThatWouldOtherwiseBeRefused() {
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "");
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, "this,is,not,a,schedule");
    set(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, "-9");
    set(PqAnchorConfig.PROPERTY_DISABLE, "true");

    final PqAnchorConfig config = PqAnchorConfig.fromSystemConfiguration();
    assertThat(config.everActive()).isFalse();
    assertThat(config.activeAt(H)).isFalse();
    // Honest cost, stated here so it is not discovered later: with no readable activation height
    // there is nothing for the per-block disarm announcement to name, so it is lost in this corner.
    assertThat(config.anchorConfigured()).isFalse();
  }

  // ===============================================================================================
  // 6. THE CONTROLS. A gate that has never been shown to open and close is not a gate.
  // ===============================================================================================

  /**
   * NEGATIVE CONTROL 1. Remove the guard: a reader whose presence probe answers "absent" for every
   * name. Every refusal above must disappear and the loader must fall straight through to today's
   * behaviour. If any of these still threw, the refusal would be coming from somewhere other than
   * the presence gate and this whole file would be measuring the wrong thing.
   */
  @Test
  public void negativeControl_withThePresenceGateRemovedEveryRefusalDisappears() {
    final String[][] brokenConfigurations = {
      {PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, ""},
      {PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "10_141_734"},
      {PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3," + (H + 7200) + ":"},
      {PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3,," + (H + 7200) + ":4"},
      {PqAnchorConfig.PROPERTY_MIN_SEALS, (H * 10) + ":3"},
      {PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, "-1"},
      {PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, "three"},
      {PqAnchorConfig.PROPERTY_CHAIN_ID, "0"},
      {PqAnchorConfig.PROPERTY_DISABLE, "maybe"}
    };

    // First, with the gate in place, prove each one is genuinely red. A negative control over cases
    // that were never red proves nothing at all.
    for (final String[] broken : brokenConfigurations) {
      installReader();
      set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
      set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
      set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3");
      set(broken[0], broken[1]);
      assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
          .as("with the gate in place: %s=%s", broken[0], broken[1])
          .isInstanceOf(FalconSealSupport.ActivationConfigException.class);
    }

    // Now pull the guard out and watch every one of them go quiet.
    PqAnchorConfig.useNameReaderForTesting(new BlindReader());
    for (final String[] broken : brokenConfigurations) {
      assertThatCode(PqAnchorConfig::fromSystemConfiguration)
          .as("with the gate removed: %s=%s", broken[0], broken[1])
          .doesNotThrowAnyException();
      assertThat(PqAnchorConfig.fromSystemConfiguration().everActive())
          .as("with the gate removed: %s=%s", broken[0], broken[1])
          .isFalse();
    }
  }

  /**
   * NEGATIVE CONTROL 2, the sharper one. For every refusal above, the SAME configuration with only
   * the one broken field corrected must start cleanly. Without this, a loader that refused
   * absolutely everything would score full marks on the nine cases above.
   */
  @Test
  public void negativeControl_correctingOnlyTheBrokenFieldMakesEachCaseStart() {
    // field, the value that must refuse, the value that must start.
    final String[][] pairs = {
      {PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "", Long.toString(H)},
      {PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "10_141_734", Long.toString(H)},
      {PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3," + (H + 7200) + ":", H + ":3," + (H + 7200) + ":4"},
      {PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3,," + (H + 7200) + ":4", H + ":3," + (H + 7200) + ":4"},
      {PqAnchorConfig.PROPERTY_MIN_SEALS, (H * 10) + ":3", H + ":3," + (H * 10) + ":4"},
      {PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, "-1", "2"},
      {PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, "three", "2"},
      {PqAnchorConfig.PROPERTY_CHAIN_ID, "0", "2800"},
      {PqAnchorConfig.PROPERTY_DISABLE, "maybe", "false"}
    };
    for (final String[] pair : pairs) {
      installReader();
      armCorrectly();
      set(pair[0], pair[1]);
      assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
          .as("broken: %s=%s", pair[0], pair[1])
          .isInstanceOf(FalconSealSupport.ActivationConfigException.class);

      installReader();
      armCorrectly();
      set(pair[0], pair[2]);
      final PqAnchorConfig config = PqAnchorConfig.fromSystemConfiguration();
      assertThat(config.everActive()).as("corrected: %s=%s", pair[0], pair[2]).isTrue();
      assertThat(config.anchorBlock()).isEqualTo(H);
    }
  }

  /**
   * POSITIVE CONTROL for the refusal message itself. The message is the whole product here: an
   * operator at three in the morning gets one screen, and it has to name the field, the value read,
   * the problem, the repair, and the sequencing rule that keeps a fleet restart from killing the
   * chain.
   *
   * <p>The sequencing rule is asserted as a RULE, not as a count. Until 2026-08-29 this test pinned
   * the literal phrase "At quorum 5 of 7 you lose the chain", which had been false since the set
   * grew to nine on 2026-08-12: the message, and this test with it, carried the fleet of a world
   * three weeks gone. A message that names today's set size is wrong on the day it changes, and the
   * test that pins it makes the wrongness load-bearing.
   */
  @Test
  public void theRefusalMessageCarriesEverythingAnOperatorNeedsAtThreeInTheMorning() {
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3," + (H + 7200) + ":");

    assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining(PqAnchorConfig.REFUSAL_CODE)
        .hasMessageContaining("FIELD     " + PqAnchorConfig.PROPERTY_MIN_SEALS)
        .hasMessageContaining("SOURCE    system property (BESU_OPTS)")
        .hasMessageContaining("READ      \"" + H + ":3," + (H + 7200) + ":\"")
        .hasMessageContaining("PROBLEM   step \"" + (H + 7200) + ":\" has no threshold after the ':'")
        .hasMessageContaining("EXPECTED  block:threshold,block:threshold")
        .hasMessageContaining("a step exactly at " + H)
        .hasMessageContaining("FIX       correct BESU_OPTS on THIS node")
        .hasMessageContaining("restart one at a time")
        .hasMessageContaining("never in parallel")
        .hasMessageContaining("more than f")
        .hasMessageContaining("EMERGENCY " + PqAnchorConfig.PROPERTY_DISABLE + "=true");
  }

  /** And the origin is named honestly when the value came from the environment, not the command. */
  @Test
  public void theRefusalNamesTheEnvironmentWhenThatIsWhereTheValueCameFrom() {
    setEnvironment(PqAnchorConfig.ENV_CHAIN_ID, "2800");
    setEnvironment(PqAnchorConfig.ENV_ANCHOR_BLOCK, "not-a-number");
    assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
        .hasMessageContaining("SOURCE    environment variable " + PqAnchorConfig.ENV_ANCHOR_BLOCK);
  }
  // ---- D-336: the interval schedule -------------------------------------------------------------

  private static PqAnchorConfig every32() {
    return new PqAnchorConfig(2800L, 1000L, schedule(), OptionalInt.empty(), false)
        .withAnchorInterval(OptionalInt.of(32));
  }

  @Test
  public void aScheduledIntervalKeepsTheOldGridBelowTheHeightAndThinsItAbove() {
    // 1384 = 1000 + 3 * 128: on the new grid AND an old-grid anchor (384 % 32 == 0)
    final PqAnchorConfig c = every32().withAnchorIntervalSchedule(java.util.Map.of(1384L, 128));
    assertThat(c.intervalAt(1383L)).isEqualTo(32);
    assertThat(c.intervalAt(1384L)).isEqualTo(128);
    assertThat(c.isAnchorHeight(1032L)).isTrue();
    assertThat(c.isAnchorHeight(1048L)).isFalse();
    assertThat(c.isAnchorHeight(1352L)).isTrue(); // last old-grid anchor before the change
    assertThat(c.isAnchorHeight(1384L)).isTrue(); // the activation height is itself an anchor
    assertThat(c.isAnchorHeight(1416L)).isFalse(); // 1384 + 32: no longer an anchor
    assertThat(c.isAnchorHeight(1512L)).isTrue(); // 1384 + 128
    // every anchor of the new regime was an anchor of the old one
    for (long h = 1384L; h < 1384L + 128L * 20; h++) {
      if (c.isAnchorHeight(h)) {
        assertThat(every32().isAnchorHeight(h)).isTrue();
      }
    }
  }

  @Test
  public void aScheduleHeightOffTheNewGridIsRefused() {
    assertThatThrownBy(() -> every32().withAnchorIntervalSchedule(java.util.Map.of(1400L, 128)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("not on the new grid");
  }

  @Test
  public void anIntervalThatIsNotAMultipleOfTheBaseIsRefused() {
    assertThatThrownBy(() -> every32().withAnchorIntervalSchedule(java.util.Map.of(1400L, 100)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("not a positive multiple");
  }

  @Test
  public void aScheduleWithoutABaseIntervalIsRefused() {
    final PqAnchorConfig everyBlock = new PqAnchorConfig(2800L, 1000L, schedule(), OptionalInt.empty(), false);
    assertThatThrownBy(() -> everyBlock.withAnchorIntervalSchedule(java.util.Map.of(1384L, 128)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("cannot create one");
  }

}
