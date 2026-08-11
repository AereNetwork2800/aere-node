/*
 * AERE, 2026-08-07. THE THRESHOLD FLOOR: a schedule whose effective K is zero everywhere leaves the
 * anchor armed and completely toothless, forever, and every tool reports GREEN the whole time it is
 * happening, because they all measure what was ASKED FOR and the request is valid.
 *
 * The loader already guarded this consequence in its own words, "K would be 0 at every height
 * and an ARMED node would accept empty certificates", but only for a MISSING schedule. A schedule
 * that is PRESENT and of the form "<H>:0" reaches the same state, and it used to pass.
 *
 * And it is not theoretical: the recommended activation schedule has the form "<H>:0,<H+165000>:3",
 * that is, it STARTS at zero, precisely in order to leave a warm-up window. If the second half is
 * lost to a stray quote or a truncated variable, what remains is exactly the dangerous form, and
 * that is why the floor looks at the WHOLE schedule.
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatCode;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class PqAnchorMinSealsFloorTest {

  private static final long H = 13_793_219L;

  private static final class Reader implements PqAnchorConfig.NameReader {
    private final Map<String, String> properties = new HashMap<>();

    @Override
    public String property(final String name) {
      return properties.get(name);
    }

    @Override
    public String environment(final String name) {
      return null;
    }
  }

  private Reader reader;

  @BeforeEach
  void installReader() {
    reader = new Reader();
    PqAnchorConfig.useNameReaderForTesting(reader);
    set(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    set(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
  }

  @AfterEach
  void restoreReader() {
    PqAnchorConfig.useNameReaderForTesting(null);
  }

  private void set(final String property, final String value) {
    reader.properties.put(property, value);
  }

  // ---------------------------------------------------------------------------------------------
  // 1. THE DEFECT ITSELF. A schedule that never demands anything is refused at startup.
  // ---------------------------------------------------------------------------------------------
  @Test
  void anArmedAnchorWhoseScheduleNeverDemandsASignatureIsRefused() {
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":0");

    assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(PqAnchorConfig.REFUSAL_MIN_SEALS_FLOOR)
        .hasMessageContaining("ZERO");
  }

  // ---------------------------------------------------------------------------------------------
  // 2. Nor do several zero steps add up to anything. Whoever writes two zeros believes they have
  //    done something.
  // ---------------------------------------------------------------------------------------------
  @Test
  void severalZeroStepsAreStillZero() {
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":0," + (H + 1000) + ":0," + (H + 2000) + ":0");

    assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(PqAnchorConfig.REFUSAL_MIN_SEALS_FLOOR);
  }

  // ---------------------------------------------------------------------------------------------
  // 3. THE CONTROL THAT MATTERS MOST: the warm-up window stays LEGAL. A guard that also refused the
  //    form our own plan recommends would have been worked around within five minutes, and then we
  //    would have had neither the guard nor the window.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theWarmUpWindowRecommendedByOurOwnPlanStaysLegal() {
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":0," + (H + 165000) + ":3");

    assertThatCode(PqAnchorConfig::fromSystemConfiguration).doesNotThrowAnyException();
    final PqAnchorConfig config = PqAnchorConfig.fromSystemConfiguration();
    assertThat(config.minSealsAt(H)).isZero();
    assertThat(config.minSealsAt(H + 165000)).isEqualTo(3);
    assertThat(config.highestEffectiveMinSeals()).isEqualTo(3);
  }

  @Test
  void aScheduleThatDemandsFromTheStartIsFine() {
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3");
    assertThatCode(PqAnchorConfig::fromSystemConfiguration).doesNotThrowAnyException();
  }

  // ---------------------------------------------------------------------------------------------
  // 4. THE SECOND ROAD TO THE SAME STATE, and it is the one that would have fooled me: an
  //    emergency ceiling of zero drops K to zero at every height, over a schedule that looks
  //    perfect. The floor looks at the EFFECTIVE K, after the ceiling, precisely to catch this too.
  // ---------------------------------------------------------------------------------------------
  @Test
  void anEmergencyCeilingOfZeroReachesTheSameToothlessStateAndIsAlsoRefused() {
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":3");
    set(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, "0");

    assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(PqAnchorConfig.REFUSAL_MIN_SEALS_FLOOR)
        .hasMessageContaining("emergency ceiling");
  }

  // ---------------------------------------------------------------------------------------------
  // 5. THE BRAKE IS ABSOLUTE, and it stays absolute. The emergency disarm has to work when the
  //    chain is ALREADY stopped; a guard that refused to start a DISARMED node would be a brake
  //    that refuses to brake, which is exactly what our own comment says it must never be.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theEmergencyDisarmStillStartsWithAToothlessSchedule() {
    set(PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":0");
    set(PqAnchorConfig.PROPERTY_DISABLE, "true");

    assertThatCode(PqAnchorConfig::fromSystemConfiguration).doesNotThrowAnyException();
    assertThat(PqAnchorConfig.fromSystemConfiguration().activeAt(H)).isFalse();
  }

  // ---------------------------------------------------------------------------------------------
  // 6. A node with no anchor at all has no floor to violate. Without this, the guard would stop
  //    every node in the fleet that has not been configured yet, which is most of them, from
  //    starting on activation day.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aNodeWithNoAnchorConfiguredIsUntouched() {
    PqAnchorConfig.useNameReaderForTesting(new Reader());
    assertThatCode(PqAnchorConfig::fromSystemConfiguration).doesNotThrowAnyException();
    assertThat(PqAnchorConfig.fromSystemConfiguration().everActive()).isFalse();
  }
}
