/*
 * AERE, 2026-08-07. The PROPOSER-side seal cap, and its fail-closed guard.
 *
 * WHY IT EXISTS. K is a FLOOR, not a cap. Measured on a live ten-node run with the threshold at 4:
 * 42 blocks carried 4 seals, 36 carried 5, 5 carried 6. The proposer writes every seal it heard and
 * that is eligible, not as many as the threshold demands. At 666 bytes a seal, that means about two
 * thirds more header written than the threshold asks for, and the surplus buys nothing: what a
 * verifier demands is THE THRESHOLD.
 *
 * WHAT THIS FILE GUARDS, and this is the dangerous part: a cap set BELOW the highest K in the
 * schedule makes the proposer write certificates its own fleet rejects, at every height from the
 * step that raises K above the cap onwards. The failure is SILENT to every existing tool, because
 * each one measures what was ASKED FOR and the request is consistent with itself. That is why the
 * node refuses to start.
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;
import java.util.OptionalInt;
import org.junit.jupiter.api.Test;

class PqAnchorSealCapTest {

  private static PqAnchorConfig armed(final Map<Long, Integer> schedule, final OptionalInt ceiling) {
    return new PqAnchorConfig(2800L, 100L, schedule, ceiling, false);
  }

  // ---------------------------------------------------------------------------------------------
  // 1. No cap means exactly what every node did before today. This is the compatibility boundary,
  //    and it is the first thing to break if anyone ever gives the property a default value.
  // ---------------------------------------------------------------------------------------------
  @Test
  void withNoCapConfiguredTheProposerIsUncapped() {
    final PqAnchorConfig cfg = armed(Map.of(100L, 3), OptionalInt.empty());
    assertThat(cfg.maxSealsCarried()).isEmpty();
    assertThat(cfg.maxSealsCarried().orElse(Integer.MAX_VALUE)).isEqualTo(Integer.MAX_VALUE);
  }

  // ---------------------------------------------------------------------------------------------
  // 2. THE NEGATIVE CONTROL. A cap below the highest K in the schedule must REFUSE, and the message
  //    must name both numbers, otherwise whoever reads it at 3 in the morning does not know what to
  //    change.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aCapBelowTheHighestScheduledThresholdIsRefused() {
    final PqAnchorConfig cfg = armed(Map.of(100L, 1, 200L, 3, 300L, 5), OptionalInt.empty());
    assertThat(cfg.highestEffectiveMinSeals()).isEqualTo(5);

    assertThatThrownBy(() -> cfg.withMaxSealsCarried(OptionalInt.of(4)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(PqAnchorConfig.REFUSAL_CODE)
        .hasMessageContaining(PqAnchorConfig.PROPERTY_MAX_SEALS)
        .hasMessageContaining("=4")
        .hasMessageContaining("K=5");
  }

  // ---------------------------------------------------------------------------------------------
  // 3. And the refusal looks at the WHOLE schedule, not just the step at the arming height. A cap
  //    chosen from the first step is exactly the mistake I expect: our schedule STARTS at a low K.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theRefusalLooksAtTheWholeScheduleNotJustTheFirstStep() {
    // exactly the shape the activation plan recommends: starts at 0, climbs to 3
    final PqAnchorConfig cfg = armed(Map.of(100L, 0, 265L, 3), OptionalInt.empty());
    assertThat(cfg.minSealsAt(100L)).isZero();
    assertThat(cfg.highestEffectiveMinSeals()).isEqualTo(3);

    // a cap of 1 "looks" right if you only look at the first step
    assertThatThrownBy(() -> cfg.withMaxSealsCarried(OptionalInt.of(1)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("K=3");
  }

  // ---------------------------------------------------------------------------------------------
  // 4. A cap exactly at K is the value we want in production, and it has to be accepted.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aCapEqualToTheHighestThresholdIsAccepted() {
    final PqAnchorConfig cfg =
        armed(Map.of(100L, 0, 265L, 3), OptionalInt.empty()).withMaxSealsCarried(OptionalInt.of(3));
    assertThat(cfg.maxSealsCarried()).hasValue(3);
    assertThat(cfg.minSealsAt(265L)).isEqualTo(3);
    assertThat(cfg.anchorBlock()).isEqualTo(100L);
    assertThat(cfg.chainId()).isEqualTo(2800L);
  }

  @Test
  void aCapAboveTheHighestThresholdIsAccepted() {
    final PqAnchorConfig cfg =
        armed(Map.of(100L, 3), OptionalInt.empty()).withMaxSealsCarried(OptionalInt.of(7));
    assertThat(cfg.maxSealsCarried()).hasValue(7);
  }

  // ---------------------------------------------------------------------------------------------
  // 5. Zero is not a cap, it is a stop. An empty certificate is a state only the SCHEDULE may ask
  //    for, through K=0, and only inside the warm-up window.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aCapOfZeroIsRefusedOutright() {
    assertThatThrownBy(
            () -> new PqAnchorConfig(2800L, 100L, Map.of(100L, 0), OptionalInt.empty(), false, OptionalInt.of(0)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(PqAnchorConfig.PROPERTY_MAX_SEALS)
        .hasMessageContaining("at least 1");
  }

  // ---------------------------------------------------------------------------------------------
  // 6. The emergency ceiling LOWERS K, so it also lowers the threshold the cost cap has to reach.
  //    The two cannot end up arguing with each other.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theEmergencyCeilingLowersWhatTheCostCapMustReach() {
    final Map<Long, Integer> schedule = Map.of(100L, 3, 200L, 5);
    assertThat(armed(schedule, OptionalInt.empty()).highestEffectiveMinSeals()).isEqualTo(5);
    // with the emergency ceiling at 2, the effective K never goes above 2
    final PqAnchorConfig braked = armed(schedule, OptionalInt.of(2));
    assertThat(braked.highestEffectiveMinSeals()).isEqualTo(2);
    // so a cost cap of 2 becomes legal, even though the schedule says 5
    assertThat(braked.withMaxSealsCarried(OptionalInt.of(2)).maxSealsCarried()).hasValue(2);
  }

  // ---------------------------------------------------------------------------------------------
  // 7. An empty schedule demands nothing, so any positive cap is legal.
  // ---------------------------------------------------------------------------------------------
  @Test
  void anEmptyScheduleDemandsNothing() {
    final PqAnchorConfig cfg = armed(Map.of(), OptionalInt.empty());
    assertThat(cfg.highestEffectiveMinSeals()).isZero();
    assertThat(cfg.withMaxSealsCarried(OptionalInt.of(1)).maxSealsCarried()).hasValue(1);
  }

  // ---------------------------------------------------------------------------------------------
  // 8. The rest of the configuration survives the copy. A method that drops a field on the way is
  //    how an emergency disarm would vanish in silence the moment the cap is set.
  // ---------------------------------------------------------------------------------------------
  @Test
  void everyOtherFieldSurvivesTheCopy() {
    final PqAnchorConfig cfg =
        new PqAnchorConfig(2800L, 100L, Map.of(100L, 3), OptionalInt.of(3), true)
            .withMaxSealsCarried(OptionalInt.of(3));
    assertThat(cfg.chainId()).isEqualTo(2800L);
    assertThat(cfg.anchorBlock()).isEqualTo(100L);
    assertThat(cfg.minSealsCeiling()).hasValue(3);
    assertThat(cfg.activeAt(100L)).isFalse(); // disarmed, and it stayed disarmed
    assertThat(cfg.maxSealsCarried()).hasValue(3);
  }
}
