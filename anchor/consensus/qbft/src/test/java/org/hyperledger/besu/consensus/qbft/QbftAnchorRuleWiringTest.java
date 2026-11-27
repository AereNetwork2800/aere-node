/*
 * AERE D-148, 2026-08-07. The WIRING of the anchor rules into the validation chain.
 *
 * WHY THIS EXISTS, and it is the very gap our working notes name as the most expensive one: "a gate that
 * has never failed cannot be believed".
 *
 * The three rules are registered in QbftBlockHeaderValidationRulesetFactory. The rules themselves
 * have good and plentiful tests: 18 in PqAnchorDigestRuleTest, 25 in PqAnchorSealsRuleTest. But ALL
 * of them build the validator themselves, with
 * `new BlockHeaderValidator.Builder().addRule(rule).build()`, that is, a validator holding a SINGLE
 * rule, hand-made inside the test. Measured on 2026-08-07: ZERO tests in the whole qbft tree went
 * through the factory.
 *
 * THE CONSEQUENCE, concretely: delete the line that adds PqAnchorSealsRule and all 43 tests stay
 * GREEN. The rule keeps working perfectly in isolation and is never called on a real header again.
 * Without this class the wiring is an assertion, not a measurement, and the only thing holding
 * it up was a run log from a day ago. Yesterday's log does not guard tomorrow's code.
 *
 * HOW IT MEASURES. It builds the validator THROUGH THE FACTORY and reads the rules out of the
 * object that was built, by reflection over its fields, without assuming their names. Reflection
 * is a technique already used in this module (see PqInertBinaryTest and the reason given there),
 * and it fits here because the question really is "what ended up inside", not "what the rule does".
 *
 * THE NEGATIVE CONTROL, and it lives in this same class: with an UNARMED configuration the same
 * three rules must still be there. They switch themselves off ON HEIGHT, not by being absent from
 * the chain. If somebody "optimised" the factory into not adding them when the anchor is not
 * configured, a node would start without them and would then reach the activation height with
 * nothing to apply.
 */
package org.hyperledger.besu.consensus.qbft;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Field;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.junit.jupiter.api.Test;

class QbftAnchorRuleWiringTest {

  private static final long H = 13_793_219L;

  /** The simple names of the classes the factory MUST put into the validator. */
  private static final List<String> ANCHOR_RULES =
      List.of("PqAnchorDigestRule", "PqAnchorDigestAttachedRule", "PqAnchorSealsRule");

  private static PqAnchorConfig armed() {
    return new PqAnchorConfig(2800L, H, Map.of(H, 3), OptionalInt.empty(), false);
  }

  /**
   * The simple names of every rule the built validator carries, whatever the fields holding them
   * happen to be called. The object is read; its shape is not assumed.
   */
  private static List<String> rulesInside(final Object validator) throws Exception {
    final List<String> found = new ArrayList<>();
    for (Class<?> c = validator.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
      for (final Field f : c.getDeclaredFields()) {
        f.setAccessible(true);
        final Object value = f.get(validator);
        if (value instanceof Collection<?> collection) {
          for (final Object element : collection) {
            collectNames(element, found);
          }
        }
      }
    }
    return found;
  }

  /**
   * The name of the element AND of the objects it holds in its own fields, one level down.
   *
   * <p>MEASURED 2026-08-07, and the first form of this test failed exactly here: {@code
   * BlockHeaderValidator} does not hold the rules directly, it WRAPS them, and its collection holds
   * nothing but objects whose simple name is {@code "Rule"}. A test that had stopped at the first
   * level would have reported fifteen {@code "Rule"} and nothing else, meaning it would have been
   * green on anything and red on anything, whichever way it happened to fall. We go down one level,
   * and only one: what this test looks for is the rule the factory put in, not the whole object
   * graph.
   */
  private static void collectNames(final Object element, final List<String> into) throws Exception {
    if (element == null) {
      return;
    }
    into.add(element.getClass().getSimpleName());
    for (final Field f : element.getClass().getDeclaredFields()) {
      f.setAccessible(true);
      final Object inner = f.get(element);
      if (inner == null || f.getType().isPrimitive()) {
        continue;
      }
      final String name = inner.getClass().getSimpleName();
      into.add(name);
      // THE THIRD LEVEL, and only for lambdas. Measured 2026-08-07, the second form of this test:
      // the ATTACHED rules show up directly (PqAnchorSealsRule, PqAnchorDigestAttachedRule), but
      // the DETACHED ones do not show up at all: the builder wraps them in an adapter lambda, and
      // all that could be seen was "BlockHeaderValidator$Builder$$Lambda/0x...". So
      // PqAnchorDigestRule, the anchor's only detached rule, was invisible, and a test happy with
      // what it could see would have declared missing a rule that was right there.
      //
      // We descend ONLY into the lambda, and not into every object, so that the test does not turn
      // into a walk through the whole graph, where it would find anything and could no longer tell
      // anything apart.
      if (name.contains("Lambda")) {
        for (final Field captured : inner.getClass().getDeclaredFields()) {
          captured.setAccessible(true);
          final Object deep = captured.get(inner);
          if (deep != null) {
            into.add(deep.getClass().getSimpleName());
          }
        }
      }
    }
  }

  private static Object buildViaFactory(final PqAnchorConfig cfg) {
    return QbftBlockHeaderValidationRulesetFactory.blockHeaderValidator(
            Duration.ofSeconds(1), false, Optional.empty(), cfg)
        .build();
  }

  // ---------------------------------------------------------------------------------------------
  // 1. The three rules are REALLY inside the validator the factory produces.
  //    This is the assertion that turns red if somebody deletes a line from the factory.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theFactoryPutsAllThreeAnchorRulesIntoTheValidatorItBuilds() throws Exception {
    final List<String> inside = rulesInside(buildViaFactory(armed()));

    assertThat(inside)
        .describedAs(
            "the rules found inside the validator the factory built; if one is missing, somebody "
                + "removed an addRule and no other test in the tree would have noticed")
        .containsAll(ANCHOR_RULES);
  }

  // ---------------------------------------------------------------------------------------------
  // 2. THE NEGATIVE CONTROL OF THIS TEST ITSELF. If the reflective reader returned an empty list
  //    for any reason at all, point 1 would have passed on anything at all. So we also demand that
  //    the validator carry upstream rules, which have nothing to do with the anchor.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theReaderActuallySeesSomethingAndNotAnEmptyList() throws Exception {
    final List<String> inside = rulesInside(buildViaFactory(armed()));

    assertThat(inside)
        .describedAs("the reflective reader does see rules, otherwise the test above is empty")
        .isNotEmpty();
    assertThat(inside.size())
        .describedAs("a QBFT validator carries far more than the three anchor rules")
        .isGreaterThan(ANCHOR_RULES.size());
  }

  // ---------------------------------------------------------------------------------------------
  // 3. UNARMED, the rules are STILL there. They switch off on height, not by being absent from the
  //    chain. A node that started without them would reach the activation height with nothing to
  //    apply, and the difference would not show until that very day.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theRulesArePresentEvenWhenTheAnchorIsNotConfigured() throws Exception {
    final List<String> inside = rulesInside(buildViaFactory(PqAnchorConfig.never(2800L)));

    assertThat(inside)
        .describedAs(
            "the rules switch off on HEIGHT, not by absence; an unarmed node must carry them "
                + "anyway, so that it has them at the activation height")
        .containsAll(ANCHOR_RULES);
  }

  // ---------------------------------------------------------------------------------------------
  // 4. And the three-argument overload, the upstream one production code calls, ends at the same
  //    result. Without this we would have measured only the path the test itself uses.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theUpstreamThreeArgumentOverloadWiresTheAnchorRulesToo() throws Exception {
    final Object validator =
        QbftBlockHeaderValidationRulesetFactory.blockHeaderValidator(
                Duration.ofSeconds(1), false, Optional.empty())
            .build();

    assertThat(rulesInside(validator))
        .describedAs(
            "the 3-argument overload is the one production calls; if it bypasses the anchor, "
                + "nothing else matters")
        .containsAll(ANCHOR_RULES);
  }

  // ---------------------------------------------------------------------------------------------
  // 5. AERE D-AMONTE-02: the base-fee import rule is REALLY in the ruleset the factory builds.
  //    It is DETACHED, so without the third, lambda-only level of the reader above it would be
  //    invisible, exactly as PqAnchorDigestRule was on 2026-08-07. Disarmed-by-default: presence
  //    in the ruleset is precisely what must survive, because the rule switches on by HEIGHT.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theFactoryWiresTheBaseFeeImportRule() throws Exception {
    final List<String> inside =
        rulesInside(
            QbftBlockHeaderValidationRulesetFactory.blockHeaderValidator(
                    Duration.ofSeconds(1),
                    false,
                    Optional.of(
                        org.hyperledger.besu.ethereum.mainnet.feemarket.FeeMarket.london(0)),
                    armed())
                .build());

    assertThat(inside)
        .describedAs(
            "the base-fee import rule the QBFT factory upstream forgot; if it is missing, somebody "
                + "removed the addRule and the one-wei empty-block divergence is back")
        .contains("AereBaseFeeImportRule");
    // positive control of the method ON THE SAME CLASS of rule: another detached upstream rule
    // must be visible through the same lambda peek, otherwise the assertion above proves nothing
    assertThat(inside).contains("AncestryValidationRule");
  }

  // ---------------------------------------------------------------------------------------------
  // 6. AERE D-AMONTE-02: arming the property while the chain has NO fee market refuses at
  //    FACTORY time (node startup), through the real production path, never silently.
  // ---------------------------------------------------------------------------------------------
  @Test
  void armingTheBaseFeeRuleWithoutAFeeMarketRefusesAtFactoryTime() {
    try {
      System.setProperty(
          org.hyperledger.besu.consensus.qbft.headervalidationrules.AereBaseFeeImportRule
              .PROPERTY_FORK_BLOCK,
          "100");
      org.assertj.core.api.Assertions.assertThatThrownBy(
              () ->
                  QbftBlockHeaderValidationRulesetFactory.blockHeaderValidator(
                      Duration.ofSeconds(1), false, Optional.empty(), armed()))
          .isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("AERE-BASEFEE-VALIDATE-CONF-02");
    } finally {
      System.clearProperty(
          org.hyperledger.besu.consensus.qbft.headervalidationrules.AereBaseFeeImportRule
              .PROPERTY_FORK_BLOCK);
    }
  }
}
