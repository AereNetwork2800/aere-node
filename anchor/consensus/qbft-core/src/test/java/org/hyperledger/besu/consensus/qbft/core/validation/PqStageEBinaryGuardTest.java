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
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * AERE AIP-22 stage E (b), AERE-PQC-E-06 (written 2026-11-08, review of E07, finding MEDIU 1): H_e set on a binary that does
 * not declare every Besu package of stage E is refused ({@link PqFinalityLayersGuard#stageEBinaryRefusal}); the rehearsal
 * waiver starts on a rehearsal chain and is refused on 2800, on 28001 and on an unknown chain; H_e unset is inert. The
 * startup path itself (the builder, the fleet of today from the repository) is AereStageEBinaryStartupTest.
 */
public class PqStageEBinaryGuardTest {

  private static final long H_E = 25_200_000L;
  private static final long REHEARSAL = 28099L;

  /**
   * The code that backs each declared package (class names, or "Class#method"): a package declares itself in {@link
   * AerePqEcdsaFree#PACKAGES_IN_THIS_BINARY} only with its code in this binary. A package that adds its marker adds its line
   * here; a declared package without a line here fails this probe.
   */
  private static final Map<String, List<String>> EVIDENCE =
      Map.of(
          "E01", List.of("org.hyperledger.besu.consensus.common.bft.AerePqIdentity#isLocal"),
          "E04",
              List.of(
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.AereFutureMessageBuffer",
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.AereEnvelopeClass"),
          "E06", List.of("org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree#withholdUnsealed"),
          "E07",
              List.of(
                  "org.hyperledger.besu.consensus.common.bft.AereWireSeal",
                  "org.hyperledger.besu.consensus.qbft.core.messagewrappers.AereStageEMessages"),
          // 2026-11-09, E09: the emitter of 10.7 (the two steps, WIRE-1 signed once, the re-nesting in one place)
          "E09",
              List.of(
                  "org.hyperledger.besu.consensus.common.bft.AereWireSeal#emit",
                  "org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory#emitCommit",
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.QbftRound#aereSendCommitFromHe",
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.RoundChangeArtifacts#aereRenest"),
          // 2026-11-11, E11: the order of the checks of 10.8 (steps 1-5 before any verification), the memo of positive verdicts,
          // the relay gate per author and claim, the record of admitted messages per author, the held messages kept decoded
          "E11",
              List.of(
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.QbftController#aereDecodeFromHe",
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.AereVerificationMemo#verify",
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.AereRelayGate#ask",
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.AereAdmittedRecord#record",
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.AereFutureMessageBuffer#retrieveHeldForHeight",
                  "org.hyperledger.besu.consensus.qbft.core.messagewrappers.AereStageEMessages#nestedRelations"),
          // 2026-11-17, E14: the end height of stage E (draft 10.2 "Ending stage E") and its startup guard E-07
          "E14",
              List.of(
                  "org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree#endRefusal",
                  "org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree#installEnd",
                  "org.hyperledger.besu.consensus.common.bft.AerePqIdentity#linkedEcdsaOf"),
          // 2026-11-23, E13: the per-peer bound of 10.8 (frames counted before any lookup, the copies of an admitted message, the
          // author's budget) and the controller charging each refusal of the gate to its class
          "E13",
              List.of(
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.AerePeerBound#arrive",
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.AerePeerBound#copy",
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.AerePeerBound#authorExhausted",
                  "org.hyperledger.besu.consensus.qbft.core.statemachine.QbftController#aereCharge"));

  /** The declared set of the binaries before E13 (delivery -2m and earlier): the refusal paths are measured on it. */
  private static final Set<String> WITHOUT_E13 = without("E13");

  private static Set<String> without(final String p) {
    final Set<String> s = new HashSet<>(AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY);
    s.remove(p);
    return Set.copyOf(s);
  }

  @Test
  public void withHeUnsetTheGuardIsInertWhateverTheWaiver() {
    for (final long chain : new long[] {PqFinalityLayersGuard.MAINNET_CHAIN_ID, 28001L, REHEARSAL, 0L}) {
      for (final String waiver : new String[] {null, "true", "false"}) {
        assertThat(
                PqFinalityLayersGuard.stageEBinaryRefusal(
                    AerePqIdentity.NEVER, chain, waiver, AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY))
            .as("chain %s, waiver %s", chain, waiver)
            .isEmpty();
      }
    }
  }

  @Test
  public void thisBinaryWithHeSetStartsOnEveryChain() {
    // 2026-11-23 (E13): every Besu package of stage E is declared, so H_e set is not refused on any chain, waiver or not
    for (final long chain : new long[] {PqFinalityLayersGuard.MAINNET_CHAIN_ID, 28001L, REHEARSAL}) {
      for (final String waiver : new String[] {null, "true", "false"}) {
        assertThat(
                PqFinalityLayersGuard.stageEBinaryRefusal(H_E, chain, waiver, AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY))
            .as("chain %s, waiver %s", chain, waiver)
            .isEmpty();
      }
    }
  }

  @Test
  public void aBinaryWithoutE13WithHeSetIsRefusedNamingTheMissingPackage() {
    assertThat(WITHOUT_E13).doesNotContain("E13").hasSize(AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY.size() - 1);
    for (final long chain : new long[] {PqFinalityLayersGuard.MAINNET_CHAIN_ID, 28001L, REHEARSAL}) {
      final Optional<String> r = PqFinalityLayersGuard.stageEBinaryRefusal(H_E, chain, null, WITHOUT_E13);
      assertThat(r).as("chain %s", chain).isPresent();
      assertThat(r.get())
          .startsWith(PqFinalityLayersGuard.CODE_E06)
          .contains("aere.pq.ecdsaFreeBlock=" + H_E)
          .contains("missing E13 (")
          .contains("declared: E01, E04, E06, E07, E09")
          .contains("the chain would stop at H_e");
    }
  }

  @Test
  public void theRehearsalWaiverStartsOnARehearsalChainAndIsRefusedOnThePublicOnes() {
    // measured on the declared set of the binaries before E13 (with every package declared no waiver is ever needed)
    assertThat(PqFinalityLayersGuard.stageEBinaryRefusal(H_E, REHEARSAL, "true", WITHOUT_E13))
        .as("28099 with the waiver")
        .isEmpty();
    assertThat(PqFinalityLayersGuard.stageEBinaryRefusal(H_E, 28098L, " TRUE ", WITHOUT_E13)).isEmpty();
    for (final long chain : new long[] {PqFinalityLayersGuard.MAINNET_CHAIN_ID, 28001L, 0L, -1L}) {
      final Optional<String> r = PqFinalityLayersGuard.stageEBinaryRefusal(H_E, chain, "true", WITHOUT_E13);
      assertThat(r).as("the waiver on chain %s", chain).isPresent();
      assertThat(r.get())
          .startsWith(PqFinalityLayersGuard.CODE_E06)
          .contains(AerePqEcdsaFree.PROPERTY_REHEARSAL_PARTIAL + "=true is set on chain " + chain + ", where it is refused")
          .contains("missing E13 (");
    }
    // a waiver that is not "true" is no waiver (a typo refuses, never passes)
    for (final String notTrue : new String[] {"false", "ture", "", "1", "yes"}) {
      assertThat(PqFinalityLayersGuard.stageEBinaryRefusal(H_E, REHEARSAL, notTrue, WITHOUT_E13))
          .as("waiver '%s' on 28099", notTrue)
          .hasValueSatisfying(v -> assertThat(v).contains("missing E13 (").doesNotContain("where it is refused"));
    }
  }

  @Test
  public void aBinaryThatDeclaresEveryPackageStartsWithHeOnEveryChain() {
    final Set<String> all = new HashSet<>(AerePqEcdsaFree.STAGE_E_BESU_PACKAGES);
    for (final long chain : new long[] {PqFinalityLayersGuard.MAINNET_CHAIN_ID, 28001L, REHEARSAL}) {
      assertThat(PqFinalityLayersGuard.stageEBinaryRefusal(H_E, chain, null, all)).as("chain %s", chain).isEmpty();
    }
    // one package missing is enough to refuse, whichever it is
    for (final String p : AerePqEcdsaFree.STAGE_E_BESU_PACKAGES) {
      final Set<String> less = new HashSet<>(all);
      less.remove(p);
      assertThat(PqFinalityLayersGuard.stageEBinaryRefusal(H_E, PqFinalityLayersGuard.MAINNET_CHAIN_ID, null, less))
          .as("without %s", p)
          .hasValueSatisfying(v -> assertThat(v).contains("missing " + p + " ("));
    }
  }

  @Test
  public void everyDeclaredPackageIsAPackageOfThePlanAndHasItsCodeInThisBinary() throws Exception {
    assertThat(AerePqEcdsaFree.STAGE_E_BESU_PACKAGES)
        .as("the plan's Besu packages before E15, in its order (section 4, 'Ordinea dependentelor')")
        .containsExactly("E01", "E04", "E06", "E07", "E09", "E11", "E13", "E14");
    assertThat(AerePqEcdsaFree.STAGE_E_BESU_PACKAGES).containsAll(AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY);
    assertThat(AerePqEcdsaFree.missingPackages(AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY))
        // 2026-11-23 (E13, delivery -2n): the per-peer bound is in this binary, so every Besu package of stage E is declared
        // (until 2026-11-17 the missing list was exactly E13)
        .as("this binary (E13, 2026-11-23): every Besu package of stage E")
        .isEmpty();
    for (final String p : AerePqEcdsaFree.PACKAGES_IN_THIS_BINARY) {
      assertThat(EVIDENCE).as("the declared package %s names its code in this probe", p).containsKey(p);
      for (final String e : EVIDENCE.get(p)) {
        final int hash = e.indexOf('#');
        final Class<?> c = Class.forName(hash < 0 ? e : e.substring(0, hash), false, getClass().getClassLoader());
        if (hash >= 0) {
          assertThat(Arrays.stream(c.getDeclaredMethods()).map(Method::getName))
              .as("%s: %s", p, e)
              .contains(e.substring(hash + 1));
        }
      }
    }
  }
}
