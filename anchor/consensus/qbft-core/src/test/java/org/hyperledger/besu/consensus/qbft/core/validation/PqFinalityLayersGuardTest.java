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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * AIP-22 stage 4: H_fin is refused over a seal layer that is not verified from H_fin (AERE-PQC-FIN-02),
 * named layer by layer; H_fin unset is inert. The last probe goes through the production path (the
 * four properties the layers really read). The runner's negative control plants "never refuse" at run
 * time and these probes turn red.
 */
public class PqFinalityLayersGuardTest {

  private static final long H_FIN = 5_000L;
  private static final String[] PROPS = {
    PqProposalEnforcement.PROPERTY_FORK_BLOCK,
    PqPrepareEnforcement.PROPERTY_FORK_BLOCK,
    PqCommitEnforcement.PROPERTY_FORK_BLOCK,
    PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK
  };

  @AfterEach
  public void clear() {
    for (final String p : PROPS) {
      System.clearProperty(p);
    }
  }

  private static PqFinalityLayersGuard.Layer armedFrom(final String property, final long from) {
    return new PqFinalityLayersGuard.Layer(property, h -> h >= from);
  }

  private static List<PqFinalityLayersGuard.Layer> allArmedFrom(final long from) {
    return List.of(
        armedFrom(PROPS[0], from), armedFrom(PROPS[1], from), armedFrom(PROPS[2], from),
        armedFrom(PROPS[3], from));
  }

  @Test
  public void everyLayerArmedAtOrBelowHfinPassesAndHfinUnsetIsInert() {
    assertThat(PqFinalityLayersGuard.refusal(H_FIN, allArmedFrom(H_FIN))).isEmpty();
    assertThat(PqFinalityLayersGuard.refusal(H_FIN, allArmedFrom(100))).isEmpty();
    final List<PqFinalityLayersGuard.Layer> none =
        List.of(
            new PqFinalityLayersGuard.Layer(PROPS[0], null),
            new PqFinalityLayersGuard.Layer(PROPS[1], null),
            new PqFinalityLayersGuard.Layer(PROPS[2], null),
            new PqFinalityLayersGuard.Layer(PROPS[3], null));
    assertThat(PqFinalityLayersGuard.refusal(AerePqIdentity.NEVER, none)).isEmpty();
  }

  @Test
  public void aLayerUnsetOrArmedAboveHfinIsRefusedByName() {
    for (int i = 0; i < PROPS.length; i++) {
      final List<PqFinalityLayersGuard.Layer> unset = new java.util.ArrayList<>(allArmedFrom(100));
      unset.set(i, new PqFinalityLayersGuard.Layer(PROPS[i], null));
      final Optional<String> r = PqFinalityLayersGuard.refusal(H_FIN, unset);
      assertThat(r).as("layer %s unset", PROPS[i]).isPresent();
      assertThat(r.get()).startsWith("AERE-PQC-FIN-02").contains(PROPS[i] + " unset");

      final List<PqFinalityLayersGuard.Layer> late = new java.util.ArrayList<>(allArmedFrom(100));
      late.set(i, armedFrom(PROPS[i], H_FIN + 1));
      final Optional<String> r2 = PqFinalityLayersGuard.refusal(H_FIN, late);
      assertThat(r2).as("layer %s armed one block above H_fin", PROPS[i]).isPresent();
      assertThat(r2.get()).contains(PROPS[i] + " armed above " + H_FIN);
    }
  }

  @Test
  public void productionPathReadsTheFourPropertiesTheLayersRead() {
    for (final String p : PROPS) {
      System.setProperty(p, Long.toString(H_FIN - 10));
    }
    PqFinalityLayersGuard.verifyOrAbort(H_FIN);
    System.clearProperty(PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK);
    assertThatThrownBy(() -> PqFinalityLayersGuard.verifyOrAbort(H_FIN))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("AERE-PQC-FIN-02")
        .hasMessageContaining(PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK + " unset");
    // H_fin unset: inert whatever the layers
    PqFinalityLayersGuard.verifyOrAbort(AerePqIdentity.NEVER);
  }

  @Test
  public void aSealingNodeMustSealAllFourMessagesAtOrBelowHfin() {
    final long never = Long.MAX_VALUE;
    assertThat(PqFinalityLayersGuard.emissionRefusal(AerePqIdentity.NEVER, true, never, never, never, never))
        .as("unset H_fin asks nothing")
        .isEmpty();
    assertThat(PqFinalityLayersGuard.emissionRefusal(H_FIN, false, never, never, never, never))
        .as("a reader seals nothing and needs nothing")
        .isEmpty();
    assertThat(PqFinalityLayersGuard.emissionRefusal(H_FIN, true, 32, 200, 200, 200)).isEmpty();
    assertThat(PqFinalityLayersGuard.emissionRefusal(H_FIN, true, H_FIN, H_FIN, H_FIN, H_FIN)).isEmpty();
    assertThat(PqFinalityLayersGuard.emissionRefusal(H_FIN, true, 32, never, 200, 200))
        .hasValueSatisfying(
            r -> assertThat(r).startsWith("AERE-PQC-FIN-03").contains("aere.pq.proposalPq.attachBlock unset"));
    assertThat(PqFinalityLayersGuard.emissionRefusal(H_FIN, true, 32, 200, H_FIN + 1, 200))
        .hasValueSatisfying(r -> assertThat(r).contains("aere.pq.preparePq.attachBlock armed above H_fin"));
    assertThat(PqFinalityLayersGuard.emissionRefusal(H_FIN, true, 32, 200, 200, never))
        .hasValueSatisfying(r -> assertThat(r).contains("aere.pq.roundChangePq.attachBlock unset"));
    assertThat(PqFinalityLayersGuard.emissionRefusal(H_FIN, true, H_FIN + 5, 200, 200, 200))
        .hasValueSatisfying(r -> assertThat(r).contains("aere.falcon.attachBlock armed above H_fin"));
    assertThatThrownBy(() -> PqFinalityLayersGuard.verifyEmissionOrAbort(H_FIN, true, 32, never, 200, 200))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("AERE-PQC-FIN-03");
  }
}
