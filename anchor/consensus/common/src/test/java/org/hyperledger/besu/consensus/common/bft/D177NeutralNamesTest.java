/*
 * Copyright contributors to the AERE Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file
 * except in compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the
 * License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
 * either express or implied. See the License for the specific language governing permissions
 * and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * D-177: the operator-facing switches must not name an algorithm. Every legacy {@code
 * aere.falcon.*} property has an algorithm-neutral twin {@code aere.pq.sig.*}, read FIRST, with
 * the legacy spelling kept as a working fallback, and a loud refusal when the two spellings
 * disagree - the 2026-08-09 lost-fork incident is exactly what a silent preference would invite.
 *
 * <p>These tests exercise the single choke point every configured value passes through
 * ({@link FalconSealSupport#resolve}), so the four behaviours are proven once for all sixteen
 * switches instead of sixteen times over.
 */
class D177NeutralNamesTest {

  private static final String LEGACY = "aere.falcon.validatorCount";
  private static final String NEUTRAL = "aere.pq.sig.validatorCount";
  private static final String ENV = "AERE_FALCON_VALIDATOR_COUNT";

  @AfterEach
  void clear() {
    System.clearProperty(LEGACY);
    System.clearProperty(NEUTRAL);
  }

  @Test
  void neutralNameAloneIsRead() {
    System.setProperty(NEUTRAL, "9");
    assertThat(FalconSealSupport.resolve(LEGACY, ENV)).isEqualTo("9");
  }

  @Test
  void legacyNameAloneStillWorks() {
    System.setProperty(LEGACY, "7");
    assertThat(FalconSealSupport.resolve(LEGACY, ENV)).isEqualTo("7");
  }

  @Test
  void bothNamesSameValueIsAMigrationWindow() {
    System.setProperty(NEUTRAL, "9");
    System.setProperty(LEGACY, "9");
    assertThat(FalconSealSupport.resolve(LEGACY, ENV)).isEqualTo("9");
  }

  @Test
  void bothNamesDifferentValuesRefuseLoudly() {
    System.setProperty(NEUTRAL, "9");
    System.setProperty(LEGACY, "7");
    assertThatThrownBy(() -> FalconSealSupport.resolve(LEGACY, ENV))
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-DUAL-NAME-01")
        .hasMessageContaining(NEUTRAL)
        .hasMessageContaining(LEGACY);
  }

  @Test
  void neutralNameWinsWhenBothAreSemanticallyEqual() {
    // same text with different whitespace: trim makes them equal, and the neutral value is the
    // one returned, so new fleets can write only the neutral name with no surprise
    System.setProperty(NEUTRAL, " 9 ");
    System.setProperty(LEGACY, "9");
    assertThat(FalconSealSupport.resolve(LEGACY, ENV)).isEqualTo(" 9 ");
  }

  @Test
  void nonFalconPropertiesAreLeftUntouched() {
    // a property that does not start with aere.falcon. gets no twin: resolve stays exactly the
    // reader it was before for it
    System.setProperty("aere.pq.anchorBlock", "13014000");
    try {
      assertThat(FalconSealSupport.resolve("aere.pq.anchorBlock", "AERE_PQ_ANCHOR_BLOCK"))
          .isEqualTo("13014000");
    } finally {
      System.clearProperty("aere.pq.anchorBlock");
    }
  }
}
