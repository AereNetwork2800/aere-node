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
package org.hyperledger.besu.cli.options;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

/**
 * AERE OPTIUNI-URGENTA: the command line really reaches the controls.
 *
 * <p>These options exist for exactly one reason - that standing the post-quantum anchor down must be
 * a RESTART and never a rebuild - so the thing worth asserting is the hand-off: a flag typed on the
 * command line ends up in the same system property the control has always read, and it wins over a
 * property already set, so an operator who types the flag does not have to know what a wrapper
 * script did earlier.
 */
class AerePqEmergencyOptionsTest {

  private static final String[] PROPERTIES = {
    PqAnchorConfig.PROPERTY_DISABLE,
    PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING,
    FalconSealSupport.PROPERTY_REGISTRY_MISMATCH_ALLOW
  };

  @BeforeEach
  @AfterEach
  void clearProperties() {
    for (final String property : PROPERTIES) {
      System.clearProperty(property);
    }
  }

  private AerePqEmergencyOptions parse(final String... args) {
    final AerePqEmergencyOptions options = AerePqEmergencyOptions.create();
    new CommandLine(options).parseArgs(args);
    return options;
  }

  @Test
  void nothingOnTheCommandLineTouchesNothing() {
    parse().applyAndAnnounce();
    for (final String property : PROPERTIES) {
      assertThat(System.getProperty(property)).isNull();
    }
  }

  @Test
  void bareDisarmFlagArmsTheDisarm() {
    parse("--Xaere-pq-anchor-disarm").applyAndAnnounce();
    assertThat(System.getProperty(PqAnchorConfig.PROPERTY_DISABLE)).isEqualTo("true");
  }

  @Test
  void disarmCanBeSpelledOutAndCanBeSpelledFalse() {
    parse("--Xaere-pq-anchor-disarm=false").applyAndAnnounce();
    assertThat(System.getProperty(PqAnchorConfig.PROPERTY_DISABLE)).isEqualTo("false");
  }

  @Test
  void theCommandLineBeatsAPropertySetEarlier() {
    // The case this protects: a wrapper script or a unit file left the disarm on, and the operator
    // now wants it off. Typing the flag has to be enough.
    System.setProperty(PqAnchorConfig.PROPERTY_DISABLE, "true");
    parse("--Xaere-pq-anchor-disarm=false").applyAndAnnounce();
    assertThat(System.getProperty(PqAnchorConfig.PROPERTY_DISABLE)).isEqualTo("false");
  }

  @Test
  void ceilingReachesTheProperty() {
    parse("--Xaere-pq-anchor-min-seals-max=2").applyAndAnnounce();
    assertThat(System.getProperty(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING)).isEqualTo("2");
  }

  @Test
  void aCeilingOfZeroIsAReadableValueAndNotAnAbsentOne() {
    parse("--Xaere-pq-anchor-min-seals-max=0").applyAndAnnounce();
    assertThat(System.getProperty(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING)).isEqualTo("0");
  }

  @Test
  void aNegativeCeilingRefusesToStartRatherThanBeingIgnored() {
    assertThatThrownBy(() -> parse("--Xaere-pq-anchor-min-seals-max=-1").applyAndAnnounce())
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("must not be negative");
    assertThat(System.getProperty(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING)).isNull();
  }

  @Test
  void registryBypassReachesTheProperty() {
    parse("--Xaere-pq-registry-mismatch-allow").applyAndAnnounce();
    assertThat(System.getProperty(FalconSealSupport.PROPERTY_REGISTRY_MISMATCH_ALLOW))
        .isEqualTo("true");
  }

  @Test
  void allThreeCanBeGivenTogether() {
    parse(
            "--Xaere-pq-anchor-disarm",
            "--Xaere-pq-anchor-min-seals-max=0",
            "--Xaere-pq-registry-mismatch-allow")
        .applyAndAnnounce();
    assertThat(System.getProperty(PqAnchorConfig.PROPERTY_DISABLE)).isEqualTo("true");
    assertThat(System.getProperty(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING)).isEqualTo("0");
    assertThat(System.getProperty(FalconSealSupport.PROPERTY_REGISTRY_MISMATCH_ALLOW))
        .isEqualTo("true");
  }

  @Test
  void whatTheCommandLineWritesIsWhatPqAnchorConfigThenReads() {
    // The hand-off end to end, through the real reader rather than a re-implementation of it.
    parse("--Xaere-pq-anchor-disarm", "--Xaere-pq-anchor-min-seals-max=1").applyAndAnnounce();
    final PqAnchorConfig read = PqAnchorConfig.fromSystemConfiguration();
    assertThat(read.disabled()).isTrue();
    assertThat(read.minSealsCeiling()).hasValue(1);
  }
}
