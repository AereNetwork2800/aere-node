/*
 * Copyright contributors to Besu / Aere Network.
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

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import java.util.stream.Collectors;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * REGISTRY BINDING AT ARM TIME, THE LINE THAT WAS MISSING. {@code
 * PqRegistryHash.requireBindingsOrThrow} was delivered with its own tests, and nothing called it.
 * Its own javadoc said so: "NOT WIRED YET ... the call belongs beside AERE-PQC-REG-ARM-01 in
 * FalconSealSupport". This class measures the wire.
 *
 * <p>WHAT THE WIRE BUYS, stated as the thing that is actually true. Before it, an ARMED node loaded
 * a v1 registry without a word, and the registry decides who a Falcon seal is credited to. Measured
 * on the real verification path on the same day: two rows with their public keys swapped - four
 * distinct keys, four distinct addresses, so no uniqueness check would see anything - produced an
 * ACCEPTED header; and the same key filed at two indices satisfied a threshold of two with one
 * private key, which makes the threshold itself fiction.
 *
 * <p>WHY THE POSITIVE CONTROLS ARE THE EXPENSIVE HALF. A gate that refuses everything is not a gate,
 * it is an outage wearing a security message. The tests that cost the most to get right here are the
 * ones where the node STARTS: over a correct v2 registry, and over the very same v1 file when
 * nothing is armed.
 *
 * <p>WHY THE ANCHOR CASE IS TESTED SEPARATELY FROM THE FORK-BLOCK CASE. They are different triggers
 * and only one of them was previously guarded at all. {@code armingReadinessDiagnostic()} returns
 * immediately when {@code aere.falcon.forkBlock} is unset, so AERE-PQC-REG-ARM-01 has never fired on
 * a node armed through the certificate anchor. This guard fires on both, and {@link
 * #armedThroughTheANCHORAloneTheNodeAlsoREFUSES} is the half that has no predecessor.
 *
 * <p>WHAT IS NOT MEASURED HERE, written rather than implied: nothing is deployed, no node is
 * started, the fleet of seven is not touched, and every Falcon and ECDSA key below is a PROBE key
 * generated in this JVM. Whether the refusal behaves the same on the seven real boxes at a
 * coordinated restart is NOT MEASURED.
 */
public class PqArmingGateTest {

  /** The height at which this fixture arms Falcon blocking. */
  private static final long FORK = 7_000L;

  /** Attachment must lead the fork block; the same shape PqForkArmingTest uses. */
  private static final long ATTACH = 6_000L;

  /** The chain id the registry is bound to. Not 2800: nothing here may look like the live fleet. */
  private static final long CHAIN_ID = 220_878L;

  /** The height the binding proofs are signed for. */
  private static final long BIND_HEIGHT = FORK;

  private static final int N = 4;

  /** Every property this class is allowed to touch. Cleared before AND after every test. */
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

  @TempDir private Path tmp;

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

  // -------------------------------------------------------------------------------------------
  // 1. THE FINDING, on each of the two arming triggers.
  // -------------------------------------------------------------------------------------------

  /** An armed node over a registry with no binding proofs must refuse to start. */
  @Test
  public void armedOverAV1RegistryTheNodeREFUSESToStart() throws Exception {
    armWithForkBlock(writeRegistry("registry-v1.properties", false, false));

    assertThatThrownBy(FalconSealSupport::instance)
        .describedAs(
            "a v1 registry decides attribution by whoever wrote the file; arming over it is "
                + "permanent, because the anchor contract is immutable once written")
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-ARM-02");
  }

  /**
   * The same refusal when the node is armed through the CERTIFICATE ANCHOR and {@code
   * aere.falcon.forkBlock} is not set at all.
   *
   * <p>This is the case with no predecessor. AERE-PQC-REG-ARM-01 is raised by {@code
   * armingReadinessDiagnostic()}, whose first statement is to return when the fork block is unset,
   * so an anchor-armed node has never been asked ANY question about its registry's shape at startup.
   */
  @Test
  public void armedThroughTheANCHORAloneTheNodeAlsoREFUSES() throws Exception {
    final Path v1 = writeRegistry("registry-v1.properties", false, false);
    System.setProperty("aere.falcon.registry", v1.toAbsolutePath().toString());
    armWithAnchorOnly();

    assertThat(System.getProperty("aere.falcon.forkBlock"))
        .describedAs("this test is only worth something while the fork block is genuinely unset")
        .isNull();
    assertThatThrownBy(FalconSealSupport::instance)
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-ARM-02");
  }

  // -------------------------------------------------------------------------------------------
  // 2. THE POSITIVE CONTROLS. Without these the refusals above could be a load bug.
  // -------------------------------------------------------------------------------------------

  /**
   * The same node, the same arming, over a registry whose every row carries a Falcon possession
   * proof and an ECDSA claim signed by that row's own validator key, STARTS - and loads.
   */
  @Test
  public void armedOverAV2RegistryTheNodeSTARTS() throws Exception {
    armWithForkBlock(writeRegistry("registry-v2.properties", true, true));

    assertThatCode(FalconSealSupport::instance)
        .describedAs(
            "POSITIVE CONTROL: the gate can be green. A refusal that no correct input can pass is "
                + "an outage wearing a security message")
        .doesNotThrowAnyException();
    assertThat(FalconSealSupport.instance().registrySize())
        .describedAs("and it must really have loaded the file, not merely declined to throw")
        .isEqualTo(N);
  }

  /** The same, armed through the anchor alone. */
  @Test
  public void armedThroughTheANCHORAloneOverAV2RegistryTheNodeSTARTS() throws Exception {
    final Path v2 = writeRegistry("registry-v2.properties", true, true);
    System.setProperty("aere.falcon.registry", v2.toAbsolutePath().toString());
    armWithAnchorOnly();

    assertThatCode(FalconSealSupport::instance).doesNotThrowAnyException();
    assertThat(FalconSealSupport.instance().registrySize()).isEqualTo(N);
  }

  // -------------------------------------------------------------------------------------------
  // 3. THE BOUNDARY. A node that arms NOTHING must be untouched by any of this.
  // -------------------------------------------------------------------------------------------

  /**
   * THE GUARANTEE FOR CHAIN 2800 AS IT STANDS: a node with no {@code aere.pq.*} property and no
   * {@code aere.falcon.forkBlock} starts over the very same v1 file that is refused when armed.
   *
   * <p>The assertion that carries the weight is not the "starts" - it is the property sweep. A test
   * that only asserted "does not throw" would keep passing if a later edit made the guard read some
   * other property that happened to be set in this JVM. The sweep states the precondition as a
   * measurement: at the moment the constructor runs, NO system property beginning with {@code
   * aere.pq.} exists, and neither does the fork block.
   */
  @Test
  public void withNothingArmedTheGateIsInertOverTheSameV1Registry() throws Exception {
    final Path v1 = writeRegistry("registry-v1.properties", false, false);
    System.setProperty("aere.falcon.registry", v1.toAbsolutePath().toString());

    assertThat(systemPropertiesStartingWith("aere.pq."))
        .describedAs("the precondition of this test, measured rather than assumed")
        .isEmpty();
    assertThat(System.getProperty("aere.falcon.forkBlock")).isNull();

    assertThatCode(FalconSealSupport::instance)
        .describedAs(
            "the same file that is refused when armed is accepted when nothing is armed, so the "
                + "trigger is ARMING and not the file")
        .doesNotThrowAnyException();
    assertThat(FalconSealSupport.instance().registrySize())
        .describedAs("and an unarmed node's registry is loaded exactly as it was before this guard")
        .isEqualTo(N);
  }

  /**
   * The same boundary with NO registry configured either, which is a node holding nothing at all -
   * the shape of a fresh box joining the fleet before any key ceremony.
   */
  @Test
  public void aNodeWithNoFalconConfigurationAtAllStarts() {
    assertThat(systemPropertiesStartingWith("aere.pq.")).isEmpty();
    assertThat(System.getProperty("aere.falcon.registry")).isNull();

    assertThatCode(FalconSealSupport::instance).doesNotThrowAnyException();
  }

  /**
   * An ARMED node with no registry file at all is deliberately NOT this guard's business, and this
   * test is what stops that from being a silent decision.
   *
   * <p>This guard is about mis-ATTRIBUTION, which needs rows; an empty registry credits nobody. The
   * condition
   * is owned by AERE-PQC-CFG-UNSAFE-08 when the threshold is positive, and MEASURED here: with a
   * threshold of zero, which is the warm-up regime the fleet is meant to arm INTO, the node starts.
   * An earlier revision of this guard refused here, and the cost was exactly that - the intended
   * activation procedure became unstartable.
   */
  @Test
  public void armedWithNoRegistryAtAllAndAZeroThresholdTheNodeStarts() {
    System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(FORK));
    System.setProperty(PqAnchorConfig.PROPERTY_CHAIN_ID, Long.toString(CHAIN_ID));
    System.setProperty(PqAnchorConfig.PROPERTY_MIN_SEALS, FORK + ":0");
    System.setProperty("aere.falcon.validatorCount", Integer.toString(N));
    System.setProperty("aere.falcon.testnetAllowSmallFleet", "true");

    assertThatCode(FalconSealSupport::instance)
        .describedAs("K=0 over an empty registry is the warm-up regime, not a mis-attribution defect")
        .doesNotThrowAnyException();
  }

  // -------------------------------------------------------------------------------------------
  // 4. HALF A v2 REGISTRY IS NOT A v2 REGISTRY.
  // -------------------------------------------------------------------------------------------

  /**
   * A row that carries a Falcon possession proof and no ECDSA claim proves that SOMEBODY holds the
   * key, and says nothing about which validator asked for it - which is the whole of this guard.
   *
   * <p>MEASURED, and the assertion was CHANGED to match the measurement rather than the other way
   * round. The expectation written first was AERE-PQC-REG-ARM-02. What actually happens is a refusal
   * one step EARLIER, at load, with AERE-PQC-REG-LOAD-21, because the loader counts proofs against
   * claims and refuses a half-bound file before the arming gate ever sees it. That is the stronger
   * of the two refusals - it holds whether or not the node is armed - so this is asserted on the
   * code that actually fires.
   */
  @Test
  public void possessionWithoutAClaimIsRefusedEarlierStillAtLoad() throws Exception {
    armWithForkBlock(writeRegistry("registry-possession-only.properties", true, false));

    assertThatThrownBy(FalconSealSupport::instance)
        .describedAs(
            "the attacker is the key holder, so a genuine possession proof over a lying row is "
                + "genuinely produceable; only the validator's own signature closes it")
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-LOAD-21");
  }

  // -------------------------------------------------------------------------------------------
  // Helpers.
  // -------------------------------------------------------------------------------------------

  /** Arm through {@code aere.falcon.forkBlock}, the trigger AERE-PQC-REG-ARM-01 also watches. */
  private void armWithForkBlock(final Path registry) {
    System.setProperty("aere.falcon.registry", registry.toAbsolutePath().toString());
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.validatorCount", Integer.toString(N));
    // N=4 is below the blocking minimum; this fixture is an isolated network and says so with the
    // switch the codebase already uses for exactly that, rather than by pretending to be seven.
    System.setProperty("aere.falcon.testnetAllowSmallFleet", "true");
  }

  /**
   * Arm through the CERTIFICATE ANCHOR only, leaving {@code aere.falcon.forkBlock} unset. The
   * threshold is 2, which {@code worstCaseKeyedSigners(4, 4)} = 3 guarantees, so the
   * threshold-reachability guard next door stays silent and cannot be mistaken for this one.
   */
  private void armWithAnchorOnly() {
    System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(FORK));
    System.setProperty(PqAnchorConfig.PROPERTY_CHAIN_ID, Long.toString(CHAIN_ID));
    System.setProperty(PqAnchorConfig.PROPERTY_MIN_SEALS, FORK + ":0," + (FORK + 10L) + ":2");
    System.setProperty("aere.falcon.validatorCount", Integer.toString(N));
    System.setProperty("aere.falcon.testnetAllowSmallFleet", "true");
  }

  /**
   * Write a registry in the legacy properties form. {@code withPossession} and {@code withClaim} are
   * separate so that the half-bound case can be built, which is the one the loader must refuse.
   */
  private Path writeRegistry(
      final String name, final boolean withPossession, final boolean withClaim) throws Exception {
    final StringBuilder b = new StringBuilder();
    if (withPossession || withClaim) {
      b.append("formatVersion=").append(PqRegistryBinding.FORMAT_VERSION).append('\n');
      b.append("chainId=").append(CHAIN_ID).append('\n');
      b.append("bindHeight=").append(BIND_HEIGHT).append('\n');
    }
    b.append("count=").append(N).append('\n');
    for (int i = 0; i < N; i++) {
      b.append(i).append('=').append(unprefixed(PqV2Fixture.publicKey(i))).append('\n');
      b.append(i)
          .append(".addr=")
          .append(unprefixed(PqV2Fixture.address(i).getBytes().toArray()))
          .append('\n');
      if (withPossession) {
        b.append(i)
            .append(".pop=")
            .append(strip(PqV2Fixture.popHex(CHAIN_ID, BIND_HEIGHT, N, i)))
            .append('\n');
      }
      if (withClaim) {
        b.append(i)
            .append(".claim=")
            .append(strip(PqV2Fixture.claimHex(CHAIN_ID, BIND_HEIGHT, N, i)))
            .append('\n');
      }
    }
    final Path f = tmp.resolve(name);
    Files.writeString(f, b.toString(), StandardCharsets.UTF_8);
    return f;
  }

  private static String unprefixed(final byte[] b) {
    return Bytes.wrap(b).toUnprefixedHexString();
  }

  private static String strip(final String hex) {
    return hex.startsWith("0x") ? hex.substring(2) : hex;
  }

  /** Every system property name with the given prefix, so a precondition can be MEASURED. */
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

  /**
   * Force the anchor configuration to be re-read from system properties.
   *
   * <p>MEASURED 2026-08-06, and it is the reason this method exists rather than being assumed
   * unnecessary. {@code PqAnchorProducer.config()} memoises the first configuration it ever builds,
   * for the life of the JVM. That is CORRECT in production - a node is one JVM with one set of
   * properties, and a configuration that could change underneath the consensus path would be worse
   * than one that cannot. In a test JVM shared by every class in this module it means an anchor
   * armed by an earlier test is still armed here, and {@link
   * #withNothingArmedTheGateIsInertOverTheSameV1Registry} failed exactly that way before this call
   * was added: the property sweep found no {@code aere.pq.*} and the node still refused, because
   * the memo held another class's anchor.
   */
  private static void forgetAnchorConfig() {
    org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.useConfigForTesting(
        null);
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
