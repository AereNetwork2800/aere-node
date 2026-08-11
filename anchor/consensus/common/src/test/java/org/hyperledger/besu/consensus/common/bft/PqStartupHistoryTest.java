/*
 * Copyright contributors to Besu.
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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE ROTATION HISTORY AT STARTUP. AFTER THE FIRST ROTATION, NO NODE COULD BE RESTARTED WITH ITS OWN CORRECT
 * CONFIGURATION.
 *
 * <p>WHAT WAS MEASURED, and it was measured twice: once during the rotation rehearsal on a network
 * of seven, and again on 2026-08-06 with the chain head at 2554. A node configured exactly as the
 * runbook says - the genesis manifest as the registry it signs with, every rotation registry named
 * in {@code aere.falcon.registry.history} - refused to start with {@code AERE-PQC-REG-MISMATCH-01}.
 * Nothing was wrong with it.
 *
 * <p>THE DEFECT WAS THE ORDER OF TWO BLOCKS OF CODE. {@code
 * FalconSealSupport.verifyRegistryBindingOrAbort} loaded ONE registry, the primary, and handed it to
 * the guard. The history list was read FORTY-ONE LINES FURTHER DOWN, to build the height-resolved
 * set the height-indexed registry change introduced. So the refusal was thrown before the code that
 * knew the answer had run. The guard was not wrong about what it compared; it was never shown the
 * other files.
 *
 * <p>WHY IT BITES EXACTLY AFTER A ROTATION AND NEVER BEFORE. The primary registry is the genesis
 * manifest, and genesis does not change. A rotation adds a SECOND entry to {@code
 * config.pqRegistryHash} and a second file, which can only arrive through the history property. From
 * the rotation height onwards the entry in force names the second file, the guard compares the
 * first, and every restart fails. Before the rotation there is one entry and one file and the two
 * paths are indistinguishable - which is why this survived every test the tree had.
 *
 * <p>THE NEGATIVE CONTROLS ARE THE POINT. {@link #withNoHistoryConfiguredTheRefusalIsSTILLTHERE()}
 * and {@link #aHistoryFileThatCoversNothingDoesNotRescueAnything()} fail if the repair is "stop
 * refusing" rather than "consult the history". A guard that has stopped refusing is not a repaired
 * guard, and this pair is what tells the two apart.
 *
 * <p>ALSO CLOSED HERE: a finding in its own right. Before this file, {@code
 * AERE-PQC-REG-MISMATCH-01}, {@code AERE-PQC-REG-MISMATCH-02} and {@code GateState} appeared in NO
 * test anywhere in the tree (searched over every src/test of every consensus module on
 * 2026-08-06). The
 * refusal to start had only ever been exercised by running real nodes.
 *
 * <p>KEYS. Every key here is generated in memory by {@link PqV2Fixture} and never written outside a
 * JUnit temporary directory.
 */
public class PqStartupHistoryTest {

  /** Where the chain first requires a registry: epoch one, the genesis manifest. */
  private static final long H1 = 600L;

  /** The rotation height: from here the chain requires the second registry. */
  private static final long H2 = 2_000L;

  private static final int N = 7;

  private static final long CHAIN_ID = 220_878L;

  @TempDir private Path tmp;

  private Path epochOne;
  private Path epochTwo;
  private String hashOne;
  private String hashTwo;

  @BeforeEach
  public void setUp() throws Exception {
    // Two epochs of the SAME fleet, re-signed at two heights. That is the whole difference between
    // the files and it is deliberate: it makes them two distinct registries with two distinct
    // hashes, and it removes every other variable, so a guard that gets this wrong cannot be
    // excused by a changed key.
    epochOne = writeRegistry("epoch-one.properties", H1);
    epochTwo = writeRegistry("epoch-two.properties", H2);
    hashOne = PqRegistryHash.hashFor(PqRegistryHash.loadAuto(epochOne), CHAIN_ID);
    hashTwo = PqRegistryHash.hashFor(PqRegistryHash.loadAuto(epochTwo), CHAIN_ID);
    assertThat(hashOne).isNotEqualTo(hashTwo);

    // A test that asserts what happens WITHOUT an anchor height must establish that itself, not
    // inherit it from whoever ran before. Measured 2026-08-11: under its previous name this class
    // sorted before every class that sets aere.pq.anchorBlock, so it passed for the right result and
    // the wrong reason. The real leak is a remembered configuration, not the property, and it is
    // fixed where it leaks; this stays as the belt to that pair of braces.
    System.clearProperty("aere.pq.anchorBlock");
    System.clearProperty("aere.pq.anchorMinSeals");
    System.setProperty("aere.falcon.registry", epochOne.toAbsolutePath().toString());
    resetFalconSingleton();
  }

  @AfterEach
  public void tearDown() throws Exception {
    System.clearProperty("aere.falcon.registry");
    System.clearProperty(FalconSealSupport.PROPERTY_REGISTRY_HISTORY);
    resetFalconSingleton();
  }

  // -------------------------------------------------------------------------------------------
  // 0. The fixture. Without this a green run below could mean the guard was never armed at all.
  // -------------------------------------------------------------------------------------------

  @Test
  public void baselineBeforeTheRotationTheOneFileIsENOUGH() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    // One entry, one file, head below the rotation: the configuration every node ran before the
    // rotation existed. This is the state in which the defect is INVISIBLE.
    assertThat(pqc.verifyRegistryBindingOrAbort(H1 + 10L, CHAIN_ID, schedule(Map.of(H1, hashOne))))
        .isEqualTo(PqRegistryHash.GateState.MATCH);
  }

  // -------------------------------------------------------------------------------------------
  // 1. THE MEASUREMENT. The rotated fleet, configured exactly as its runbook says.
  // -------------------------------------------------------------------------------------------

  @Test
  public void afterTheRotationTheNODESTARTSBecauseTheGuardREADSTheHistory() throws Exception {
    System.setProperty(
        FalconSealSupport.PROPERTY_REGISTRY_HISTORY, epochTwo.toAbsolutePath().toString());
    final FalconSealSupport pqc = FalconSealSupport.instance();

    final Map<Long, String> both = new LinkedHashMap<>();
    both.put(H1, hashOne);
    both.put(H2, hashTwo);

    assertThat(pqc.verifyRegistryBindingOrAbort(H2 + 554L, CHAIN_ID, schedule(both)))
        .describedAs(
            "head above the rotation, the required registry held as HISTORY, the primary still the "
                + "genesis manifest. This is the correct configuration and until 2026-08-06 it "
                + "refused to start with AERE-PQC-REG-MISMATCH-01, because the guard was handed the "
                + "primary alone and the history list was read 41 lines later")
        .isEqualTo(PqRegistryHash.GateState.MATCH);
  }

  @Test
  public void andTheWHOLESCHEDULEIsCoveredNotOnlyTheHead() throws Exception {
    System.setProperty(
        FalconSealSupport.PROPERTY_REGISTRY_HISTORY, epochTwo.toAbsolutePath().toString());
    final FalconSealSupport pqc = FalconSealSupport.instance();
    final Map<Long, String> both = new LinkedHashMap<>();
    both.put(H1, hashOne);
    both.put(H2, hashTwo);
    pqc.verifyRegistryBindingOrAbort(H2 + 554L, CHAIN_ID, schedule(both));

    // Starting is not the whole story: a node that starts and then refuses every header below the
    // rotation has traded one halt for another. Both intervals must answer.
    assertThat(pqc.registryBindingSatisfiedAt(H1)).isTrue();
    assertThat(pqc.registryBindingSatisfiedAt(H2 - 1L)).isTrue();
    assertThat(pqc.registryBindingSatisfiedAt(H2)).isTrue();
    assertThat(pqc.registryBindingSatisfiedAt(H2 + 554L)).isTrue();
  }

  // -------------------------------------------------------------------------------------------
  // 2. NEGATIVE CONTROL. The repair is "read the history", not "stop refusing".
  // -------------------------------------------------------------------------------------------

  @Test
  public void withNoHistoryConfiguredTheRefusalIsSTILLTHERE() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    final Map<Long, String> both = new LinkedHashMap<>();
    both.put(H1, hashOne);
    both.put(H2, hashTwo);

    assertThatThrownBy(() -> pqc.verifyRegistryBindingOrAbort(H2 + 554L, CHAIN_ID, schedule(both)))
        .describedAs(
            "a node that genuinely does not hold the rotation registry must still refuse to start. "
                + "If this passes, the repair removed the guard instead of feeding it")
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-MISMATCH-01")
        .hasMessageContaining("REGISTRY FILES THIS NODE HOLDS: 1")
        .hasMessageContaining("aere.falcon.registry.history");
  }

  @Test
  public void aHistoryFileThatCoversNothingDoesNotRescueAnything() throws Exception {
    // A third file, signed for a height the schedule never mentions. It is a real, loadable,
    // proof-bound registry; it simply answers for no interval of this chain.
    final Path unrelated = writeRegistry("unrelated.properties", H2 + 999L);
    System.setProperty(
        FalconSealSupport.PROPERTY_REGISTRY_HISTORY, unrelated.toAbsolutePath().toString());
    final FalconSealSupport pqc = FalconSealSupport.instance();
    final Map<Long, String> both = new LinkedHashMap<>();
    both.put(H1, hashOne);
    both.put(H2, hashTwo);

    assertThatThrownBy(() -> pqc.verifyRegistryBindingOrAbort(H2 + 554L, CHAIN_ID, schedule(both)))
        .describedAs(
            "holding MORE files is not the property that matters; holding the RIGHT one is. A "
                + "repair that counted files instead of matching hashes would pass the test above "
                + "and fail here")
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-MISMATCH-01")
        .hasMessageContaining("REGISTRY FILES THIS NODE HOLDS: 2");
  }

  @Test
  public void aNodeWithNOREGISTRYATALLIsRefusedAndTheCodeIsTheOtherONE() throws Exception {
    System.clearProperty("aere.falcon.registry");
    resetFalconSingleton();
    final FalconSealSupport pqc = FalconSealSupport.instance();

    assertThatThrownBy(
            () -> pqc.verifyRegistryBindingOrAbort(H1 + 10L, CHAIN_ID, schedule(Map.of(H1, hashOne))))
        .describedAs(
            "no registry at all is a different mistake from the wrong registry, and it has always "
                + "had its own code. Until this file, neither code was asserted anywhere")
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-MISMATCH-02")
        .hasMessageContaining("NO REGISTRY AT ALL");
  }

  // -------------------------------------------------------------------------------------------
  // 3. The states that are NOT refusals. A guard that only ever refuses is a wedge in a costume.
  // -------------------------------------------------------------------------------------------

  @Test
  public void belowTheFirstScheduledHeightNothingIsEnforcedAndTheNodeIsTOLDItIsStaged()
      throws Exception {
    System.setProperty(
        FalconSealSupport.PROPERTY_REGISTRY_HISTORY, epochTwo.toAbsolutePath().toString());
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.verifyRegistryBindingOrAbort(H1 - 100L, CHAIN_ID, schedule(Map.of(H1, hashOne))))
        .isEqualTo(PqRegistryHash.GateState.NOT_ENFORCED_BELOW_FIRST_HEIGHT);
  }

  @Test
  public void withNoScheduleAtAllNOTHINGIsEnforcedWhichIsChain2800Today() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(
            pqc.verifyRegistryBindingOrAbort(
                H2 + 554L, CHAIN_ID, PqRegistryHash.emptySchedule()))
        .describedAs(
            "config.pqRegistryHash is in no genesis this fleet runs. This is the branch every "
                + "live node takes, and it must stay first and unconditional")
        .isEqualTo(PqRegistryHash.GateState.NOT_ENFORCED_NO_SCHEDULE);
  }

  // -------------------------------------------------------------------------------------------
  // Helpers.
  // -------------------------------------------------------------------------------------------

  private Path writeRegistry(final String name, final long bindHeight) throws IOException {
    final StringBuilder b = new StringBuilder();
    b.append("formatVersion=").append(PqRegistryBinding.FORMAT_VERSION).append('\n');
    b.append("chainId=").append(CHAIN_ID).append('\n');
    b.append("bindHeight=").append(bindHeight).append('\n');
    b.append("count=").append(N).append('\n');
    for (int i = 0; i < N; i++) {
      b.append(i).append('=').append(hex(PqV2Fixture.publicKey(i))).append('\n');
      b.append(i)
          .append(".addr=")
          .append(PqV2Fixture.address(i).toHexString())
          .append('\n');
      b.append(i).append(".pop=").append(PqV2Fixture.popHex(CHAIN_ID, bindHeight, N, i)).append('\n');
      b.append(i)
          .append(".claim=")
          .append(PqV2Fixture.claimHex(CHAIN_ID, bindHeight, N, i))
          .append('\n');
    }
    final Path f = tmp.resolve(name);
    Files.writeString(f, b.toString(), StandardCharsets.UTF_8);
    return f;
  }

  /**
   * Build a schedule the way a node really gets one: written into a genesis file and parsed back.
   * Constructing the object directly would skip the parser, where the strictly-increasing rule is.
   */
  private PqRegistryHash.Schedule schedule(final Map<Long, String> entries) throws IOException {
    final List<Long> heights = new ArrayList<>(entries.keySet());
    heights.sort(Long::compare);
    final StringBuilder sb = new StringBuilder("{\"config\":{\"pqRegistryHash\":[");
    for (int i = 0; i < heights.size(); i++) {
      if (i > 0) {
        sb.append(',');
      }
      sb.append("{\"block\":")
          .append(heights.get(i))
          .append(",\"hash\":\"0x")
          .append(entries.get(heights.get(i)))
          .append("\"}");
    }
    sb.append("]}}");
    final Path p = tmp.resolve("genesis-sched-" + heights.size() + "-" + heights.get(0) + ".json");
    Files.writeString(p, sb.toString(), StandardCharsets.UTF_8);
    return PqRegistryHash.loadScheduleFromGenesis(p);
  }

  private static String hex(final byte[] b) {
    final StringBuilder s = new StringBuilder(b.length * 2);
    for (final byte x : b) {
      s.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
    }
    return s.toString();
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
