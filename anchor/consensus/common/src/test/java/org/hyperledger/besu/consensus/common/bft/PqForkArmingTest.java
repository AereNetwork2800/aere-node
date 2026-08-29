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
import static org.assertj.core.api.Assertions.assertThatThrownBy;


import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;

import org.apache.tuweni.bytes.Bytes;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * D-079. THE MEASUREMENT THAT DID NOT EXIST.
 *
 * <p>The registry entry reads: "a malformed forkBlock falls OPEN, with only a log line, and arming
 * it at or before the anchor observation height passes undetected", and it carried {@code verifica:
 * NICIUNA} since 18 July. This file is the command that can fail.
 *
 * <p>Both halves of the finding are about the SAME shape of defect, the one the Holesky Pectra
 * incident of February 2025 made expensive for everybody: a fork-activation parameter that is wrong
 * or absent does not stop the node, it changes what the node silently believes. Half one is the
 * value itself. Half two is the ORDER between that value and the height at which the registry the
 * value depends on becomes active.
 *
 * <p>WHAT EACH TEST MEASURES, and how each can fail:
 *
 * <ol>
 *   <li>{@link #controlAWellFormedLateAnchorConfigurationStarts()} - the fixture's own negative
 *       control. If the late-anchor manifest did not load, or the singleton were not really being
 *       rebuilt, every refusal below would be a refusal for the wrong reason.
 *   <li>{@link #aMalformedForkBlockRefusesToStart()} and {@link #aNegativeForkBlockRefusesToStart()}
 *       - the config-time half of the finding, at construction.
 *   <li>{@link #theForkBlockIsResolvedOnceAndCannotBeReopenedAfterStartup()} - the RESIDUAL half
 *       one. The startup guard only ever looked at the property once, but {@code forkBlock()}
 *       re-read the property on every call and fell back to "never blocking" with a log line on
 *       anything it could not parse. A guard that validates a value it does not then own is not a
 *       guard; this test drives that exact gap.
 *   <li>{@link #blockingOverAPendingAnchorWithNoDeclaredObservationHeightRefuses()} - half two. A
 *       blocking height is stated over a registry that is not active yet and whose activation
 *       height is nowhere stated, so nothing in the process can compare the two.
 *   <li>{@link #anAttachHeightBeforeTheObservationHeightRefuses()} and {@link
 *       #aForkHeightAtTheObservationHeightRefuses()} - half two on its own stimulus: the ordering
 *       is wrong and the node starts anyway.
 *   <li>{@link #aMalformedObservationHeightRefuses()} and {@link
 *       #aNegativeObservationHeightRefuses()} - the new value must fail closed like every other
 *       {@code aere.falcon.*} value. A half-fail-closed property set is worse than either extreme.
 *   <li>{@link #aGenesisAnchoredRegistryNeedsNoObservationHeight()} and {@link
 *       #anObservationHeightWithoutBlockingIsHarmless()} - the scope controls. A guard that refused
 *       every blocking configuration would pass every test above and be useless.
 * </ol>
 *
 * <p>NOT MEASURED here, deliberately, and named so it is not mistaken for covered: whether a real
 * Besu node process exits with a non-zero status when this exception is thrown. This class measures
 * the decision, not the process. The exception is thrown from the constructor, on the same path as
 * the guards that already abort, and nothing in this tree catches {@code
 * FalconSealSupport.ActivationConfigException}.
 */
// The D-079 label is our internal finding id. It names a fact about this
// code, not anything outside it.
public class PqForkArmingTest {

  /** Fleet size; nine, because the blocking guard refuses to arm below nine. */
  private static final int N = 9;

  /** Height at which the on-chain late-anchor registry contract is expected to be observed. */
  private static final long OBSERVE = 5_000L;

  /** Seal-attachment height: at or after OBSERVE, so a seal can actually be emitted. */
  private static final long ATTACH = 6_000L;

  /** Blocking height: at least minAttachLead (256) after ATTACH. */
  private static final long FORK = 7_000L;

  private static final String ANCHOR_ADDRESS = "0x0000000000000000000000000000000000000fa1";

  /**
   * AERE D-146: the chain this fixture's registries are BOUND to. Every proof commits to it, so it
   * has to be stated rather than defaulted.
   */
  private static final long CHAIN_ID = 2_800L;

  @TempDir private Path tmp;

  private Path manifestPath;
  private Path genesisPath;

  @BeforeEach
  public void setUp() throws Exception {
    // AERE D-146 (2026-08-06): both registries below are v2 and PROOF-BOUND, bound at FORK, the
    // height this fixture arms from. They used to carry addresses spelled 0xB00+i, which no
    // secp256k1 key can sign for, so this whole fixture became unstartable the moment
    // AERE-PQC-REG-ARM-02 was wired into the constructor.

    // LATE-ANCHOR manifest: the registry is PENDING until the anchor contract is observed on chain.
    final StringBuilder late = new StringBuilder("{");
    late.append(PqV2Fixture.manifestHeader(N, CHAIN_ID, FORK));
    for (int i = 0; i < N; i++) {
      late.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, FORK));
    }
    late.append("}");
    manifestPath = tmp.resolve("falcon-late-manifest.json");
    Files.writeString(manifestPath, late.toString());

    // GENESIS-ANCHORED manifest: the registry is ACTIVE from block 0, so no observation height can
    // exist and none may be demanded. Built exactly the way a real genesis is, hash included.
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder gen = new StringBuilder("{\"config\":{\"aereFalconRegistry\":{");
    gen.append(PqV2Fixture.manifestHeader(N, CHAIN_ID, FORK));
    for (int i = 0; i < N; i++) {
      final byte[] anchoredRow = PqV2Fixture.anchorPreimageRow(i);
      kd.update(anchoredRow, 0, anchoredRow.length);
      gen.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, FORK));
    }
    final byte[] anchoredHash = new byte[32];
    kd.doFinal(anchoredHash, 0);
    gen.append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x")
        .append(Bytes.wrap(anchoredHash).toUnprefixedHexString())
        .append("\"}}}}");
    genesisPath = tmp.resolve("genesis-registry.json");
    Files.writeString(genesisPath, gen.toString());

    System.setProperty("aere.falcon.validatorCount", Integer.toString(N));
    resetFalconSingleton();
  }

  @AfterEach
  public void tearDown() throws Exception {
    for (final String p :
        new String[] {
          "aere.falcon.manifest",
          "aere.falcon.genesis",
          "aere.falcon.anchor.address",
          "aere.falcon.anchor.block",
          "aere.falcon.attachBlock",
          "aere.falcon.forkBlock",
          "aere.falcon.validatorCount"
        }) {
      System.clearProperty(p);
    }
    resetFalconSingleton();
  }

  // -------------------------------------------------------------------------------------------
  // 1. The fixture's own control.
  // -------------------------------------------------------------------------------------------

  @Test
  public void controlAWellFormedLateAnchorConfigurationStarts() {
    lateAnchor();
    System.setProperty("aere.falcon.anchor.block", Long.toString(OBSERVE));
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));

    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.lateAnchorPending())
        .describedAs(
            "the late-anchor manifest must load and stay PENDING, or every refusal below is a "
                + "refusal about a registry that was never there")
        .isTrue();
    assertThat(pqc.forkBlock()).isEqualTo(FORK);
    assertThat(pqc.attachBlock()).isEqualTo(ATTACH);
    assertThat(pqc.forkBlock())
        .describedAs(
            "the ordering the guard exists to enforce, stated as a property: blocking arms strictly "
                + "AFTER the height at which the registry it depends on can become active")
        .isGreaterThan(OBSERVE);
  }

  // -------------------------------------------------------------------------------------------
  // 2-3. Half one at config time.
  // -------------------------------------------------------------------------------------------

  @Test
  public void aMalformedForkBlockRefusesToStart() {
    lateAnchor();
    System.setProperty("aere.falcon.anchor.block", Long.toString(OBSERVE));
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    // The exact typo shape a human makes when copying a height out of a document.
    System.setProperty("aere.falcon.forkBlock", "9_189_161");

    assertThatThrownBy(FalconSealSupport::instance)
        .describedAs(
            "a malformed blocking height must ABORT, never degrade to never-blocking with a log line")
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("MALFORMED");
  }

  @Test
  public void aNegativeForkBlockRefusesToStart() {
    lateAnchor();
    System.setProperty("aere.falcon.anchor.block", Long.toString(OBSERVE));
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", "-1");

    assertThatThrownBy(FalconSealSupport::instance)
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("negative");
  }

  // -------------------------------------------------------------------------------------------
  // 4. Half one where it actually survived: the value was validated but never OWNED.
  // -------------------------------------------------------------------------------------------

  @Test
  public void theForkBlockIsResolvedOnceAndCannotBeReopenedAfterStartup() {
    lateAnchor();
    System.setProperty("aere.falcon.anchor.block", Long.toString(OBSERVE));
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));

    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.forkBlock()).isEqualTo(FORK);

    // The startup guard has already run and passed. Nothing will run it again. If the accessor
    // re-reads the property, then the ONE decision the whole PQC layer is gated on is a value that
    // can still turn into "never blocking" at any moment, for any reason that leaves the property
    // unparseable, and the only trace is one WARN line per call.
    System.setProperty("aere.falcon.forkBlock", "not-a-number");
    assertThat(pqc.forkBlock())
        .describedAs(
            "the blocking height must be resolved ONCE, at the boundary, and owned thereafter. A "
                + "value that is validated at startup and re-parsed on every use is not validated.")
        .isEqualTo(FORK);
  }

  // -------------------------------------------------------------------------------------------
  // 5-7. Half two: the ORDER between the blocking height and the anchor observation height.
  // -------------------------------------------------------------------------------------------

  @Test
  public void blockingOverAPendingAnchorWithNoDeclaredObservationHeightRefuses() {
    lateAnchor();
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));
    // aere.falcon.anchor.block deliberately NOT set.

    assertThatThrownBy(FalconSealSupport::instance)
        .describedAs(
            "with the registry still PENDING and no stated activation height, nothing in this "
                + "process can compare the blocking height against the height at which the registry "
                + "becomes usable, so the ordering error the finding names cannot be detected at all")
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-UNSAFE-06");
  }

  @Test
  public void anAttachHeightBeforeTheObservationHeightRefuses() {
    lateAnchor();
    System.setProperty("aere.falcon.anchor.block", Long.toString(ATTACH + 1L));
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));

    assertThatThrownBy(FalconSealSupport::instance)
        .describedAs(
            "attachment before the registry can be active emits nothing, so the log-only soak "
                + "window measures nothing and the blocking height arrives over a registry no node "
                + "has ever produced a seal against")
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-UNSAFE-07");
  }

  @Test
  public void aForkHeightAtTheObservationHeightRefuses() {
    lateAnchor();
    System.setProperty("aere.falcon.anchor.block", Long.toString(FORK));
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));

    assertThatThrownBy(FalconSealSupport::instance)
        .describedAs("the literal stimulus in the finding: armed AT the anchor observation height")
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-UNSAFE-07");
  }

  // -------------------------------------------------------------------------------------------
  // 8-9. The new value must fail closed like every other one.
  // -------------------------------------------------------------------------------------------

  @Test
  public void aMalformedObservationHeightRefuses() {
    lateAnchor();
    System.setProperty("aere.falcon.anchor.block", "1e3");
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));

    assertThatThrownBy(FalconSealSupport::instance)
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-SYNTAX-09");
  }

  @Test
  public void aNegativeObservationHeightRefuses() {
    lateAnchor();
    System.setProperty("aere.falcon.anchor.block", "-5");
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));

    assertThatThrownBy(FalconSealSupport::instance)
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-SYNTAX-10");
  }

  // -------------------------------------------------------------------------------------------
  // 10-11. Scope controls. A guard that refuses everything is not a guard.
  // -------------------------------------------------------------------------------------------

  @Test
  public void aGenesisAnchoredRegistryNeedsNoObservationHeight() {
    System.setProperty("aere.falcon.genesis", genesisPath.toAbsolutePath().toString());
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));
    // aere.falcon.anchor.block deliberately NOT set: a genesis-anchored registry is active from
    // block 0, so there IS no observation height and demanding one would break the whole
    // genesis-anchored deployment path.

    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.genesisAnchored()).isTrue();
    assertThat(pqc.addressBound()).isTrue();
    assertThat(pqc.forkBlock()).isEqualTo(FORK);
  }

  @Test
  public void anObservationHeightWithoutBlockingIsHarmless() {
    lateAnchor();
    System.setProperty("aere.falcon.anchor.block", Long.toString(OBSERVE));
    // No forkBlock, no attachBlock: the log-only baseline every node on chain 2800 runs today.

    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.forkBlock()).isEqualTo(Long.MAX_VALUE);
    assertThat(pqc.attachBlock()).isEqualTo(Long.MAX_VALUE);
    assertThat(pqc.lateAnchorPending()).isTrue();
  }

  // -------------------------------------------------------------------------------------------
  // Helpers.
  // -------------------------------------------------------------------------------------------

  private void lateAnchor() {
    System.setProperty("aere.falcon.manifest", manifestPath.toAbsolutePath().toString());
    System.setProperty("aere.falcon.anchor.address", ANCHOR_ADDRESS);
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
