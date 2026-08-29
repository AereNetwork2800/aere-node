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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;


import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;

import org.apache.tuweni.bytes.Bytes;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * D-078, THE HALF THAT WAS STILL OPEN: is the threshold K one the fleet can be GUARANTEED to meet?
 *
 * <p>The 2026-08-02 repair closed the mechanism that stopped the chain on one add-validator vote: it
 * took the fleet-wide coverage question out of the per-commit attachment gate and made coverage a
 * REPORT. That repair is correct and it is measured next door in {@code D078ValidatorSetChangeTest}.
 * But it left behind an explicit promise, written in the javadoc of {@code attachmentArmed}:
 *
 * <blockquote>
 *
 * "What coverage genuinely protects - that blocking is not ARMED over a partial manifest - is an
 * arm-time decision, and it is made at arm time by armingReadinessDiagnostic() and by the operator".
 *
 * </blockquote>
 *
 * <p>MEASURED 2026-08-03: {@code armingReadinessDiagnostic()} checks exactly one thing, whether the
 * manifest is ADDRESS-BOUND. It never reads the fleet size, never reads how many validators hold an
 * anchored key, and never reads K. The arm-time decision the comment names did not exist, so the
 * compensating control for the repair was a sentence. This class is what makes it exist.
 *
 * <p>THE ARITHMETIC, which is the whole finding and is not an opinion. A block needs {@code
 * ceil(2N/3)} ECDSA committers, and Falcon seals ride on Commit messages, so the seals a proposer is
 * GUARANTEED to hear are only those of the keyed validators it cannot avoid: {@code quorum - (N -
 * keyed)}. The row that matters for this project:
 *
 * <pre>
 *   N=7,  keyed 7, quorum 5 -&gt; 5 guaranteed    K=5 reachable, margin exactly 0
 *   N=9,  keyed 7, quorum 6 -&gt; 4 guaranteed    K=5 NOT guaranteed
 * </pre>
 *
 * <p>The second row is the standing plan. "Grow to N=9 BEFORE arming" is right, and if the manifest
 * is not re-anchored on the way there it produces a fleet that arms a threshold no proposer is
 * guaranteed to meet. Before this guard a node in that state started, joined, armed, and the failure
 * appeared later as a proposer that could not propose. That is the most expensive shape a
 * configuration error can take, and it is the same shape the A8 repair already refused to allow for
 * a non-address-bound manifest.
 *
 * <p>WHY AT CONFIG TIME AND NOWHERE ELSE. The lesson is borrowed, not invented: CometBFT applies a
 * validator-set change only at H+2 and Ethereum's light-client protocol carries {@code
 * next_sync_committee} a whole period ahead, both so that the set a cryptographic check runs over is
 * known and comparable BEFORE the boundary rather than discovered at it. We cannot copy their
 * mechanism, because at seven nodes under one operator there is no committee to sample. We can copy
 * the discipline: DECLARE the fleet size, compare it against the threshold at config time, and
 * refuse to cross the boundary if the comparison fails. The same reasoning already produced
 * AERE-PQC-CFG-UNSAFE-04 and, for the fork height, AERE-PQC-CFG-UNSAFE-06/07 in D-079.
 *
 * <p>NOT MEASURED here, and named so it is not read as covered: what a LIVE fleet does in the rounds
 * between the vote landing and the first proposer failing. That needs a network. This class measures
 * the decision, which is the thing a node can be stopped from taking.
 */
public class D078ThresholdReachabilityTest {

  /** Anchor activation height H. */
  private static final long H = 1_000L;

  /** The height from which the staged threshold is K. */
  private static final long K_AT = H + 10L;

  /** The threshold this project intends to arm. */
  private static final int K = 5;

  /**
   * AERE D-146: the chain the registries this fixture writes are BOUND to. It is the same value
   * {@link #armAnchor} states in {@code aere.pq.chainId}: a registry bound to one chain and an
   * anchor armed on another is a configuration this fixture must never accidentally describe.
   */
  private static final long CHAIN_ID = 2_800L;

  @TempDir private Path tmp;

  @BeforeEach
  public void setUp() throws Exception {
    resetFalconSingleton();
  }

  @AfterEach
  public void tearDown() throws Exception {
    for (final String p :
        new String[] {
          "aere.falcon.genesis",
          "aere.falcon.key",
          "aere.falcon.attachBlock",
          "aere.falcon.validatorCount",
          "aere.falcon.testnetAllowSmallFleet",
          PqAnchorConfig.PROPERTY_ANCHOR_BLOCK,
          PqAnchorConfig.PROPERTY_MIN_SEALS,
          PqAnchorConfig.PROPERTY_CHAIN_ID
        }) {
      System.clearProperty(p);
    }
    // DATED 2026-08-20, the SECOND time this exact leak was paid for. armAnchor() plus
    // FalconSealSupport.instance() builds the anchor config through PqAnchorProducer.config(),
    // whose once-per-JVM cache outlives every property cleared above. Measured today on the
    // production tree: the armed config this class caches turned all five PqFleetRestartArmingTest
    // fixtures into AERE-PQC-REG-ARM-02 refusals, green alone, red in the suite, identical sources.
    // The twin (PqForkThresholdReachabilityTest) has carried this line since 2026-08-11 with the
    // same story; this class was forked before that fix and never received it.
    PqAnchorProducer.useConfigForTesting(null);
    resetFalconSingleton();
  }

  // -------------------------------------------------------------------------------------------
  // 1. THE FINDING. A threshold the fleet is not guaranteed to meet must not start.
  // -------------------------------------------------------------------------------------------

  @Test
  public void armingAThresholdTheFleetCannotGuaranteeMustRefuseToStart() throws Exception {
    // The exact state the standing plan walks through: the set has grown to nine, the anchored
    // manifest still names the original seven, and the threshold is the one the schedule arms.
    writeAnchoredRegistry(7);
    System.setProperty("aere.falcon.validatorCount", "9");
    armAnchor(K);

    assertThatThrownBy(FalconSealSupport::instance)
        .describedAs(
            "N=9 with 7 keyed guarantees only %d Falcon seal(s) among a block's committers, and the "
                + "armed threshold is K=%d. A node must refuse to start rather than arm a threshold "
                + "no proposer is guaranteed to be able to meet.",
            FalconSealSupport.worstCaseKeyedSigners(9, 7), K)
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-UNSAFE-08")
        // The message has to carry BOTH numbers. "Unsafe" without them sends an operator to read
        // code; the two numbers are the whole diagnosis and the whole remedy.
        .hasMessageContaining("K=" + K)
        .hasMessageContaining("guaranteed");
  }

  // -------------------------------------------------------------------------------------------
  // 2. NEGATIVE CONTROL. A guard that refuses everything is not a guard.
  // -------------------------------------------------------------------------------------------

  @Test
  public void aReachableThresholdMustStillStart() throws Exception {
    // N=7 fully keyed: quorum 5, guaranteed 5, K=5. Margin is exactly zero, which is a different
    // statement from "unreachable", and the guard must not confuse the two. This is also the
    // configuration the fleet runs today, so a guard that refused it would be a self-inflicted halt.
    writeAnchoredRegistry(7);
    System.setProperty("aere.falcon.validatorCount", "7");
    armAnchor(K);

    assertThatCode(FalconSealSupport::instance)
        .describedAs("N=7 fully keyed guarantees exactly K=%d; zero margin is not unreachable", K)
        .doesNotThrowAnyException();
    assertThat(FalconSealSupport.instance().registrySize()).isEqualTo(7);
  }

  @Test
  public void growingTheManifestWithTheSetIsWhatMakesNineSafe() throws Exception {
    // The remedy the refusal names, measured rather than asserted: re-anchor the manifest for the
    // whole set and the same N=9, same K=5 starts.
    writeAnchoredRegistry(9);
    System.setProperty("aere.falcon.validatorCount", "9");
    armAnchor(K);

    assertThatCode(FalconSealSupport::instance).doesNotThrowAnyException();
    assertThat(FalconSealSupport.worstCaseKeyedSigners(9, 9))
        .describedAs("nine keyed of nine guarantees the full ECDSA quorum")
        .isEqualTo(6);
  }

  // -------------------------------------------------------------------------------------------
  // 3. INERT WHERE IT MUST BE INERT. Chain 2800 as it stands today.
  // -------------------------------------------------------------------------------------------

  @Test
  public void withNoAnchorConfiguredTheGuardIsInert() throws Exception {
    // aere.pq.anchorBlock is UNSET on the live chain, so K does not exist and there is nothing to
    // compare. A guard that could stop a node in that state would be a new way to lose the fleet,
    // which is a strictly worse defect than the one it repairs.
    writeAnchoredRegistry(7);
    System.setProperty("aere.falcon.validatorCount", "9");

    assertThatCode(FalconSealSupport::instance)
        .describedAs("no anchor configured: no threshold, no comparison, no refusal")
        .doesNotThrowAnyException();
  }

  @Test
  public void aScheduleThatNeverRaisesTheThresholdAboveZeroIsInert() throws Exception {
    writeAnchoredRegistry(7);
    System.setProperty("aere.falcon.validatorCount", "9");
    armAnchor(0);

    assertThatCode(FalconSealSupport::instance)
        .describedAs("K=0 everywhere is the warm-up regime; nothing can fail to be met")
        .doesNotThrowAnyException();
  }

  // -------------------------------------------------------------------------------------------
  // 4. THE CASE WITH NO KEYS AT ALL, which is the same arithmetic at its floor.
  // -------------------------------------------------------------------------------------------

  @Test
  public void aPositiveThresholdWithNoAnchoredKeysMustRefuseToStart() throws Exception {
    // No manifest anywhere and K=5: guaranteed is 0, so every block at or above H would be rejected
    // for want of a certificate nobody can produce. Distinct from the A8 refusal, which only fires
    // when aere.falcon.forkBlock is set; the anchor path has its own arming height.
    System.setProperty("aere.falcon.validatorCount", "7");
    armAnchor(K);

    assertThatThrownBy(FalconSealSupport::instance)
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-UNSAFE-08");
  }

  // -------------------------------------------------------------------------------------------
  // 5. THE WAIVER IS EXPLICIT, NAMED, AND ONLY FOR ISOLATED NETWORKS.
  // -------------------------------------------------------------------------------------------

  @Test
  public void anIsolatedTestNetworkCanWaiveTheGuardExplicitly() throws Exception {
    writeAnchoredRegistry(7);
    System.setProperty("aere.falcon.validatorCount", "9");
    System.setProperty("aere.falcon.testnetAllowSmallFleet", "true");
    armAnchor(K);

    assertThatCode(FalconSealSupport::instance)
        .describedAs(
            "the same switch that waives the N>=9 rule waives this one, because both say the same "
                + "thing: this fleet has no Falcon fault margin and must not be a mainnet")
        .doesNotThrowAnyException();
  }

  // -------------------------------------------------------------------------------------------
  // 6. THE ARITHMETIC ITSELF, at the boundary, as a pure function.
  // -------------------------------------------------------------------------------------------

  @Test
  public void theDeficitIsTheDistanceBetweenTheThresholdAndTheGuarantee() {
    assertThat(FalconSealSupport.thresholdDeficit(7, 7, 5))
        .describedAs("N=7 fully keyed meets K=5 exactly")
        .isZero();
    assertThat(FalconSealSupport.thresholdDeficit(8, 7, 5))
        .describedAs("one unkeyed validator added: still met")
        .isZero();
    assertThat(FalconSealSupport.thresholdDeficit(9, 7, 5))
        .describedAs("two added without re-anchoring: short by one, which is the halt")
        .isEqualTo(1);
    assertThat(FalconSealSupport.thresholdDeficit(9, 9, 5)).isZero();
    assertThat(FalconSealSupport.thresholdDeficit(7, 0, 1))
        .describedAs("no keys at all: a positive threshold is short by all of it")
        .isEqualTo(1);
    assertThat(FalconSealSupport.thresholdDeficit(7, 7, 0))
        .describedAs("K=0 can never be in deficit")
        .isZero();
  }

  // -------------------------------------------------------------------------------------------
  // Helpers.
  // -------------------------------------------------------------------------------------------

  /** Arm the V2 anchor from system configuration with a staged threshold that reaches {@code k}. */
  private static void armAnchor(final int k) {
    System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, Long.toString(H));
    // AERE CONFIGURATIE-STRICTA (2026-08-06): an activation height without an explicit
    // chain id is now a startup refusal, because a silently defaulted 0 in the D and M
    // pre-images is the Holesky shape. The fixture states what the fleet states.
    System.setProperty(PqAnchorConfig.PROPERTY_CHAIN_ID, Long.toString(CHAIN_ID));
    System.setProperty(
        PqAnchorConfig.PROPERTY_MIN_SEALS, H + ":0," + K_AT + ":" + k);
  }

  /**
   * Write a genesis-anchored, address-bound Falcon manifest for {@code count} validators and point
   * this node at index 0's key, exactly as {@code D078ValidatorSetChangeTest} does. The anchored hash
   * is accumulated in lockstep with the manifest text, so the fixture is anchored the way a real
   * genesis is rather than by a flag.
   */
  private void writeAnchoredRegistry(final int count) throws Exception {
    // AERE D-146 (2026-08-06): v2, proof-bound, bound at H, the height armAnchor() arms from. The
    // rows come from PqV2Fixture because a v2 claim must be signed by the validator whose address
    // is on the row, and the 0xA00+i addresses this used to spell have no key behind them.
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest = new StringBuilder();
    manifest
        .append("{\"config\":{\"aereFalconRegistry\":{")
        .append(PqV2Fixture.manifestHeader(count, CHAIN_ID, H));
    for (int i = 0; i < count; i++) {
      final FalconPrivateKeyParameters priv = PqV2Fixture.privateKey(i);
      final byte[] anchoredRow = PqV2Fixture.anchorPreimageRow(i);
      kd.update(anchoredRow, 0, anchoredRow.length);
      manifest.append(',').append(PqV2Fixture.manifestEntry(i, count, CHAIN_ID, H));
      if (i == 0) {
        final Path key0 = tmp.resolve("falcon-key-0.properties");
        Files.writeString(
            key0,
            "index=0\n"
                + "f="
                + Bytes.wrap(priv.getSpolyf()).toHexString()
                + "\n"
                + "g="
                + Bytes.wrap(priv.getG()).toHexString()
                + "\n"
                + "F="
                + Bytes.wrap(priv.getSpolyF()).toHexString()
                + "\n"
                + "pk="
                + Bytes.wrap(PqV2Fixture.publicKey(i)).toHexString()
                + "\n");
        System.setProperty("aere.falcon.key", key0.toAbsolutePath().toString());
      }
    }
    manifest.append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x");
    final byte[] anchoredHash = new byte[32];
    kd.doFinal(anchoredHash, 0);
    manifest.append(Bytes.wrap(anchoredHash).toUnprefixedHexString()).append("\"}}}}");

    final Path genesis = tmp.resolve("genesis-registry.json");
    Files.writeString(genesis, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesis.toAbsolutePath().toString());
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}

