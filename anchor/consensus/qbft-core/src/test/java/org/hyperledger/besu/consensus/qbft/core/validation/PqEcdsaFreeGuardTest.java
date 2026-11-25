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

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Hash;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE AIP-22 stage E, choice (b), draft 10.2 and proof 10.11 (6), package E06 (written 2026-11-01): AERE-PQC-E-01, the
 * order of the heights, in the Besu-derived client, and the brake after H_e.
 *
 * <p>The anchor configuration is read by the reader the builder calls ({@link PqAnchorConfig#fromSystemConfiguration()}),
 * from system properties as on a node, in the 2800 shape of the reader's own probe (anchor 1000, v2 1064); the heights
 * keep 2800's order (H_r 2000 &lt; H_fin 5000 &lt; H_hdr 6000 &lt; H_e 7000). Each refusal is asked for by its REASON.
 *
 * <ul>
 *   <li>H_e unset: inert, and the layers are not even asked for (today's startup);
 *   <li>the order holds: starts; each clause broken alone: refused with that clause named (H_hdr not below, H_hdr unset,
 *       H_fin above, H_fin unset, H_r above, H_r unset, FIN-02 failing);
 *   <li>the brake (10.2 (iii)): a braked node with H_e set, whose braked configuration carries no H_r, is NOT refused, and
 *       every other clause is still judged under the brake;
 *   <li>the brake (10.2 (v)): a node braked alone does not count the others' commits, nor they its own: from H_r the
 *       unbraked commit seal signs COMMIT-2 and the braked one the commit digest of the round, and a real Falcon-512 seal
 *       over one does not verify over the other (the unbraked pair verifying each other is the control).
 * </ul>
 *
 * <p>Negative controls (the runner's plantings, at run time so they compile): "e01-niciodata" (the guard never refuses),
 * one planting per clause, and "garda-refuza-frana" (the H_r clause judged under the brake): each turns exactly its
 * probes red.
 */
class PqEcdsaFreeGuardTest {

  private static final long H_R = 2_000L;
  private static final long H_FIN = 5_000L;
  private static final long H_HDR = 6_000L;
  private static final long H_E = 7_000L;
  private static final long NEVER = AerePqIdentity.NEVER;

  private static final String[][] NAMES = {
    {PqAnchorConfig.PROPERTY_CHAIN_ID, PqAnchorConfig.ENV_CHAIN_ID},
    {PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, PqAnchorConfig.ENV_ANCHOR_BLOCK},
    {PqAnchorConfig.PROPERTY_MIN_SEALS, PqAnchorConfig.ENV_MIN_SEALS},
    {PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, PqAnchorConfig.ENV_MIN_SEALS_CEILING},
    {PqAnchorConfig.PROPERTY_DISABLE, PqAnchorConfig.ENV_DISABLE},
    {PqAnchorConfig.PROPERTY_MAX_SEALS, PqAnchorConfig.ENV_MAX_SEALS},
    {PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL, PqAnchorConfig.ENV_ANCHOR_INTERVAL},
    {PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL_SCHEDULE, PqAnchorConfig.ENV_ANCHOR_INTERVAL_SCHEDULE},
    {PqAnchorConfig.PROPERTY_ANCHOR_V2_BLOCK, PqAnchorConfig.ENV_ANCHOR_V2_BLOCK},
    {PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, PqAnchorConfig.ENV_COMMIT_ROUND_BLOCK},
    {PqProposalEnforcement.PROPERTY_FORK_BLOCK, PqProposalEnforcement.ENV_FORK_BLOCK},
    {PqPrepareEnforcement.PROPERTY_FORK_BLOCK, PqPrepareEnforcement.ENV_FORK_BLOCK},
    {PqCommitEnforcement.PROPERTY_FORK_BLOCK, PqCommitEnforcement.ENV_FORK_BLOCK},
    {PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK, PqRoundChangeEnforcement.ENV_FORK_BLOCK},
  };

  private final Map<String, String> before = new HashMap<>();

  @BeforeEach
  void save() {
    for (final String[] n : NAMES) {
      assertThat(System.getenv(n[1]))
          .as("control: %s is not set in this JVM's environment (the probe sets the properties only)", n[1])
          .isNull();
      before.put(n[0], System.getProperty(n[0]));
      System.clearProperty(n[0]);
    }
  }

  @AfterEach
  void putBack() {
    for (final String[] n : NAMES) {
      final String v = before.get(n[0]);
      if (v == null) {
        System.clearProperty(n[0]);
      } else {
        System.setProperty(n[0], v);
      }
    }
  }

  private static PqAnchorConfig startupRead(final Map<String, String> extra) {
    System.setProperty(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "1000");
    System.setProperty(PqAnchorConfig.PROPERTY_MIN_SEALS, "1000:0,8200:1,15400:3");
    System.setProperty(PqAnchorConfig.PROPERTY_ANCHOR_V2_BLOCK, "1064");
    for (final Map.Entry<String, String> e : extra.entrySet()) {
      System.setProperty(e.getKey(), e.getValue());
    }
    return PqAnchorConfig.fromSystemConfiguration();
  }

  private static PqAnchorConfig withHr(final long hR) {
    return startupRead(Map.of(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, Long.toString(hR)));
  }

  private static PqAnchorConfig braked() {
    return startupRead(
        Map.of(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, Long.toString(H_R), PqAnchorConfig.PROPERTY_DISABLE, "true"));
  }

  private static Supplier<List<PqFinalityLayersGuard.Layer>> armedFrom(final long from) {
    return () ->
        List.of(
            new PqFinalityLayersGuard.Layer(PqProposalEnforcement.PROPERTY_FORK_BLOCK, h -> h >= from),
            new PqFinalityLayersGuard.Layer(PqPrepareEnforcement.PROPERTY_FORK_BLOCK, h -> h >= from),
            new PqFinalityLayersGuard.Layer(PqCommitEnforcement.PROPERTY_FORK_BLOCK, h -> h >= from),
            new PqFinalityLayersGuard.Layer(PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK, h -> h >= from));
  }

  private static Optional<String> e01(
      final long hE, final long hHdr, final long hFin, final PqAnchorConfig cfg) {
    return PqFinalityLayersGuard.ecdsaFreeRefusal(hE, hHdr, hFin, cfg, armedFrom(4_000L));
  }

  @Test
  void withHeUnsetTheGuardIsInertAndAsksNothing() {
    final Supplier<List<PqFinalityLayersGuard.Layer>> never =
        () -> {
          throw new AssertionError("the layers must not be asked for with H_e unset");
        };
    assertThat(PqFinalityLayersGuard.ecdsaFreeRefusal(NEVER, NEVER, NEVER, PqAnchorConfig.never(0L), never))
        .isEmpty();
    assertThat(PqFinalityLayersGuard.ecdsaFreeRefusal(NEVER, H_HDR, H_FIN, withHr(H_R), never)).isEmpty();
    assertThat(PqFinalityLayersGuard.ecdsaFreeRefusal(NEVER, NEVER, NEVER, braked(), never)).isEmpty();
  }

  @Test
  void the2800OrderStarts() {
    final PqAnchorConfig cfg = withHr(H_R);
    assertThat(cfg.commitRoundBlock()).as("control: H_r read at startup").isEqualTo(H_R);
    assertThat(e01(H_E, H_HDR, H_FIN, cfg)).isEmpty();
    assertThat(e01(H_HDR + 1, H_HDR, H_FIN, cfg)).as("the lowest H_e: H_hdr + 1").isEmpty();
  }

  @Test
  void heAtOrBelowHhdrIsRefused() {
    final PqAnchorConfig cfg = withHr(H_R);
    for (final long hE : new long[] {H_HDR, H_HDR - 1}) {
      final Optional<String> r = e01(hE, H_HDR, H_FIN, cfg);
      assertThat(r).as("H_e=%s, H_hdr=%s", hE, H_HDR).isPresent();
      assertThat(r.get()).startsWith(PqFinalityLayersGuard.CODE_E01).contains("H_hdr=" + H_HDR + " is not below it");
    }
  }

  @Test
  void hHdrUnsetIsRefused() {
    final Optional<String> r = e01(H_E, NEVER, H_FIN, withHr(H_R));
    assertThat(r).as("H_hdr unset").isPresent();
    assertThat(r.get()).startsWith(PqFinalityLayersGuard.CODE_E01).contains("H_hdr (aere.pq.headerBlock) unset");
  }

  @Test
  void heBelowHfinIsRefused() {
    final Optional<String> r = e01(4_800L, 4_700L, H_FIN, withHr(H_R));
    assertThat(r).as("H_e below H_fin").isPresent();
    assertThat(r.get()).startsWith(PqFinalityLayersGuard.CODE_E01).contains("H_fin=" + H_FIN + " is above it");
    assertThat(unmet(r.get())).as("only that clause").doesNotContain("H_hdr");
  }

  /**
   * The clauses a refusal names, between "not met: " and ". Set the order" (the fixed head of the message names every
   * height, so "does not contain" is asked of the clauses only; measured 2026-11-01, the first run asked it of the whole
   * message and was red on a correct refusal).
   */
  private static String unmet(final String refusal) {
    final int a = refusal.indexOf("not met: ");
    final int b = refusal.indexOf(". Set the order");
    assertThat(a).as("control: the refusal names its clauses").isGreaterThanOrEqualTo(0);
    assertThat(b).as("control: the clauses end where the advice begins").isGreaterThan(a);
    return refusal.substring(a, b);
  }

  @Test
  void hFinUnsetIsRefused() {
    final Optional<String> r = e01(H_E, H_HDR, NEVER, withHr(H_R));
    assertThat(r).as("H_fin unset").isPresent();
    assertThat(r.get()).contains("H_fin (aere.pq.finalityBlock) unset");
  }

  @Test
  void heBelowHrIsRefusedWithoutTheBrake() {
    final PqAnchorConfig cfg = withHr(8_000L);
    assertThat(cfg.commitRoundBlock()).as("control: H_r read").isEqualTo(8_000L);
    final Optional<String> r = e01(H_E, H_HDR, H_FIN, cfg);
    assertThat(r).as("H_e below H_r without the brake").isPresent();
    assertThat(r.get()).startsWith(PqFinalityLayersGuard.CODE_E01).contains("H_r=8000 is above it");
  }

  @Test
  void hrUnsetIsRefusedWithoutTheBrake() {
    final PqAnchorConfig cfg = startupRead(Map.of());
    assertThat(cfg.disabled()).as("control: not braked").isFalse();
    assertThat(cfg.commitRoundBlock()).isEqualTo(PqAnchorConfig.NEVER);
    final Optional<String> r = e01(H_E, H_HDR, H_FIN, cfg);
    assertThat(r).as("H_r unset without the brake").isPresent();
    assertThat(r.get()).contains("H_r (aere.pq.commitRoundBlock) unset");
    final Optional<String> none = e01(H_E, H_HDR, H_FIN, PqAnchorConfig.never(2_800L));
    assertThat(none)
        .as("no anchor at all and no brake: refused as ROUND-02 refuses it (the exception is the brake only)")
        .isPresent();
    assertThat(none.get()).contains("H_r (aere.pq.commitRoundBlock) unset");
  }

  @Test
  void theCommitVoteEnforcementMustBeArmedThroughFin02() {
    final Supplier<List<PqFinalityLayersGuard.Layer>> commitUnset =
        () ->
            List.of(
                new PqFinalityLayersGuard.Layer(PqProposalEnforcement.PROPERTY_FORK_BLOCK, h -> true),
                new PqFinalityLayersGuard.Layer(PqPrepareEnforcement.PROPERTY_FORK_BLOCK, h -> true),
                new PqFinalityLayersGuard.Layer(PqCommitEnforcement.PROPERTY_FORK_BLOCK, null),
                new PqFinalityLayersGuard.Layer(PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK, h -> true));
    final Optional<String> r =
        PqFinalityLayersGuard.ecdsaFreeRefusal(H_E, H_HDR, H_FIN, withHr(H_R), commitUnset);
    assertThat(r).as("the commit layer unset").isPresent();
    assertThat(r.get())
        .startsWith(PqFinalityLayersGuard.CODE_E01)
        .contains("the post-quantum enforcement of the commit vote is not armed at or below it")
        .contains("AERE-PQC-FIN-02")
        .contains(PqCommitEnforcement.PROPERTY_FORK_BLOCK + " unset");
  }

  @Test
  void theProductionLayersAreTheOnesTheNodeArms() {
    for (final String p :
        new String[] {
          PqProposalEnforcement.PROPERTY_FORK_BLOCK,
          PqPrepareEnforcement.PROPERTY_FORK_BLOCK,
          PqCommitEnforcement.PROPERTY_FORK_BLOCK,
          PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK
        }) {
      System.setProperty(p, "4000");
    }
    final PqAnchorConfig cfg = withHr(H_R);
    assertThat(PqFinalityLayersGuard.ecdsaFreeRefusal(H_E, H_HDR, H_FIN, cfg, PqFinalityLayersGuard::fromSystemConfig))
        .as("the four layers read from the properties a node carries, armed at 4000")
        .isEmpty();
    System.setProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK, "5001");
    final Optional<String> r =
        PqFinalityLayersGuard.ecdsaFreeRefusal(H_E, H_HDR, H_FIN, cfg, PqFinalityLayersGuard::fromSystemConfig);
    assertThat(r).as("the commit layer armed above H_fin").isPresent();
    assertThat(r.get()).contains("AERE-PQC-FIN-02").contains("armed above " + H_FIN);
  }

  @Test
  void aBrakedNodeWithHeSetIsNotRefusedAndTheRestIsStillJudged() {
    final PqAnchorConfig cfg = braked();
    assertThat(cfg.disabled()).as("control: the reader braked").isTrue();
    assertThat(cfg.commitRoundBlock()).as("control: a braked configuration carries no H_r").isEqualTo(PqAnchorConfig.NEVER);
    assertThat(e01(H_E, H_HDR, H_FIN, cfg))
        .as("10.2 (iii): the H_r clause is inert under the brake; there is no E-05 under (b)")
        .isEmpty();
    final Optional<String> r = e01(H_HDR, H_HDR, H_FIN, cfg);
    assertThat(r).as("the brake exempts the H_r clause only").isPresent();
    assertThat(r.get()).contains("H_hdr=" + H_HDR + " is not below it");
    assertThat(unmet(r.get())).as("no H_r clause under the brake").doesNotContain("H_r");
  }

  @Test
  void aNodeBrakedAloneDoesNotCountTheOthersCommitsNorTheyItsOwn() {
    final PqAnchorConfig cfgOn = withHr(H_R);
    final PqAnchorConfig cfgOff = braked();
    final long n = H_E;
    assertThat(PqAnchorProducer.commitSealFormAt(cfgOn, n))
        .as("control: the unbraked node seals COMMIT-2 at H_e")
        .isEqualTo(PqAnchorProducer.CommitSealForm.ROUND_BOUND);
    assertThat(PqAnchorProducer.commitSealFormAt(cfgOff, n))
        .as("10.2 (ii): the braked node seals the commit digest of the round")
        .isEqualTo(PqAnchorProducer.CommitSealForm.ECDSA_DIGEST);
    final Bytes onchain = Bytes32.fromHexString("0x" + "ab".repeat(32));
    final Hash commitHash = Hash.wrap(Bytes32.fromHexString("0x" + "cd".repeat(32)));
    final int round = 1;
    final Bytes32 mOn = PqAnchorProducer.anchorSealMessage(cfgOn, n, onchain, round).orElseThrow();
    final Bytes32 mOff = Bytes32.wrap(commitHash.getBytes());
    assertThat(mOn).as("the two forms are different messages for the same block and round").isNotEqualTo(mOff);
    final SealScheme falcon = SealSchemes.FALCON_512;
    final SealScheme.GeneratedPair other = falcon.generate(SecureRandomProvider.createSecureRandom());
    final SealScheme.GeneratedPair alone = falcon.generate(SecureRandomProvider.createSecureRandom());
    final byte[] sealOn = falcon.sign(other.privateKey(), mOn.toArrayUnsafe()).orElseThrow();
    final byte[] sealOff = falcon.sign(alone.privateKey(), mOff.toArrayUnsafe()).orElseThrow();
    assertThat(falcon.verifyRaw(other.publicRegistryForm(), mOn.toArrayUnsafe(), sealOn))
        .as("control: an unbraked node counts an unbraked commit (the same form verifies)")
        .isTrue();
    assertThat(falcon.verifyRaw(other.publicRegistryForm(), mOff.toArrayUnsafe(), sealOn))
        .as("10.2 (v): the braked node, expecting its form, does not count the others' commit")
        .isFalse();
    assertThat(falcon.verifyRaw(alone.publicRegistryForm(), mOn.toArrayUnsafe(), sealOff))
        .as("10.2 (v): nor do the others count the braked node's commit: liveness lost, not safety")
        .isFalse();
    assertThat(falcon.verifyRaw(alone.publicRegistryForm(), mOff.toArrayUnsafe(), sealOff))
        .as("control: the braked seal verifies in its own form")
        .isTrue();
  }
}
