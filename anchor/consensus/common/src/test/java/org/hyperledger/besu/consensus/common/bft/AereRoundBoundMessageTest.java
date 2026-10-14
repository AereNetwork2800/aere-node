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
import static org.assertj.core.api.Assertions.fail;

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.datatypes.Hash;

import java.io.InputStream;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), step 3 (2026-10-01): the round-bound commit message and the one place that decides its form, judged
 * against the COMMON vectors (aips/aip22-conformitate/r1b/VECTORI-R1B.json, classes VM and VMF), which a third
 * implementation computed (hand-written RLP, @noble/hashes), never this code. The vectors reach the classpath as
 * the resource /aere-r1b/VECTORI-R1B.json, copied by the harness with cmp against the generator's file; a missing
 * resource FAILS with the marker AERE-R1B-VECTORI, it is never skipped.
 *
 * <p>What is asked, each from the reason written next to it in the project (PROIECT-1B, 1.1, 1.2, 2.1, 2.3):
 * COMMIT-1 and PREPARE-1 reproduced first (the method's positive control); M_r for eight rounds on two chains; the
 * form exactly at H_r - 1 (H3); a round outside 0..1024 gives an EMPTY message, never an exception (H11); below H_r
 * nothing changes (L1); ROUND-01 refuses an H_r that cannot work; a copy of the configuration carries every field.
 */
public class AereRoundBoundMessageTest {

  private static final String RES = "/aere-r1b/VECTORI-R1B.json";

  @AfterEach
  public void reset() {
    PqAnchorProducer.useConfigForTesting(null);
  }

  private static JsonNode vectors() {
    try (InputStream in = AereRoundBoundMessageTest.class.getResourceAsStream(RES)) {
      if (in == null) {
        fail("AERE-R1B-VECTORI: the resource " + RES + " is missing; the harness copies it, a run without it measures nothing");
      }
      return new ObjectMapper().readTree(in);
    } catch (final java.io.IOException e) {
      throw new IllegalStateException("AERE-R1B-VECTORI: " + e.getMessage(), e);
    }
  }

  private static Bytes32 b32(final JsonNode n) {
    return Bytes32.fromHexString(n.asText());
  }

  /** The configuration of a VMF vector: anchor armed at anchorBlock, v2 from the same height, H_r if set. */
  private static PqAnchorConfig cfgOf(final JsonNode x) {
    final long chain = x.get("chainId").asLong();
    final long ab = x.get("anchorBlock").asLong();
    if (x.get("anchorDisabled").asBoolean()) {
      // a braked node is built WITHOUT H_r (PqAnchorConfig.fromSystemConfiguration), so the brake cannot be refused
      return new PqAnchorConfig(chain, ab, Map.of(ab, 0), OptionalInt.empty(), true);
    }
    final PqAnchorConfig base =
        new PqAnchorConfig(chain, ab, Map.of(ab, 0), OptionalInt.empty(), false).withAnchorV2Block(ab);
    return x.get("commitRoundBlock").isNull()
        ? base
        : base.withCommitRoundBlock(x.get("commitRoundBlock").asLong());
  }

  @Test
  public void theMethodReproducesCommitOneAndPrepareOneFirst() {
    final JsonNode c = vectors().get("control");
    final Bytes32 h = Bytes32.fromHexString("0x" + "11".repeat(32));
    assertThat(c.get(0).get("id").asText()).isEqualTo("COMMIT-1(28001,1000,0x11)");
    assertThat(PqAnchor.commitMessage(28001L, 1000L, h)).isEqualTo(b32(c.get(0).get("value")));
    assertThat(c.get(1).get("id").asText()).isEqualTo("PREPARE-1(28001,1000,r=2,0x11)");
    assertThat(PqAnchor.prepareMessage(28001L, 1000L, 2, h)).isEqualTo(b32(c.get(1).get("value")));
    assertThat(c.get(2).get("id").asText()).isEqualTo("PREPARE-1(28001,1000,r=0,0x11)");
    assertThat(PqAnchor.prepareMessage(28001L, 1000L, 0, h)).isEqualTo(b32(c.get(2).get("value")));
  }

  @Test
  public void vmTheRoundBoundMessageForEveryRoundOfTheVectors() {
    final JsonNode vm = vectors().get("VM");
    assertThat(vm.size()).as("AERE-R1B-VM: the vectors file carries the VM class").isEqualTo(10);
    for (final JsonNode x : vm) {
      final long chain = x.get("chainId").asLong();
      final long n = x.get("n").asLong();
      final int r = x.get("round").asInt();
      final Bytes32 h = b32(x.get("hash"));
      final Bytes32 m2 = PqAnchor.commitMessageRound(chain, n, r, h);
      assertThat(m2).as("AERE-R1B-VM %s: COMMIT-2", x.get("id").asText()).isEqualTo(b32(x.get("commit2")));
      assertThat(PqAnchor.commitMessage(chain, n, h))
          .as("AERE-R1B-VM %s: COMMIT-1 on the same inputs", x.get("id").asText())
          .isEqualTo(b32(x.get("commit1")));
      assertThat(m2).as("AERE-R1B-VM %s: the two domains never meet", x.get("id").asText()).isNotEqualTo(b32(x.get("commit1")));
    }
  }

  @Test
  public void vmfTheFormAndTheMessageComeFromTheOnePlaceByHeightOnly() {
    final JsonNode vmf = vectors().get("VMF");
    assertThat(vmf.size()).as("AERE-R1B-VMF: the vectors file carries the VMF class").isEqualTo(12);
    for (final JsonNode x : vmf) {
      final String id = x.get("id").asText();
      final PqAnchorConfig cfg = cfgOf(x);
      final long n = x.get("n").asLong();
      final int r = x.get("round").asInt();
      final Bytes32 onchain = b32(x.get("onchainHash"));
      final Bytes32 commitDigest = b32(x.get("commitDigest"));
      final JsonNode e = x.get("expected");
      assertThat(PqAnchorProducer.commitSealFormAt(cfg, n).name()).as("AERE-R1B-VMF %s: form", id).isEqualTo(e.get("form").asText());
      PqAnchorProducer.useConfigForTesting(cfg);
      final Optional<Bytes32> message =
          PqAnchorProducer.commitSealMessage(n, () -> onchain, Hash.wrap(commitDigest), r);
      final Optional<Bytes32> anchor = PqAnchorProducer.anchorSealMessage(cfg, n, onchain, r);
      if (e.get("message").isNull()) {
        assertThat(message).as("AERE-R1B-VMF %s: no message (code %s), and no exception", id, e.get("code").asText()).isEmpty();
        assertThat(e.get("code").asText()).isEqualTo(PqAnchorV3.COMMIT_R_03);
      } else {
        assertThat(message).as("AERE-R1B-VMF %s: message", id).hasValue(b32(e.get("message")));
      }
      if (e.get("anchorMessage").isNull()) {
        assertThat(anchor).as("AERE-R1B-VMF %s: no anchor message", id).isEmpty();
      } else {
        assertThat(anchor).as("AERE-R1B-VMF %s: anchor message", id).hasValue(b32(e.get("anchorMessage")));
      }
    }
  }

  @Test
  public void theBoundaryIsExactlyHrMinusOneAndTheCertificateFormIsV3FromHr() {
    final PqAnchorConfig cfg =
        new PqAnchorConfig(28001L, 64L, Map.of(64L, 0), OptionalInt.empty(), false)
            .withAnchorV2Block(64L)
            .withCommitRoundBlock(1000L);
    assertThat(PqAnchorProducer.commitSealFormAt(cfg, 998L)).isEqualTo(PqAnchorProducer.CommitSealForm.ROUND_FREE);
    assertThat(PqAnchorProducer.commitSealFormAt(cfg, 999L)).isEqualTo(PqAnchorProducer.CommitSealForm.ROUND_BOUND);
    assertThat(cfg.roundBoundAt(998L)).isFalse();
    assertThat(cfg.roundBoundAt(999L)).isTrue();
    assertThat(cfg.certificateFormAt(999L)).isEqualTo(PqAnchorConfig.CertificateForm.V2);
    assertThat(cfg.certificateFormAt(1000L)).isEqualTo(PqAnchorConfig.CertificateForm.V3);
    assertThat(cfg.certificateFormAt(63L)).isEqualTo(PqAnchorConfig.CertificateForm.NONE);
    assertThat(cfg.anchorV2AppliesAt(1000L)).as("the scheme-tagged family covers v3 too").isTrue();
    final PqAnchorConfig v1only = new PqAnchorConfig(28001L, 64L, Map.of(64L, 0), OptionalInt.empty(), false);
    assertThat(v1only.certificateFormAt(5000L)).isEqualTo(PqAnchorConfig.CertificateForm.V1);
  }

  @Test
  public void aRoundOutsideTheRangeGivesNoMessageAndNeverThrows() {
    final PqAnchorConfig cfg =
        new PqAnchorConfig(28001L, 64L, Map.of(64L, 0), OptionalInt.empty(), false)
            .withAnchorV2Block(64L)
            .withCommitRoundBlock(1000L);
    final Bytes32 h = Bytes32.fromHexString("0x" + "22".repeat(32));
    for (final int r : new int[] {-5, -1, 1025, 4096, Integer.MAX_VALUE, Integer.MIN_VALUE}) {
      assertThat(PqAnchorProducer.anchorSealMessage(cfg, 999L, h, r)).as("round %s at H_r - 1", r).isEmpty();
      assertThat(PqAnchorProducer.anchorSealMessage(cfg, 998L, h, r))
          .as("round %s at H_r - 2: COMMIT-1, the round ignored (L1)", r)
          .hasValue(PqAnchor.commitMessage(28001L, 998L, h));
    }
    assertThat(PqAnchorProducer.anchorSealMessage(cfg, 999L, h, 1024)).hasValue(PqAnchor.commitMessageRound(28001L, 999L, 1024, h));
    assertThatThrownBy(() -> PqAnchor.commitMessageRound(28001L, 999L, 1025, h))
        .as("the primitive keeps a second guard for a programming error")
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(PqAnchorV3.MAX_ROUND).isEqualTo(vectors().get("constants").get("MAX_ROUND").asInt());
  }

  @Test
  public void withoutHrNothingChanges() {
    final PqAnchorConfig cfg =
        new PqAnchorConfig(28001L, 64L, Map.of(64L, 0), OptionalInt.empty(), false).withAnchorV2Block(64L);
    final Bytes32 h = Bytes32.fromHexString("0x" + "33".repeat(32));
    for (long n = 60L; n < 100_000L; n += 997L) {
      assertThat(PqAnchorProducer.commitSealFormAt(cfg, n)).isNotEqualTo(PqAnchorProducer.CommitSealForm.ROUND_BOUND);
      assertThat(cfg.certificateFormAt(n)).isNotEqualTo(PqAnchorConfig.CertificateForm.V3);
      if (n + 1 >= 64L) {
        for (final int r : new int[] {0, 3, 1025}) {
          assertThat(PqAnchorProducer.anchorSealMessage(cfg, n, h, r)).hasValue(PqAnchor.commitMessage(28001L, n, h));
        }
      }
    }
    assertThat(cfg.toString()).doesNotContain("commitRoundBlock");
    assertThat(cfg.commitRoundBlock()).isEqualTo(PqAnchorConfig.NEVER);
  }

  @Test
  public void round01RefusesAnHrThatCannotWork() {
    final PqAnchorConfig armed =
        new PqAnchorConfig(2800L, 1_000L, Map.of(1_000L, 3), OptionalInt.empty(), false)
            .withAnchorInterval(OptionalInt.of(32))
            .withAnchorV2Block(1_000L + 32L * 10);
    // accepted: an anchor height above the v2 height
    assertThat(armed.withCommitRoundBlock(1_000L + 32L * 20).commitRoundBlock()).isEqualTo(1_640L);
    // refused, each for the reason written
    assertRound01(() -> armed.withCommitRoundBlock(0L), "not a positive height");
    assertRound01(() -> armed.withCommitRoundBlock(1_000L + 32L * 10), "is not above");
    assertRound01(() -> armed.withCommitRoundBlock(1_000L + 32L * 5), "is not above");
    assertRound01(() -> armed.withCommitRoundBlock(1_000L + 32L * 20 + 1), "is not an anchor height");
    assertRound01(
        () ->
            new PqAnchorConfig(2800L, 1_000L, Map.of(1_000L, 3), OptionalInt.empty(), false)
                .withCommitRoundBlock(2_000L),
        "is not above");
    assertRound01(
        () -> PqAnchorConfig.never(2800L).withCommitRoundBlock(2_000L), "not configured");
    assertRound01(
        () ->
            new PqAnchorConfig(2800L, 1_000L, Map.of(1_000L, 3), OptionalInt.empty(), true)
                .withAnchorV2Block(1_000L)
                .withCommitRoundBlock(2_000L),
        "disarmed");
  }

  private static void assertRound01(final org.assertj.core.api.ThrowableAssert.ThrowingCallable c, final String why) {
    assertThatThrownBy(c)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith(PqAnchorConfig.REFUSAL_ROUND_01)
        .hasMessageContaining(why);
  }

  /**
   * HISTORY (1(b), 2026-10-01): in the step-3 build this probe was "thisBuildRefusesHrAtStartup...": that build had no v3
   * producer and refused H_r at startup (AERE-R1B-APPLYV3-PAS4). Step 4 brings PqAnchorProducer.applyV3, so H_r is now
   * ACCEPTED at startup; what stays refused at startup is a malformed H_r (ROUND-01), and the brake still engages.
   */
  @Test
  public void thisBuildAcceptsHrAtStartupRefusesAMalformedOneAndTheBrakeStillEngages() {
    final Map<String, String> props = new java.util.HashMap<>();
    props.put(PqAnchorConfig.PROPERTY_CHAIN_ID, "2800");
    props.put(PqAnchorConfig.PROPERTY_ANCHOR_BLOCK, "1000");
    props.put(PqAnchorConfig.PROPERTY_MIN_SEALS, "1000:0,8200:1,15400:3");
    props.put(PqAnchorConfig.PROPERTY_ANCHOR_V2_BLOCK, "1064");
    PqAnchorConfig.useNameReaderForTesting(
        new PqAnchorConfig.NameReader() {
          @Override
          public String property(final String name) {
            return props.get(name);
          }

          @Override
          public String environment(final String name) {
            return null;
          }
        });
    try {
      assertThat(PqAnchorConfig.fromSystemConfiguration().commitRoundBlock())
          .as("control: the same configuration without H_r starts")
          .isEqualTo(PqAnchorConfig.NEVER);
      props.put(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, "2000");
      final PqAnchorConfig armed = PqAnchorConfig.fromSystemConfiguration();
      assertThat(armed.commitRoundBlock())
          .as("step 4: the v3 producer exists, so H_r is accepted at startup")
          .isEqualTo(2_000L);
      assertThat(armed.certificateFormAt(2_000L)).isEqualTo(PqAnchorConfig.CertificateForm.V3);
      assertThat(armed.roundBoundAt(1_999L)).as("H3: the parent of the first v3 anchor is round-bound").isTrue();
      assertThat(armed.roundBoundAt(1_998L)).isFalse();
      props.put(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, "1064");
      assertThatThrownBy(PqAnchorConfig::fromSystemConfiguration)
          .as("a malformed H_r (at the v2 height) is still refused at STARTUP, never at the first anchor")
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageStartingWith(PqAnchorConfig.REFUSAL_ROUND_01);
      props.put(PqAnchorConfig.PROPERTY_COMMIT_ROUND_BLOCK, "2000");
      props.put(PqAnchorConfig.PROPERTY_DISABLE, "true");
      assertThat(PqAnchorConfig.fromSystemConfiguration().disabled())
          .as("the emergency brake engages whatever H_r says: a brake that can be refused is not a brake")
          .isTrue();
    } finally {
      PqAnchorConfig.useNameReaderForTesting(null);
    }
  }

  @Test
  public void everyCopyCarriesTheScheduleAndHr() {
    final PqAnchorConfig cfg =
        new PqAnchorConfig(2800L, 1_000L, Map.of(1_000L, 3), OptionalInt.empty(), false)
            .withAnchorInterval(OptionalInt.of(32))
            .withAnchorIntervalSchedule(Map.of(1_000L + 32L * 4, 128))
            .withAnchorV2Block(1_000L + 32L * 4)
            .withCommitRoundBlock(1_000L + 32L * 4 + 128L * 3);
    final PqAnchorConfig capped = cfg.withMaxSealsCarried(OptionalInt.of(5));
    assertThat(capped.anchorIntervalSchedule())
        .as("the copy through withMaxSealsCarried used to DROP the interval schedule")
        .isEqualTo(cfg.anchorIntervalSchedule());
    assertThat(capped.commitRoundBlock()).isEqualTo(cfg.commitRoundBlock());
    assertThat(cfg.withAnchorV2Block(cfg.anchorV2Block()).commitRoundBlock()).isEqualTo(cfg.commitRoundBlock());
    assertThat(cfg.withAnchorIntervalSchedule(cfg.anchorIntervalSchedule()).commitRoundBlock()).isEqualTo(cfg.commitRoundBlock());
    assertThat(cfg.withAnchorInterval(cfg.anchorInterval()).commitRoundBlock()).isEqualTo(cfg.commitRoundBlock());
    assertThat(cfg.toString()).contains("commitRoundBlock=" + cfg.commitRoundBlock());
    assertThat(PqAnchor.COMMIT_DOMAIN_2_BYTES.size()).isEqualTo(16);
  }
}
