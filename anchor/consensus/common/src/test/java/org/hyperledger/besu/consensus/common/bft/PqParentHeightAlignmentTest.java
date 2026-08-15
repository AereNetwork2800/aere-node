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

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.datatypes.Address;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconSigner;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * SCHEDULE BOUNDARY (2026-08-15): the PARENT-HEIGHT question at the first anchor.
 *
 * <p>WHAT WAS MEASURED, on a public node synced from genesis on the live chain. {@code
 * PqAnchorSealsRule} judges the certificate carried by the block at the first anchor height H by
 * asking the registry at the PARENT's height H-1, because that is the height the seals commit to.
 * The schedule binds INCLUSIVELY from H, so at H-1 it binds nothing, and both height-resolved
 * lookups fell back to the HEAD registry - which on a public node synced from genesis is EMPTY. A
 * perfectly valid certificate was refused with "certificate carries index 0, which the registry
 * does not bind to any validator address", and the node parked one block below the first anchor
 * forever (measured: head 13,013,999 = H-1, 6,646 R2 rejections in the log).
 *
 * <p>THE REPAIR UNDER TEST. In the branch where {@code requiredHashAt(schedule, blockNumber)} is
 * empty, before the head fallback: when the schedule has an entry at EXACTLY {@code blockNumber+1},
 * answer from that entry's VERIFIED bound registry. The only historical question ever asked at H-1
 * is about the certificate carried by the block at H, whose governing registry is the one bound at
 * H; the alignment uses the verified v2 registry, not an unverified head file.
 *
 * <p>THE FIXTURE IS THE PUBLIC-NODE SHAPE, DELIBERATELY: no {@code aere.falcon.genesis}, so the
 * head registry is EMPTY, and the registry reaches the node ONLY as history ({@code
 * aere.falcon.registry.history}) bound by hash to the schedule entry at H. That emptiness is what
 * makes the negative control possible - with a populated head, the H-1 assertions would pass
 * through the old head fallback and prove nothing about the repair. {@link
 * #baselineTheHeadIsEmptyOtherwiseNothingHereMeansAnything()} pins that shape.
 */
public class PqParentHeightAlignmentTest {

  /** Anchor activation height H: the schedule's FIRST entry sits exactly here. */
  private static final long H = 1_000L;

  /** Height from which the staged threshold is non-zero, i.e. the fully armed regime. */
  private static final long K_AT = H + 10L;

  private static final int N = 7;

  private static final long CHAIN_ID = 220_878L;

  @TempDir private Path tmp;

  private final List<FalconPrivateKeyParameters> privateKeys = new ArrayList<>();
  private final List<Address> validators = new ArrayList<>();
  private Path genesisPath;

  /** A fixed 32-byte message, standing in for M(parent) of the first anchor block. */
  private static final Bytes32 MESSAGE = Bytes32.fromHexString("0x" + "5a".repeat(32));

  private Bytes sealByIndexZero;

  @BeforeEach
  public void setUp() throws Exception {
    // The same v2 proof-bound manifest as PqRegistryHeightRefusalTest, bound at H.
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest = new StringBuilder();
    manifest
        .append("{\"config\":{\"aereFalconRegistry\":{")
        .append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
    for (int i = 0; i < N; i++) {
      privateKeys.add(PqV2Fixture.privateKey(i));
      validators.add(PqV2Fixture.address(i));
      final byte[] anchoredRow = PqV2Fixture.anchorPreimageRow(i);
      kd.update(anchoredRow, 0, anchoredRow.length);
      manifest.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, H));
    }
    manifest
        .append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x");
    final byte[] anchoredHash = new byte[32];
    kd.doFinal(anchoredHash, 0);
    manifest.append(Bytes.wrap(anchoredHash).toUnprefixedHexString()).append("\"}}}}");

    genesisPath = tmp.resolve("genesis-d228.json");
    Files.writeString(genesisPath, manifest.toString());
    // DELIBERATELY NOT setting aere.falcon.genesis: the head registry stays EMPTY, which is the
    // public-node shape the defect was measured on.

    // A genuine Falcon-512 signature by index 0 over MESSAGE.
    final FalconSigner signer = new FalconSigner();
    signer.init(true, privateKeys.get(0));
    sealByIndexZero = Bytes.wrap(signer.generateSignature(MESSAGE.toArray()));

    resetFalconSingleton();
    // ARMED at H, exactly like the live fleet at its first anchor height.
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0, K_AT, 3), OptionalInt.empty(), false));

    // The registry reaches this node ONLY as history, exactly like the public package does it.
    System.setProperty(
        FalconSealSupport.PROPERTY_REGISTRY_HISTORY, genesisPath.toAbsolutePath().toString());
    final FalconSealSupport pqc = FalconSealSupport.instance();
    final PqRegistryHash.Registry held = PqRegistryHash.loadAuto(genesisPath);
    final PqRegistryHash.Schedule schedule =
        scheduleFromGenesis(Map.of(H, PqRegistryHash.hashFor(held, CHAIN_ID)));
    pqc.verifyRegistryBindingOrAbort(0L, CHAIN_ID, schedule);
  }

  @AfterEach
  public void tearDown() throws Exception {
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty("aere.pq.genesis");
    System.clearProperty(FalconSealSupport.PROPERTY_REGISTRY_HISTORY);
    resetFalconSingleton();
    PqAnchorProducer.useConfigForTesting(null);
  }

  // -------------------------------------------------------------------------------------------
  // 0. The fixture itself: the head must be EMPTY, or the two tests below pass through the old
  //    head fallback and the negative control cannot go red.
  // -------------------------------------------------------------------------------------------

  @Test
  public void baselineTheHeadIsEmptyOtherwiseNothingHereMeansAnything() {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.addressForIndex(0))
        .describedAs("the HEAD registry must be empty: this is the public-node shape")
        .isNull();
    assertThat(pqc.verify(0, MESSAGE, sealByIndexZero))
        .describedAs("a head verify must fail for the same reason")
        .isFalse();
  }

  // -------------------------------------------------------------------------------------------
  // 1. THE MEASUREMENT. At H-1, the question is about the certificate of the block at H, and the
  //    registry bound at H answers it.
  // -------------------------------------------------------------------------------------------

  @Test
  public void atTheParentOfTheFirstAnchorTheBoundRegistryAnswers() {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.addressForIndexAtHistoric(H - 1L, 0))
        .describedAs(
            "SCHEDULE BOUNDARY: PqAnchorSealsRule asks at the PARENT height H-1 about the certificate carried "
                + "by the block at H. The registry governing that certificate is the one bound at "
                + "H, and it is VERIFIED; refusing here parks a syncing node at H-1 forever")
        .isEqualTo(validators.get(0));
    assertThat(pqc.verifyAtHistoric(H - 1L, 0, MESSAGE, sealByIndexZero))
        .describedAs("and the key half must answer from the same bound registry")
        .isTrue();
  }

  // -------------------------------------------------------------------------------------------
  // 2. THE BOUNDARY IS EXACTLY ONE BLOCK. At H-2 and below, nothing changes: the head fallback
  //    still answers, and on this empty head that answer is a refusal, exactly as before.
  // -------------------------------------------------------------------------------------------

  @Test
  public void theBoundaryIsExactlyOneBlock() {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.addressForIndexAtHistoric(H - 2L, 0))
        .describedAs("H-2 is not the parent of any anchor-governed height: old behaviour, refusal")
        .isNull();
    assertThat(pqc.verifyAtHistoric(H - 2L, 0, MESSAGE, sealByIndexZero)).isFalse();
    assertThat(pqc.addressForIndexAtHistoric(0L, 0))
        .describedAs("and deep below, the same")
        .isNull();
  }

  // -------------------------------------------------------------------------------------------
  // Helpers, borrowed from PqRegistryHeightRefusalTest.
  // -------------------------------------------------------------------------------------------

  private PqRegistryHash.Schedule scheduleFromGenesis(final Map<Long, String> entries)
      throws Exception {
    final List<Long> heights = new ArrayList<>(entries.keySet());
    heights.sort(Long::compare);
    final StringBuilder sb = new StringBuilder("{\"config\":{\"pqRegistryHash\":[");
    for (int i = 0; i < heights.size(); i++) {
      if (i > 0) {
        sb.append(',');
      }
      final long b = heights.get(i);
      String h = entries.get(b);
      if (!h.startsWith("0x")) {
        h = "0x" + h;
      }
      sb.append("{\"block\":").append(b).append(",\"hash\":\"").append(h).append("\"}");
    }
    sb.append("]}}");
    final Path p =
        tmp.resolve("genesis-schedule-" + heights.size() + "-" + heights.get(0) + ".json");
    Files.writeString(p, sb.toString());
    return PqRegistryHash.loadScheduleFromGenesis(p);
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
