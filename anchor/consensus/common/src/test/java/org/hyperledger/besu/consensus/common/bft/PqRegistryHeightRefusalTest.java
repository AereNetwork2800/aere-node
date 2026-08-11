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
 * KEY ROTATION AND REBINDING, the adversarial review of 2026-08-02, at the layer that actually
 * answers the question.
 *
 * <p>WHAT THE REVIEW MEASURED. {@code PqSignerRegistry} had {@code addressForIndex(int)} and {@code
 * verify(int, Bytes, Bytes)} with no height, and {@code FalconSealSupport} held ONE registry loaded
 * at start-up. So a header that passed both anchor rules was REJECTED the moment index 0's Falcon
 * key was rotated - same header, same parent, same validator set.
 *
 * <p>WHAT WAS REPAIRED BEFORE THIS FILE, AND WHAT WAS NOT. The height-indexed registry change gave
 * the validation path {@code addressForIndexAt} / {@code verifyAt} and a height-indexed schedule.
 * The measurement of 2026-08-05 found the repair INERT, for a reason that is one line long: with no
 * {@code config.pqRegistryHash} in genesis - and there is none in any genesis this fleet runs -
 * {@code keyAt} fell back to the registry in force AT THE HEAD, at every height. Height-aware
 * signatures, head-registry answers. T2 stood exactly as measured.
 *
 * <p>WHAT THIS FILE ASSERTS, as a property and not as a scenario: <b>at and above the arming height,
 * a node that cannot say which key set was in force must REFUSE, not guess.</b> Below the arming
 * height it must keep answering from the head registry, because nothing there is being judged and
 * the 11.8 million blocks already on chain 2800 must behave bit for bit as they did.
 *
 * <p>THE NEGATIVE CONTROL IS BUILT IN, not promised. {@link
 * #belowTheArmingHeightTheHeadRegistryStillAnswers()} fails if the refusal is made unconditional;
 * {@link #whenTheAnchorIsNotArmedNOTHINGCHANGES()} fails if it is made independent of arming; {@link
 * #withTheScheduleConfiguredTheArmedHeightsAnswerAgain()} fails if the refusal is anything other
 * than a missing height-to-registry binding. And the measurement itself, {@link
 * #d2t2AtAndAboveTheArmingHeightWithNoScheduleTheAnswerIsRefusal()}, is GREEN on the unrepaired code
 * only if the fallback is restored - which is exactly the one-line edit the repair removed.
 */
public class PqRegistryHeightRefusalTest {

  /** Anchor activation height H: from here a header's Falcon certificate carries weight. */
  private static final long H = 1_000L;

  /** Height from which the staged threshold is non-zero, i.e. the fully armed regime. */
  private static final long K_AT = H + 10L;

  /** A height far above H, standing in for "a year of history above the arming height". */
  private static final long DEEP = K_AT + 5_000L;

  private static final int N = 7;

  private static final long CHAIN_ID = 220_878L;

  @TempDir private Path tmp;

  private final List<FalconPrivateKeyParameters> privateKeys = new ArrayList<>();
  private final List<Address> validators = new ArrayList<>();
  private Path genesisPath;

  /** A fixed 32-byte message, standing in for M(parent) or a committed-seal hash. */
  private static final Bytes32 MESSAGE =
      Bytes32.fromHexString("0x" + "5a".repeat(32));

  private Bytes sealByIndexZero;

  @BeforeEach
  public void setUp() throws Exception {
    // AERE REGISTRY BINDING (2026-08-06): v2, proof-bound, bound at H. See PqV2Fixture for why the
    // addresses are derived from real secp256k1 keys and can no longer be spelled 0xA00+i.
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

    genesisPath = tmp.resolve("genesis-d2.json");
    Files.writeString(genesisPath, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesisPath.toAbsolutePath().toString());

    // A genuine Falcon-512 signature by index 0 over MESSAGE. Everything below asks one question of
    // it: at which heights does the node agree that this is index 0's signature.
    final FalconSigner signer = new FalconSigner();
    signer.init(true, privateKeys.get(0));
    sealByIndexZero = Bytes.wrap(signer.generateSignature(MESSAGE.toArray()));

    resetFalconSingleton();
    // ARMED at H. On the live fleet aere.pq.anchorBlock is unset and this whole file's subject
    // does not exist; see whenTheAnchorIsNotArmedNOTHINGCHANGES.
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0, K_AT, 3), OptionalInt.empty(), false));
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
  // 0. The fixture itself. Without this, a green run below could mean the registry never loaded.
  // -------------------------------------------------------------------------------------------

  @Test
  public void baselineTheFixtureIsGenesisAnchoredAndTheSealIsGENUINE() {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.genesisAnchored())
        .describedAs("the fixture must load a GENESIS-ANCHORED registry, or nothing here means anything")
        .isTrue();
    assertThat(pqc.addressBound()).isTrue();
    assertThat(pqc.verify(0, MESSAGE, sealByIndexZero))
        .describedAs("the seal must be a REAL Falcon signature under the head registry")
        .isTrue();
  }

  // -------------------------------------------------------------------------------------------
  // 1. THE MEASUREMENT. Chain 2800 as it stands: armed, and no pqRegistryHash anywhere.
  // -------------------------------------------------------------------------------------------

  @Test
  public void d2t2AtAndAboveTheArmingHeightWithNoScheduleTheAnswerIsRefusal() {
    final FalconSealSupport pqc = FalconSealSupport.instance();

    // No schedule was ever loaded: verifyRegistryBindingOrAbort has not run, which is the state of
    // every node on chain 2800 today, because config.pqRegistryHash is in no genesis this fleet
    // runs (measured 2026-08-05: a search across every deployment and monitoring configuration we
    // hold returns nothing).
    assertThat(pqc.verifyAtHistoric(H, 0, MESSAGE, sealByIndexZero))
        .describedAs(
            "T2: at the arming height itself, a node with no height-to-registry binding must "
                + "REFUSE. Before 2026-08-06 it answered from the registry in force at the HEAD, "
                + "so one key rotation made every block above H unverifiable while the node "
                + "reported success")
        .isFalse();

    assertThat(pqc.verifyAtHistoric(DEEP, 0, MESSAGE, sealByIndexZero))
        .describedAs("and the same, far above the arming height")
        .isFalse();

    assertThat(pqc.addressForIndexAtHistoric(DEEP, 0))
        .describedAs(
            "the address half must refuse identically: PqAnchorSealsRule refuses an index it "
                + "cannot bind, and a bound-by-guess address is worse than an unbound one")
        .isNull();
  }

  // -------------------------------------------------------------------------------------------
  // 2. Negative control: the refusal is HEIGHT-GATED. A rule that always refuses is not a repair.
  // -------------------------------------------------------------------------------------------

  @Test
  public void belowTheArmingHeightTheHeadRegistryStillAnswers() {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.verifyAtHistoric(H - 1L, 0, MESSAGE, sealByIndexZero))
        .describedAs(
            "one block below H nothing is being judged, so the head registry is the right answer "
                + "and the 11.8 million blocks already on chain must behave exactly as before")
        .isTrue();
    assertThat(pqc.verifyAtHistoric(0L, 0, MESSAGE, sealByIndexZero)).isTrue();
    assertThat(pqc.addressForIndexAtHistoric(H - 1L, 0)).isEqualTo(validators.get(0));
  }

  // -------------------------------------------------------------------------------------------
  // 3. Negative control: the refusal is ARMING-gated. This is the proof that the live fleet is
  //    untouched, and it is the assertion that fails first if that stops being true.
  // -------------------------------------------------------------------------------------------

  @Test
  public void whenTheAnchorIsNotArmedNOTHINGCHANGES() {
    PqAnchorProducer.useConfigForTesting(PqAnchorConfig.never(CHAIN_ID));
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.verifyAtHistoric(DEEP, 0, MESSAGE, sealByIndexZero))
        .describedAs(
            "chain 2800 today: aere.pq.anchorBlock unset, so there is no arming height, no height "
                + "is at or above it, and every answer is what it was before this repair")
        .isTrue();
    assertThat(pqc.addressForIndexAtHistoric(DEEP, 0)).isEqualTo(validators.get(0));
  }

  // -------------------------------------------------------------------------------------------
  // 4. Positive control: what the refusal is a refusal ABOUT. Configure the binding and the armed
  //    heights answer again - through the height-resolved path, not the head-registry fallback.
  // -------------------------------------------------------------------------------------------

  @Test
  public void withTheScheduleConfiguredTheArmedHeightsAnswerAgain() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    final PqRegistryHash.Registry held = PqRegistryHash.loadAuto(genesisPath);
    final String hash = PqRegistryHash.hashFor(held, CHAIN_ID);

    // The first scheduled entry sits EXACTLY at the arming height, which is the rule the epoch-list
    // design states: below H requiredHashAt is empty and the fallback is unreachable by anything
    // that decides a header.
    // AERE REGISTRY BINDING (2026-08-06): the hash above is hashFor, not hashV1, because this
    // fixture's registry is now v2 and hashes under a different domain tag. A schedule entry that
    // names the v1 number names a registry this node does not hold.
    final PqRegistryHash.Schedule schedule = scheduleFromGenesis(Map.of(H, hash));
    pqc.verifyRegistryBindingOrAbort(0L, CHAIN_ID, schedule);

    assertThat(pqc.verifyAtHistoric(DEEP, 0, MESSAGE, sealByIndexZero))
        .describedAs(
            "with the epoch bound at H and the registry held, the armed heights resolve through "
                + "the schedule. If this is false the refusal is not about a missing binding and "
                + "the measurement above proves nothing")
        .isTrue();
    assertThat(pqc.addressForIndexAtHistoric(DEEP, 0)).isEqualTo(validators.get(0));
    assertThat(pqc.verifyAtHistoric(H - 1L, 0, MESSAGE, sealByIndexZero))
        .describedAs("and below H the fallback is still the answer")
        .isTrue();
  }

  // -------------------------------------------------------------------------------------------
  // 5. The case the epoch list exists FOR: an epoch this node does not hold. Refused, and named.
  // -------------------------------------------------------------------------------------------

  @Test
  public void anEpochThisNodeDoesNotHoldIsRefusedAndNAMED() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    final PqRegistryHash.Registry held = PqRegistryHash.loadAuto(genesisPath);
    final String hash = PqRegistryHash.hashFor(held, CHAIN_ID);
    final long rotation = K_AT + 1_000L;

    // Two epochs: the one this node holds, and a rotation to a registry it was never given. This is
    // the shape of "an operator rotated a compromised key and one node did not get the file".
    final PqRegistryHash.Schedule schedule =
        scheduleFromGenesis(
            new java.util.LinkedHashMap<>(
                Map.of(H, hash, rotation, "0x" + "cd".repeat(32))));
    pqc.verifyRegistryBindingOrAbort(0L, CHAIN_ID, schedule);

    assertThat(pqc.verifyAtHistoric(rotation - 1L, 0, MESSAGE, sealByIndexZero))
        .describedAs("below the rotation this node holds the epoch and answers")
        .isTrue();
    assertThat(pqc.verifyAtHistoric(rotation, 0, MESSAGE, sealByIndexZero))
        .describedAs(
            "at the rotation the epoch is covered by NOTHING this node holds. It stops here; it "
                + "does not answer from whatever it happens to have")
        .isFalse();
    assertThat(pqc.addressForIndexAtHistoric(rotation, 0)).isNull();
  }

  // -------------------------------------------------------------------------------------------
  // Helpers.
  // -------------------------------------------------------------------------------------------

  /**
   * Build a schedule the way a node really gets one: written into a genesis file as {@code
   * config.pqRegistryHash} and parsed back. Constructing the object directly would skip the parser,
   * which is where the strictly-increasing rule lives.
   *
   * @param entries height to 0x-prefixed registry hash, in ascending order of height
   * @return the parsed schedule
   * @throws Exception when the temporary genesis cannot be written
   */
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
    final Path p = tmp.resolve("genesis-schedule-" + heights.size() + "-" + heights.get(0) + ".json");
    Files.writeString(p, sb.toString());
    return PqRegistryHash.loadScheduleFromGenesis(p);
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
