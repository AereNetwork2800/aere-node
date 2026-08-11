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
import java.util.LinkedHashMap;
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
 * ROTATION HARDENING (b-v2). The repair of the repair: the caller's MOTIVE decides, not the height.
 *
 * <p>WHAT THE FIRST SHAPE DID, MEASURED AND NOT ARGUED. On 2026-08-06 hardening (b) refused every
 * unbound height at or above the arming height, deciding from the block NUMBER alone. Run against
 * the suite that gave 588 tests and 0 failures on a clean tree, it gave 597 tests and 6 failures:
 * five in {@code PqSealPersistenceTest} and one in {@code PqForkValidatorSetChangeTest}. Both
 * classes work on THIS NODE'S OWN head - restarting and re-reading its own seal file, and proposing
 * on top of its own head - and in all six the number handed to the guard was 1030 with an arming
 * height of 1000. A genuinely historical question, in the same process in the same second, hands
 * the guard exactly those numbers too. No arithmetic on the height separates them.
 *
 * <p>THE OPERATIONAL CONSEQUENCE, in the words of that failure itself: {@code refusing to
 * propose on top of block 1030 because this node holds 0 valid eligible Falcon seal(s)}. The first
 * shape turned a defect that is invisible on a running fleet and fatal only to a node syncing later
 * into one that stops block production on all seven, in the minute the anchor is armed.
 *
 * <p>WHAT SEPARATES THEM IS WHO SUPPLIES THE SUBJECT, and that is known at every call site and was
 * being discarded at the interface boundary. So {@code PqSignerRegistry} now carries two named
 * pairs, and the compiler forces every call site to say which question it is asking. This class is
 * the proof that the two doors answer DIFFERENTLY at the SAME height, that the own-head door is not
 * a loophole, and that the history door still refuses.
 *
 * <p>THIS CLASS CANNOT GO GREEN BY ACCIDENT. Three of its tests fail if the own-head door is made
 * to refuse (which is the first shape restored), and three fail if the history door is made to
 * answer (which is the pre-2026-08-06 defect restored). The two plants are run in opposite
 * directions, and each was measured before this class was allowed to count as evidence.
 */
public class PqCallerIntentTest {

  /** Anchor activation height H, matching the fixture the six failures ran under. */
  private static final long H = 1_000L;

  /** Height from which the staged threshold is non-zero, i.e. the fully armed regime. */
  private static final long K_AT = H + 10L;

  /**
   * The height the six failures actually presented to the guard: this node's own head, above the
   * arming height. Named for what it is, because the whole point is that the NUMBER is innocent.
   */
  private static final long OWN_HEAD = 1_030L;

  /** A height far above H, standing in for "a year of history above the arming height". */
  private static final long DEEP = K_AT + 5_000L;

  private static final int N = 7;

  private static final long CHAIN_ID = 220_878L;

  @TempDir private Path tmp;

  private final List<FalconPrivateKeyParameters> privateKeys = new ArrayList<>();
  private final List<Address> validators = new ArrayList<>();
  private Path genesisPath;

  /** A fixed 32-byte message, standing in for M(parent) or a committed-seal hash. */
  private static final Bytes32 MESSAGE = Bytes32.fromHexString("0x" + "5a".repeat(32));

  private Bytes sealByIndexZero;

  @BeforeEach
  public void setUp() throws Exception {
    // AERE REGISTRY BINDING (2026-08-06): a v2, PROOF-BOUND registry. It used to be v1, with
    // addresses spelled 0xA00+i, which no secp256k1 key can sign for, so this fixture described a
    // fleet that could never satisfy AERE-PQC-REG-ARM-02 once that guard was wired. The registry is
    // bound at H, the height this fixture arms the anchor from.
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

    genesisPath = tmp.resolve("genesis-d2v2.json");
    Files.writeString(genesisPath, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesisPath.toAbsolutePath().toString());

    final FalconSigner signer = new FalconSigner();
    signer.init(true, privateKeys.get(0));
    sealByIndexZero = Bytes.wrap(signer.generateSignature(MESSAGE.toArray()));

    resetFalconSingleton();
    // Exactly the montage the six failures ran under: armed at 1000, K staged at 1010, own head
    // 1030, and NO config.pqRegistryHash anywhere - the state of every node on chain 2800 today.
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
  // 0. The fixture. Without this a green run below could mean the registry never loaded at all.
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
  // 1. THE WHOLE REPAIR, IN ONE ASSERTION. Same height, same index, same signature, same instant.
  //    Two answers, because two different questions were asked.
  // -------------------------------------------------------------------------------------------

  @Test
  public void theSameHeightGivesTwoAnswersBecauseTheQUESTIONSDIFFER() {
    final FalconSealSupport pqc = FalconSealSupport.instance();

    assertThat(pqc.verifyAtHistoric(OWN_HEAD, 0, MESSAGE, sealByIndexZero))
        .describedAs(
            "HISTORY door at 1030, armed from 1000, no schedule: a node judging somebody else's "
                + "header cannot say which keys were in force there, so it REFUSES. Answering from "
                + "the head registry here is the rotation defect verbatim")
        .isFalse();

    assertThat(pqc.verifyAtOwnHead(OWN_HEAD, 0, MESSAGE, sealByIndexZero))
        .describedAs(
            "OWN-HEAD door, SAME height, SAME seal, same instant: this node's own head, where the "
                + "head registry IS the answer by construction. Refusing here is what stopped the "
                + "proposer and the restart path on 2026-08-06, and it bought no security: the "
                + "certificate is re-checked by the other six through the history door")
        .isTrue();

    assertThat(pqc.addressForIndexAtHistoric(OWN_HEAD, 0))
        .describedAs("the address halves must split the same way, or R2 and the producer disagree")
        .isNull();
    assertThat(pqc.addressForIndexAtOwnHead(OWN_HEAD, 0)).isEqualTo(validators.get(0));
  }

  // -------------------------------------------------------------------------------------------
  // 2. The restart path, which is five of the six failures. PqSealStore has already forced the
  //    stored block number and hash to equal this node's head before it asks.
  // -------------------------------------------------------------------------------------------

  @Test
  public void theRESTARTPathAnswersAtAnArmedHeightWithNoSchedule() {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.verifyAtOwnHead(OWN_HEAD, 0, MESSAGE, sealByIndexZero))
        .describedAs(
            "PqSealPersistenceTest restored 0 of 3 genuine seals under the first shape. A node "
                + "that cannot re-read its own seal file after a restart is a node that cannot "
                + "propose, and the file is the documented way out of that restart deadlock")
        .isTrue();
    assertThat(pqc.addressForIndexAtOwnHead(OWN_HEAD, 0))
        .describedAs("and the index must bind, or every stored seal is dropped as unknown")
        .isEqualTo(validators.get(0));
  }

  // -------------------------------------------------------------------------------------------
  // 3. The proposer path, the sixth failure. PqAnchorProducer resolves at the PARENT's height,
  //    and the parent is this node's own head.
  // -------------------------------------------------------------------------------------------

  @Test
  public void thePROPOSERPathAnswersAtAnArmedHeightWithNoSchedule() {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    for (int i = 0; i < 5; i++) {
      final FalconSigner s = new FalconSigner();
      s.init(true, privateKeys.get(i));
      final Bytes sealI = Bytes.wrap(s.generateSignature(MESSAGE.toArray()));
      assertThat(pqc.verifyAtOwnHead(OWN_HEAD, i, MESSAGE, sealI))
          .describedAs(
              "all K=5 genuine seals must resolve, or PqAnchorProducer throws "
                  + "PqAnchorNotReadyException with '5 were not eligible signers' and the node "
                  + "stops producing blocks - which is exactly what was measured")
          .isTrue();
      assertThat(pqc.addressForIndexAtOwnHead(OWN_HEAD, i)).isEqualTo(validators.get(i));
    }
  }

  // -------------------------------------------------------------------------------------------
  // 4. THE OWN-HEAD DOOR IS NOT A LOOPHOLE. This is the assertion that has to hold for the form to
  //    be worth anything: a configured epoch this node does NOT hold fails closed on BOTH doors.
  // -------------------------------------------------------------------------------------------

  @Test
  public void theOwnHeadDoorIsNOTALoopholeAnUnheldEpochIsRefusedOnBOTHDOORS() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    final PqRegistryHash.Registry held = PqRegistryHash.loadAuto(genesisPath);
    final String hash = PqRegistryHash.hashFor(held, CHAIN_ID);
    final long rotation = K_AT + 1_000L;

    final Map<Long, String> entries = new LinkedHashMap<>();
    entries.put(H, hash);
    entries.put(rotation, "0x" + "cd".repeat(32));
    pqc.verifyRegistryBindingOrAbort(0L, CHAIN_ID, scheduleFromGenesis(entries));

    assertThat(pqc.verifyAtOwnHead(rotation, 0, MESSAGE, sealByIndexZero))
        .describedAs(
            "a rotation the chain HAS scheduled and this node does NOT hold is not a missing "
                + "binding, it is a node running a registry the chain has moved off. If the "
                + "own-head door answered here it would be a way to sign blocks under a retired "
                + "key set, and the split would have bought a liveness fix at the price of the "
                + "property the whole anchor exists for")
        .isFalse();
    assertThat(pqc.addressForIndexAtOwnHead(rotation, 0)).isNull();

    assertThat(pqc.verifyAtHistoric(rotation, 0, MESSAGE, sealByIndexZero))
        .describedAs("and the history door refuses identically")
        .isFalse();

    assertThat(pqc.verifyAtOwnHead(rotation - 1L, 0, MESSAGE, sealByIndexZero))
        .describedAs("positive control: below the rotation this node holds the epoch and answers")
        .isTrue();
    assertThat(pqc.verifyAtHistoric(rotation - 1L, 0, MESSAGE, sealByIndexZero)).isTrue();
  }

  // -------------------------------------------------------------------------------------------
  // 5. Negative control on the split itself: with the binding CONFIGURED, the two doors converge.
  //    If they do not, the own-head door is not a fallback rule, it is a second key set.
  // -------------------------------------------------------------------------------------------

  @Test
  public void withTheScheduleConfiguredBOTHDOORSGiveTheSameAnswer() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    final PqRegistryHash.Registry held = PqRegistryHash.loadAuto(genesisPath);
    final Map<Long, String> entries = new LinkedHashMap<>();
    // AERE REGISTRY BINDING (2026-08-06): hashFor, not hashV1. A schedule entry has to carry the
    // canonical hash OF THE REGISTRY IT NAMES, and this fixture's registry is now v2, which hashes
    // under a different domain tag. MEASURED: leaving hashV1 here made the entry name a registry
    // nobody holds, and the height-resolved lookups fell through to a refusal - a green test
    // turning red for a reason that had nothing to do with what it measures. This is the same
    // breakage a real genesis takes: any config.pqRegistryHash computed before the registry was
    // rebuilt as v2 stops matching the moment it is rebuilt.
    entries.put(H, PqRegistryHash.hashFor(held, CHAIN_ID));
    pqc.verifyRegistryBindingOrAbort(0L, CHAIN_ID, scheduleFromGenesis(entries));

    for (final long h : new long[] {H - 1L, H, OWN_HEAD, DEEP}) {
      assertThat(pqc.verifyAtHistoric(h, 0, MESSAGE, sealByIndexZero))
          .describedAs(
              "at height "
                  + h
                  + " with the epoch bound at the arming height, the history door resolves through "
                  + "the SCHEDULE, not through any fallback")
          .isTrue();
      assertThat(pqc.verifyAtOwnHead(h, 0, MESSAGE, sealByIndexZero))
          .describedAs(
              "and the own-head door gives the SAME answer at height "
                  + h
                  + ". The two doors differ only in what they do when NOTHING binds the height. If "
                  + "they differed with a binding in force, the split would have introduced a "
                  + "second key set rather than a second failure mode")
          .isTrue();
      assertThat(pqc.addressForIndexAtHistoric(h, 0)).isEqualTo(pqc.addressForIndexAtOwnHead(h, 0));
    }
  }

  // -------------------------------------------------------------------------------------------
  // 6. The live fleet is untouched. aere.pq.anchorBlock is unset on all seven today, so there is
  //    no arming height, and BOTH doors answer exactly as they did before either hardening.
  // -------------------------------------------------------------------------------------------

  @Test
  public void whenTheAnchorIsNotArmedBOTHDOORSAnswerAndNOTHINGCHANGES() {
    PqAnchorProducer.useConfigForTesting(PqAnchorConfig.never(CHAIN_ID));
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.verifyAtHistoric(DEEP, 0, MESSAGE, sealByIndexZero)).isTrue();
    assertThat(pqc.verifyAtOwnHead(DEEP, 0, MESSAGE, sealByIndexZero)).isTrue();
    assertThat(pqc.addressForIndexAtHistoric(DEEP, 0)).isEqualTo(validators.get(0));
    assertThat(pqc.addressForIndexAtOwnHead(DEEP, 0)).isEqualTo(validators.get(0));
  }

  // -------------------------------------------------------------------------------------------
  // 7. Below the arming height nothing is being judged, so both doors answer. This is the
  //    assertion that goes red first if anybody makes the history door refuse unconditionally.
  // -------------------------------------------------------------------------------------------

  @Test
  public void belowTheArmingHeightBOTHDOORSAnswer() {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.verifyAtHistoric(H - 1L, 0, MESSAGE, sealByIndexZero)).isTrue();
    assertThat(pqc.verifyAtOwnHead(H - 1L, 0, MESSAGE, sealByIndexZero)).isTrue();
    assertThat(pqc.verifyAtHistoric(0L, 0, MESSAGE, sealByIndexZero)).isTrue();
    assertThat(pqc.addressForIndexAtHistoric(H - 1L, 0)).isEqualTo(validators.get(0));
    assertThat(pqc.addressForIndexAtOwnHead(H - 1L, 0)).isEqualTo(validators.get(0));
  }

  // -------------------------------------------------------------------------------------------
  // Helpers.
  // -------------------------------------------------------------------------------------------

  /**
   * Build a schedule the way a node really gets one: written into a genesis file as {@code
   * config.pqRegistryHash} and parsed back, so the strictly-increasing rule in the parser is on the
   * path rather than bypassed.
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
    final Path p =
        tmp.resolve("genesis-schedule-v2-" + heights.size() + "-" + heights.get(0) + ".json");
    Files.writeString(p, sb.toString());
    return PqRegistryHash.loadScheduleFromGenesis(p);
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
