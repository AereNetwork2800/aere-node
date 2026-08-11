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
import static org.assertj.core.api.Assertions.assertThatCode;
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
import java.util.OptionalInt;

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE SIGNED HEIGHT. THE SILENT DEFERRAL, and it is the worst of the three because nothing shows
 * it.
 *
 * <p>WHAT IS SUPPOSED TO BE TRUE. Every row of a v2 registry carries two signatures - a Falcon
 * possession proof and an ECDSA claim by that validator's own consensus key - and BOTH sign the bind
 * height ({@code PqRegistryBinding.bindingPreimage}). A registry put in force from block B is
 * therefore every one of those validators stating that B is the height they agreed to.
 *
 * <p>WHAT WAS ACTUALLY TRUE UNTIL THIS FILE. {@code bindHeight} was never compared with the {@code
 * block} of the schedule entry that puts the registry in force. Not anywhere. The two numbers had
 * been in the same lexical scope ever since the schedule became height-indexed, and were never put
 * on the same expression.
 *
 * <p>WHY THE HASH DOES NOT CATCH IT, which is the part that makes this invisible rather than merely
 * missing. {@code bindHeight} is INSIDE the v2 pre-image, so it is covered by the hash - and that is
 * exactly why the comparison looks unnecessary. But the enforcement is hash against hash: the
 * required hash comes from genesis and the computed hash comes from the file, and a file signed for
 * 40 and scheduled from 70 reproduces its own hash perfectly. Both sides agree, and neither side
 * ever mentions a height. {@link #theHashMATCHESWhichIsWhyNobodyEverSawThis()} measures precisely
 * that, and it is the assertion that makes the rest of this file mean something.
 *
 * <p>MEASURED ON A NETWORK OF SEVEN, 2026-08-06, scenario C2: the arming height moved from 40 to 70
 * with the proofs left signed for 40. Seven of seven nodes started, the chain ran to head 95,
 * agreement was 7 of 7, ZERO errors and ZERO refusals - while the offline tool, on the same files,
 * said RED. The node and the tool disagreed and nothing put them face to face.
 *
 * <p>WHAT IT BUYS SOMEBODY WHO SHOULD NOT HAVE IT: moving the activation day costs 14 fresh
 * validator signatures if this is checked and ZERO if it is not.
 *
 * <p>THE RULE CHOSEN, and why it is the correct one rather than merely a working one:
 *
 * <ul>
 *   <li>A proof-bound registry that reproduces the hash of schedule entry E must declare {@code
 *       bindHeight == E.block}. Enforced ({@code AERE-PQC-REG-BIND-08}). Both numbers come from
 *       genesis and the file, and genesis is the one document all seven nodes hold byte-identically,
 *       so this comparison is backed by the same agreement consensus already rests on.
 *   <li>NOT refused: a registry enforced from a FUTURE height. The comparison is against the
 *       ENTRY'S block, never against the chain head, so an entry scheduled a year out is untouched -
 *       {@link #aRegistryScheduledFarInTheFutureIsNOTRefused()}.
 *   <li>NOT refused: a schedule with several epochs. Each entry is compared against the registry
 *       that reproduces ITS hash, one pair at a time - {@link #twoEpochsEachSignedForItsOwnHeightAreFINE()}.
 *   <li>NOT touched: v1 registries. They carry no signatures over any height, {@code bindHeight} is
 *       -1, and the condition is gated on {@code proofBound()} - {@link #aV1RegistryIsNOTJudgedByThisRuleAtAll()}.
 *   <li>An entry no held file reproduces stays UNCOVERED, which is a different condition with a
 *       different message. It is not compared - {@link #anUncoveredEntryIsNotAMisboundOne()}.
 * </ul>
 *
 * <p>AND THE HALF THAT CANNOT BE ENFORCED, written as a limitation and not as a to-do. {@code
 * aere.pq.anchorBlock} is a system property set per node; it is in no genesis. The seven validators'
 * agreement on an arming height therefore CANNOT be enforced by code running on one node - only
 * DETECTED, which is {@code AERE-PQC-REG-BIND-09} and {@link
 * #armingAtAHeightNobodySignedForIsREFUSEDLocally()}. Enforcement would require the height to move
 * into genesis, which is a change to the chain and not to this class.
 *
 * <p>KEYS. Every key here is generated in memory by {@link PqV2Fixture} and never written outside a
 * JUnit temporary directory.
 */
public class PqSignedHeightTest {

  /** The height the fleet actually signed its registry for. */
  private static final long SIGNED = 40L;

  /** The height somebody moved the activation to, without asking anybody to sign again. */
  private static final long MOVED = 70L;

  private static final int N = 7;

  private static final long CHAIN_ID = 220_878L;

  @TempDir private Path tmp;

  private Path signedForForty;
  private String hashOfSignedForForty;

  @BeforeEach
  public void setUp() throws Exception {
    signedForForty = writeRegistry("signed-for-40.properties", SIGNED);
    hashOfSignedForForty =
        PqRegistryHash.hashFor(PqRegistryHash.loadAuto(signedForForty), CHAIN_ID);
    System.setProperty("aere.falcon.registry", signedForForty.toAbsolutePath().toString());
    resetFalconSingleton();
    PqAnchorProducer.useConfigForTesting(null);
  }

  @AfterEach
  public void tearDown() throws Exception {
    System.clearProperty("aere.falcon.registry");
    System.clearProperty(FalconSealSupport.PROPERTY_REGISTRY_HISTORY);
    resetFalconSingleton();
    PqAnchorProducer.useConfigForTesting(null);
  }

  // -------------------------------------------------------------------------------------------
  // 0. WHY NOBODY SAW IT. The hash agrees. If this assertion ever fails, the defect described in
  //    this file did not exist and everything below is theatre.
  // -------------------------------------------------------------------------------------------

  @Test
  public void theHashMATCHESWhichIsWhyNobodyEverSawThis() throws Exception {
    final PqRegistryHash.Registry r = PqRegistryHash.loadAuto(signedForForty);
    assertThat(r.proofBound()).isTrue();
    assertThat(r.bindHeight()).isEqualTo(SIGNED);

    // The schedule puts this file in force from 70. The file was signed for 40. The hash the
    // schedule requires and the hash the file computes are THE SAME NUMBER, because bindHeight sits
    // inside the pre-image and travels with the file. Hash-against-hash can never see this.
    final PqRegistryHash.Schedule moved = schedule(Map.of(MOVED, hashOfSignedForForty));
    assertThat(PqRegistryHash.requiredHashAt(moved, MOVED).orElseThrow().hash())
        .describedAs(
            "the required hash and the computed hash agree perfectly while the heights differ by "
                + "30 blocks. That agreement IS the defect")
        .isEqualToIgnoringCase(PqRegistryHash.hashFor(r, CHAIN_ID));
  }

  // -------------------------------------------------------------------------------------------
  // 1. THE MEASUREMENT, repaired: the two numbers are now put side by side and the node refuses.
  // -------------------------------------------------------------------------------------------

  @Test
  public void aRegistryScheduledAtAHeightItWasNotSignedForIsREFUSED() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();

    assertThatThrownBy(
            () ->
                pqc.verifyRegistryBindingOrAbort(
                    MOVED + 25L, CHAIN_ID, schedule(Map.of(MOVED, hashOfSignedForForty))))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-08")
        // The message must carry BOTH numbers and name the field, or it is useless at 3am.
        .hasMessageContaining("bindHeight")
        .hasMessageContaining("in force FROM BLOCK " + MOVED)
        .hasMessageContaining("bindHeight=" + SIGNED)
        .hasMessageContaining("14 fresh validator signatures");
  }

  @Test
  public void andItIsRefusedEVENWHENTheMovedHeightIsStillAhead() throws Exception {
    // The whole hazard of a deferral is that it is invisible until the day arrives. Catching it only
    // once the chain has reached the height would be catching it at the halt, which is the thing
    // being repaired. Chain head is far below the moved entry here.
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThatThrownBy(
            () ->
                pqc.verifyRegistryBindingOrAbort(
                    0L, CHAIN_ID, schedule(Map.of(MOVED, hashOfSignedForForty))))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-08");
  }

  // -------------------------------------------------------------------------------------------
  // 2. NEGATIVE CONTROLS. The rule must refuse the moved height and NOTHING ELSE.
  // -------------------------------------------------------------------------------------------

  @Test
  public void theSameFileAtTheHeightItWASSignedForStarts() throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(
            pqc.verifyRegistryBindingOrAbort(
                SIGNED + 25L, CHAIN_ID, schedule(Map.of(SIGNED, hashOfSignedForForty))))
        .describedAs(
            "identical file, identical hash, identical everything except the one number this rule "
                + "is about. If this refuses too, the rule is a wedge and not a guard")
        .isEqualTo(PqRegistryHash.GateState.MATCH);
  }

  @Test
  public void aRegistryScheduledFarInTheFutureIsNOTRefused() throws Exception {
    // A registry staged for an activation a year out: signed for that height, scheduled at that
    // height, chain head nowhere near it. The comparison is entry-block against bindHeight and never
    // against the chain head, so this is untouched.
    final long future = 12_000_000L;
    final Path staged = writeRegistry("staged.properties", future);
    final String h = PqRegistryHash.hashFor(PqRegistryHash.loadAuto(staged), CHAIN_ID);
    System.setProperty("aere.falcon.registry", staged.toAbsolutePath().toString());
    resetFalconSingleton();
    final FalconSealSupport pqc = FalconSealSupport.instance();

    assertThat(pqc.verifyRegistryBindingOrAbort(1_000L, CHAIN_ID, schedule(Map.of(future, h))))
        .isEqualTo(PqRegistryHash.GateState.NOT_ENFORCED_BELOW_FIRST_HEIGHT);
  }

  @Test
  public void twoEpochsEachSignedForItsOwnHeightAreFINE() throws Exception {
    final Path second = writeRegistry("epoch-two.properties", MOVED);
    final String hSecond = PqRegistryHash.hashFor(PqRegistryHash.loadAuto(second), CHAIN_ID);
    System.setProperty(
        FalconSealSupport.PROPERTY_REGISTRY_HISTORY, second.toAbsolutePath().toString());
    final FalconSealSupport pqc = FalconSealSupport.instance();

    final Map<Long, String> both = new LinkedHashMap<>();
    both.put(SIGNED, hashOfSignedForForty);
    both.put(MOVED, hSecond);

    assertThat(pqc.verifyRegistryBindingOrAbort(MOVED + 25L, CHAIN_ID, schedule(both)))
        .describedAs(
            "a multi-epoch schedule is the normal shape after a rotation. Each entry is judged "
                + "against the file that reproduces ITS hash, so several epochs are several "
                + "independent comparisons and not one blanket")
        .isEqualTo(PqRegistryHash.GateState.MATCH);
  }

  @Test
  public void aV1RegistryIsNOTJudgedByThisRuleAtAll() throws Exception {
    // No proofs, therefore no signature over any height, therefore no height to disagree with.
    // bindHeight is -1 here and would mismatch every entry there is; the gate on proofBound() is
    // what keeps a v1 fleet from being refused by a rule about signatures it never made.
    final Path v1 = writeV1Registry("legacy.properties");
    final PqRegistryHash.Registry r = PqRegistryHash.loadAuto(v1);
    assertThat(r.proofBound()).isFalse();
    assertThat(r.bindHeight()).isNegative();

    final String h = PqRegistryHash.hashFor(r, CHAIN_ID);
    final PqRegistryHash.RegistrySet set =
        PqRegistryHash.buildSet(schedule(Map.of(MOVED, h)), List.of(r), CHAIN_ID);

    assertThat(set.misbound())
        .describedAs("a v1 registry can never be misbound, because it never bound itself to a height")
        .isEmpty();
    assertThat(set.forEntryBlock(MOVED)).isSameAs(r);
  }

  @Test
  public void anUncoveredEntryIsNotAMisboundOne() throws Exception {
    // An entry whose hash nothing held reproduces is a MISSING file, which an operator legitimately
    // has. It must not be reported as a signed-height mismatch: different mistake, different fix.
    final Map<Long, String> both = new LinkedHashMap<>();
    both.put(SIGNED, hashOfSignedForForty);
    both.put(MOVED + 1_000L, "cd".repeat(32));
    final PqRegistryHash.RegistrySet set =
        PqRegistryHash.buildSet(
            schedule(both), List.of(PqRegistryHash.loadAuto(signedForForty)), CHAIN_ID);

    assertThat(set.misbound()).isEmpty();
    assertThat(set.uncoveredEntryBlocks()).containsExactly(MOVED + 1_000L);
  }

  // -------------------------------------------------------------------------------------------
  // 3. THE LOCAL HALF. Arming at a height nobody signed for: detected, and honestly labelled.
  // -------------------------------------------------------------------------------------------

  @Test
  public void armingAtAHeightNobodySignedForIsREFUSEDLocally() throws Exception {
    // The schedule is coherent - the file is signed for 40 and scheduled from 40 - and the ANCHOR
    // has been moved to 70 on this node alone. Nothing in genesis constrains aere.pq.anchorBlock, so
    // this can only be caught where both values are in one hand, which is here.
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, MOVED, Map.of(MOVED, 3), OptionalInt.empty(), false));
    resetFalconSingleton();
    final FalconSealSupport pqc = FalconSealSupport.instance();

    assertThatThrownBy(
            () ->
                pqc.verifyRegistryBindingOrAbort(
                    SIGNED + 5L, CHAIN_ID, schedule(Map.of(SIGNED, hashOfSignedForForty))))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-09")
        .hasMessageContaining("aere.pq.anchorBlock = " + MOVED)
        .hasMessageContaining("config.pqRegistryHash heights = [" + SIGNED + "]")
        // The honest limitation has to be IN the message, or an operator will read this as a
        // consensus guarantee it is not.
        .hasMessageContaining("DETECTION on this node only")
        .hasMessageContaining("all seven nodes and in the same change");
  }

  @Test
  public void armingExactlyAtAScheduledHeightSTARTS() throws Exception {
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, SIGNED, Map.of(SIGNED, 3), OptionalInt.empty(), false));
    resetFalconSingleton();
    final FalconSealSupport pqc = FalconSealSupport.instance();

    assertThat(
            pqc.verifyRegistryBindingOrAbort(
                SIGNED + 5L, CHAIN_ID, schedule(Map.of(SIGNED, hashOfSignedForForty))))
        .describedAs(
            "the positive half, and it is the expensive one: a gate that refuses every armed node "
                + "is not a gate")
        .isEqualTo(PqRegistryHash.GateState.MATCH);
  }

  @Test
  public void anUNARMEDNodeIsNeverAskedTheQuestion() throws Exception {
    // Chain 2800 as it stands: aere.pq.anchorBlock unset. The arming-height comparison must not
    // even be reachable, whatever the schedule says.
    PqAnchorProducer.useConfigForTesting(PqAnchorConfig.never(CHAIN_ID));
    resetFalconSingleton();
    final FalconSealSupport pqc = FalconSealSupport.instance();

    assertThatCode(
            () ->
                pqc.verifyRegistryBindingOrAbort(
                    SIGNED + 5L, CHAIN_ID, schedule(Map.of(SIGNED, hashOfSignedForForty))))
        .doesNotThrowAnyException();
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
      b.append(i).append(".addr=").append(PqV2Fixture.address(i).toHexString()).append('\n');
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

  private Path writeV1Registry(final String name) throws IOException {
    final StringBuilder b = new StringBuilder();
    b.append("count=").append(N).append('\n');
    for (int i = 0; i < N; i++) {
      b.append(i).append('=').append(hex(PqV2Fixture.publicKey(i))).append('\n');
      b.append(i).append(".addr=").append(PqV2Fixture.address(i).toHexString()).append('\n');
    }
    final Path f = tmp.resolve(name);
    Files.writeString(f, b.toString(), StandardCharsets.UTF_8);
    return f;
  }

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
    final Path p = tmp.resolve("genesis-db-" + heights.size() + "-" + heights.get(0) + ".json");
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
