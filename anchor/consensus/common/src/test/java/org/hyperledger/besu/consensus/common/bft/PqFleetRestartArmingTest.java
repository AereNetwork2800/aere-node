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

import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import org.apache.tuweni.bytes.Bytes;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.pqc.crypto.falcon.FalconKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator;
import org.bouncycastle.pqc.crypto.falcon.FalconParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPublicKeyParameters;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * D-140. THE FLEET-RESTART DEADLOCK, AND THE STATE MACHINE THE REPAIR MOVES.
 *
 * <p>MEASURED FIRST, ON A NETWORK, NOT ASSUMED. The full activation rehearsal on a seven-node test
 * network (repetitie-activare-2026-08-05) found that with the anchor armed at K&gt;0 a SIMULTANEOUS
 * restart of every validator stops the chain for good. The node said it verbatim: "refusing to
 * propose ... holds 0 valid eligible Falcon seal(s) ... threshold is 3", over "Attachment stays OFF
 * (fail-safe)".
 *
 * <p>THE CIRCLE. {@code activateLateAnchor()} used to be reachable from exactly one place, {@code
 * FalconSealValidationRule.tryActivateLateAnchor}, which runs only while a block is being IMPORTED.
 * After a fleet restart no block is imported, because nobody proposes. So {@code lateActivated}
 * stays false, {@link FalconSealSupport#attachmentArmed(long)} answers false, no seal is attached,
 * no certificate reaches K, and nobody can propose. Seals come from Commits, Commits come from
 * proposals, proposals need seals. With K=0 the chain heals itself. With K&gt;0 it never does.
 *
 * <p>WHAT THIS CLASS MEASURES, and it is the state machine the repair moves, not a paraphrase of
 * it. The repair (QbftBesuControllerBuilder, marker "AERE BLOCAJ-REPORNIRE") adds a SECOND caller of
 * the SAME method at startup, reading the SAME contract slot 0 out of the chain-head world state.
 * So the question that decides whether the repair can work is exactly: does calling {@code
 * activateLateAnchor} with the on-chain hash, with no block imported and no other stimulus, turn
 * {@code attachmentArmed()} from false to true. Below, it does.
 *
 * <ol>
 *   <li>{@link #restartedFleetIsNotArmedAndDoesNotHealWithTime()} - the deadlock state itself. A
 *       node whose late anchor is PENDING is past its attachment height and still refuses to
 *       attach, at that height and at every height after it. Nothing in the process flips it.
 *   <li>{@link #activatingFromTheChainHeadArmsAttachment()} - the repair's mechanism. One call with
 *       the on-chain hash, and attachment is armed. This is the ONLY thing the startup code adds.
 *   <li>{@link #aWrongOnChainHashLeavesAttachmentOffAndIsTerminal()} - THE NEGATIVE CONTROL. If the
 *       hash does not match, activation must FAIL and attachment must stay OFF: the repair must not
 *       have bought liveness by weakening the tamper check. It also stays terminally failed, so a
 *       later correct hash does not resurrect it.
 *   <li>{@link #activationIsIdempotentAcrossRepeatedStartupCalls()} - the scope control. The
 *       startup call and the import-path call can both fire in one process; the second must be a
 *       no-op rather than a second registry load.
 *   <li>{@link #aGenesisAnchoredNodeIsArmedImmediatelyAfterRestart()} - the rehearsal's own
 *       stimulus replayed against THIS tree, and it does not fail the way the network did. Read its
 *       javadoc: the rehearsal binary predates D-078, and the line it logged came from a condition
 *       this tree no longer contains.
 * </ol>
 *
 * <p>NOT MEASURED here, and named so it is not read as covered: that a real Besu process reads slot
 * 0 out of a real chain-head world state (that is world-state plumbing in the app module, and the
 * rehearsal network is the instrument for it), and that seven live nodes recover from a real
 * simultaneous restart with this binary. This class measures the decision the deadlock hinges on.
 */
// The D-140 label is our internal finding id. It names a fact about this
// code, not anything outside it.
public class PqFleetRestartArmingTest {

  /**
   * Fleet size for THIS fixture. Not a statement about any live network: the 2026-08-05 decision
   * to stay at seven was reversed, and the set has been nine since 2026-08-12. Seven is kept here
   * because it is the size at which the margin arithmetic this class exercises is tightest.
   */
  private static final int N = 7;

  /** Height at which the anchor contract is expected to be observable. */
  private static final long OBSERVE = 1_000L;

  /** Seal-attachment height, at or after OBSERVE. */
  private static final long ATTACH = 1_200L;

  /** A chain head well past the attachment height: this is what a restart comes back to. */
  private static final long HEAD = 5_000L;

  private static final String ANCHOR_ADDRESS = "0x0000000000000000000000000000000000000fa1";

  @TempDir private Path tmp;

  /** keccak256 over (addr20 || pk) for every index in order: what the anchor contract holds. */
  private String onChainHash;

  /** The same registry, spelled as a GENESIS-anchored manifest (the rehearsal's own shape). */
  private Path genesisPath;

  @BeforeEach
  public void setUp() throws Exception {
    // DATED 2026-08-20. This class never arms the certificate anchor, but FalconSealSupport's
    // constructor consults it (anchorArmedFrom() -> PqAnchorProducer.config(), a per-JVM cache):
    // a neighbouring test class that leaves an ARMED anchor config cached in this JVM turns every
    // proof-less fixture below into an AERE-PQC-REG-ARM-02 refusal. Measured on the production
    // tree that day: this class ALONE 5/5 green, inside the full suite the same 5 red, identical
    // sources -- the 2026-08-11 order-luck lesson verbatim ("clearing the properties does not
    // clear the caches"). The defence belongs to the consumer: start from an unarmed anchor,
    // cache and properties both.
    for (final String p : System.getProperties().stringPropertyNames()) {
      if (p.startsWith("aere.pq.")) {
        System.clearProperty(p);
      }
    }
    org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.useConfigForTesting(
        null);
    resetFalconSingleton();

    final SecureRandom rnd = SecureRandomProvider.createSecureRandom();
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest = new StringBuilder("{\"count\":").append(N);
    final StringBuilder genesis =
        new StringBuilder("{\"config\":{\"aereFalconRegistry\":{\"count\":").append(N);
    for (int i = 0; i < N; i++) {
      final FalconKeyPairGenerator gen = new FalconKeyPairGenerator();
      gen.init(new FalconKeyGenerationParameters(rnd, FalconParameters.falcon_512));
      final AsymmetricCipherKeyPair kp = gen.generateKeyPair();
      final FalconPublicKeyParameters pub = (FalconPublicKeyParameters) kp.getPublic();
      final FalconPrivateKeyParameters priv = (FalconPrivateKeyParameters) kp.getPrivate();
      final Address addr = Address.fromHexString(String.format("0x%040x", 0xA00 + i));

      // The pre-image is accumulated in lockstep with the manifest text, exactly the way a real
      // anchoring transaction is built, so the hash below is not copied out of the code under test.
      final byte[] addrBytes = addr.getBytes().toArray();
      kd.update(addrBytes, 0, addrBytes.length);
      kd.update(pub.getH(), 0, pub.getH().length);

      final String entry =
          ",\""
              + i
              + "\":{\"addr\":\""
              + addr.toHexString()
              + "\",\"pk\":\""
              + Bytes.wrap(pub.getH()).toHexString()
              + "\"}";
      manifest.append(entry);
      genesis.append(entry);

      if (i == 0) {
        // This node is validator 0 and HOLDS a signing key, otherwise attachment is off for a
        // reason that has nothing to do with the deadlock and the measurement would be vacuous.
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
                + Bytes.wrap(pub.getH()).toHexString()
                + "\n");
        System.setProperty("aere.falcon.key", key0.toAbsolutePath().toString());
      }
    }
    manifest.append("}");

    final byte[] digest = new byte[32];
    kd.doFinal(digest, 0);
    onChainHash = Bytes.wrap(digest).toUnprefixedHexString();

    final Path manifestPath = tmp.resolve("falcon-late-manifest.json");
    Files.writeString(manifestPath, manifest.toString());

    // Same seven entries, anchored the way the rehearsal network anchored them: in genesis, with
    // the hash committed in the anchor contract's slot 0 through alloc storage.
    genesis
        .append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x")
        .append(onChainHash)
        .append("\"}}}}");
    genesisPath = tmp.resolve("genesis-registry.json");
    Files.writeString(genesisPath, genesis.toString());

    System.setProperty("aere.falcon.manifest", manifestPath.toAbsolutePath().toString());
    System.setProperty("aere.falcon.anchor.address", ANCHOR_ADDRESS);
    System.setProperty("aere.falcon.anchor.block", Long.toString(OBSERVE));
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.validatorCount", Integer.toString(N));
  }

  @AfterEach
  public void tearDown() throws Exception {
    for (final String p :
        new String[] {
          "aere.falcon.manifest",
          "aere.falcon.genesis",
          "aere.falcon.key",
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
  // 1. The deadlock state, stated as a property.
  // -------------------------------------------------------------------------------------------

  @Test
  public void restartedFleetIsNotArmedAndDoesNotHealWithTime() {
    final FalconSealSupport pqc = FalconSealSupport.instance();

    assertThat(pqc.lateAnchorPending())
        .describedAs(
            "fixture control: the late-anchor manifest must LOAD and stay PENDING, or every "
                + "assertion below is about a registry that was never configured")
        .isTrue();
    assertThat(pqc.lateAnchored()).isFalse();
    assertThat(pqc.lateAnchorFailed()).isFalse();
    assertThat(pqc.signingEnabled())
        .describedAs("fixture control: this node holds a Falcon key, so attachment is not off for "
            + "the trivial reason")
        .isTrue();
    assertThat(pqc.attachBlock()).isEqualTo(ATTACH);

    // This IS the post-restart state: the process has just started, the chain head is far past the
    // attachment height, and no block has been imported because nobody has proposed one.
    assertThat(pqc.attachmentArmed(HEAD))
        .describedAs(
            "the measured deadlock: attachment height long since passed, registry still pending, "
                + "so no seal is attached and no certificate can ever reach K")
        .isFalse();

    // And it does not heal. Time, and blocks that are never imported, change nothing.
    for (long n = HEAD; n <= HEAD + 10_000L; n += 1_000L) {
      assertThat(pqc.attachmentArmed(n))
          .describedAs("still not armed at height %s; nothing in the process flips it", n)
          .isFalse();
    }
    assertThat(pqc.registrySize())
        .describedAs("the registry is EMPTY while pending, which is why a seal cannot verify either")
        .isZero();
  }

  // -------------------------------------------------------------------------------------------
  // 2. The repair's mechanism: the SECOND caller, the one startup adds.
  // -------------------------------------------------------------------------------------------

  @Test
  public void activatingFromTheChainHeadArmsAttachment() {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.attachmentArmed(HEAD)).isFalse();

    // Exactly what the startup repair does: hand over the 32-byte value read from the anchor
    // contract's slot 0 in the CHAIN-HEAD world state. No block is imported anywhere here.
    final boolean activated = pqc.activateLateAnchor(onChainHash);

    assertThat(activated).isTrue();
    assertThat(pqc.lateAnchored()).isTrue();
    assertThat(pqc.lateAnchorPending()).isFalse();
    assertThat(pqc.registrySize()).isEqualTo(N);
    assertThat(pqc.addressBound())
        .describedAs("the activated registry must bind every index to an address, or a seal cannot "
            + "be resolved to a signer")
        .isTrue();
    assertThat(pqc.attachmentArmed(HEAD))
        .describedAs(
            "THE REPAIR: one activation from chain-head state arms attachment, so a restarted "
                + "validator emits Falcon-carrying Commits again, certificates reach K, and a "
                + "proposer can propose. This is the edge the deadlock needed and did not have.")
        .isTrue();
  }

  // -------------------------------------------------------------------------------------------
  // 3. THE NEGATIVE CONTROL. The repair must not have bought liveness by weakening the check.
  // -------------------------------------------------------------------------------------------

  @Test
  public void aWrongOnChainHashLeavesAttachmentOffAndIsTerminal() {
    final FalconSealSupport pqc = FalconSealSupport.instance();

    // One flipped nibble: a tampered anchor, or a wrong manifest shipped to this node.
    final char first = onChainHash.charAt(0);
    final String wrong = (first == '0' ? '1' : '0') + onChainHash.substring(1);
    assertThat(wrong).isNotEqualTo(onChainHash).hasSize(64);

    assertThat(pqc.activateLateAnchor(wrong))
        .describedAs("a mismatching anchor must NOT activate the registry")
        .isFalse();
    assertThat(pqc.lateAnchored()).isFalse();
    assertThat(pqc.lateAnchorFailed())
        .describedAs("and the mismatch must be TERMINAL, not merely 'not yet'")
        .isTrue();
    assertThat(pqc.registrySize())
        .describedAs("the registry stays EMPTY: fail-closed, not fail-open")
        .isZero();
    assertThat(pqc.attachmentArmed(HEAD))
        .describedAs(
            "attachment stays OFF after a failed activation. If this were true, the startup repair "
                + "would have turned a tamper detection into an arming path.")
        .isFalse();

    // And the correct hash afterwards does not resurrect it: a node that has seen a tampered anchor
    // stays refused, which is the same fail-closed rule the import path already had.
    assertThat(pqc.activateLateAnchor(onChainHash)).isFalse();
    assertThat(pqc.attachmentArmed(HEAD)).isFalse();
  }

  // -------------------------------------------------------------------------------------------
  // 4. Scope control: two callers now exist in one process.
  // -------------------------------------------------------------------------------------------

  @Test
  public void activationIsIdempotentAcrossRepeatedStartupCalls() {
    final FalconSealSupport pqc = FalconSealSupport.instance();

    assertThat(pqc.activateLateAnchor(onChainHash)).isTrue();
    final int afterFirst = pqc.registrySize();

    // The startup call has fired; the import path fires too, on the first block that arrives.
    assertThat(pqc.activateLateAnchor(onChainHash)).isTrue();
    assertThat(pqc.registrySize()).isEqualTo(afterFirst).isEqualTo(N);
    assertThat(pqc.attachmentArmed(HEAD)).isTrue();

    // Even a garbage hash after activation cannot un-arm it: activation is a one-way latch, so a
    // second reader with a stale view cannot disarm a fleet that is already sealing.
    assertThat(pqc.activateLateAnchor("00".repeat(32))).isTrue();
    assertThat(pqc.lateAnchorFailed()).isFalse();
    assertThat(pqc.attachmentArmed(HEAD)).isTrue();
  }

  // -------------------------------------------------------------------------------------------
  // 5. The rehearsal's OWN stimulus, replayed against THIS tree. Read the note before trusting it.
  // -------------------------------------------------------------------------------------------

  /**
   * The seven-node rehearsal ran a GENESIS-anchored registry, and the line it logged after the
   * simultaneous restart was the COVERAGE one: "no validator set has been observed yet, so registry
   * COVERAGE cannot be proven. Attachment stays OFF (fail-safe)". That condition does not exist in
   * this tree: {@code grep} for it returns nothing, because D-078 (2026-08-02) removed the fleet
   * question from the per-commit gate. The rehearsal binary was built from the 2026-08-01 tree,
   * which still had it.
   *
   * <p>So this test states what is true HERE: a genesis-anchored node, freshly constructed, with no
   * validator set observed and no block imported, IS armed. The rehearsal's measured deadlock is
   * closed for the genesis-anchored path by a repair that already landed - and NOT by the startup
   * repair this class is about.
   *
   * <p>Which is exactly why the startup repair is still needed: on the LATE-ANCHOR path, the one
   * the live chain must use because it cannot be re-genesised, {@code lateActivated} is still set
   * from one place only. Tests 1-3 measure that path.
   *
   * <p>NOT MEASURED: that seven live nodes on a genesis-anchored network recover from a
   * simultaneous restart with a binary built from this tree.
   */
  @Test
  public void aGenesisAnchoredNodeIsArmedImmediatelyAfterRestart() throws Exception {
    System.clearProperty("aere.falcon.manifest");
    System.clearProperty("aere.falcon.anchor.address");
    System.clearProperty("aere.falcon.anchor.block");
    System.setProperty("aere.falcon.genesis", genesisPath.toAbsolutePath().toString());
    resetFalconSingleton();

    final FalconSealSupport pqc = FalconSealSupport.instance();

    assertThat(pqc.genesisAnchored())
        .describedAs("fixture control: the genesis manifest must verify against the anchored hash")
        .isTrue();
    assertThat(pqc.registrySize()).isEqualTo(N);
    assertThat(pqc.addressBound()).isTrue();
    assertThat(pqc.attachmentArmed(HEAD))
        .describedAs(
            "a genesis-anchored node arms with NO validator set observed and NO block imported. "
                + "The rehearsal's coverage condition is gone from this tree.")
        .isTrue();
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
