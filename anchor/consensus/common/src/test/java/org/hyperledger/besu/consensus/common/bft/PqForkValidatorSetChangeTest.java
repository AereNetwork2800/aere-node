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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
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
import org.mockito.quality.Strictness;

/**
 * D-078. THE MEASUREMENT THAT DID NOT EXIST.
 *
 * <p>The registry entry reads: "if PQC were armed, an ordinary add-validator vote would stop the
 * chain: the Falcon blocking quorum follows the dynamic set and cannot be reached inside the vote
 * window", and it carried {@code verifica: NICIUNA} because "the direct measurement would require
 * ARMING PQC on a chain, which is exactly the thing that stops the chain".
 *
 * <p>That is true of a whole chain. It is NOT true of the decision that stops it. Every step from
 * "the validator set changed" to "no block can be proposed" is taken by three objects in this
 * module, each of which is a pure function of its inputs: {@link FalconSealSupport#attachmentArmed}
 * decides whether this node emits a Falcon seal at all, {@link PqSealCache} holds what was heard,
 * and {@link PqAnchorProducer#apply} decides whether this node may propose. This class drives those
 * three with a REAL address-bound genesis-anchored registry and REAL Falcon-512 keys, and asks the
 * question the registry says cannot be asked.
 *
 * <p>WHAT EACH TEST MEASURES, and why each of them can fail:
 *
 * <ol>
 *   <li>{@link #baselineTheGateIsArmedWhileTheRegistryCoversTheSet()} - the negative control for
 *       every other test here. If the gate were simply always off, or the registry never loaded,
 *       the three tests below would "pass" for a reason that has nothing to do with D-078. This one
 *       fails if the fixture is not genuinely armed.
 *   <li>{@link #addingOneValidatorMustNotTurnSealAttachmentOff()} - D-078 itself, on the exact
 *       stimulus in the title: one more validator in the set, with no Falcon key.
 *   <li>{@link #aNodeStartedAboveTheAnchorHeightMustStillAttach()} - the SAME halt through a much
 *       more ordinary door than a vote: a restart. Above the anchor height the only caller of
 *       {@code observeValidators} has retired, so a node that starts there never observes a
 *       validator set at all.
 *   <li>{@link #theProposerRefusesWhenNothingWasAttachedAndProposesWhenSomethingWas()} - the causal
 *       link, measured in both directions, so that "attachment off" to "chain stopped" is not an
 *       assertion. Nothing heard: the proposer throws and cannot propose. Five real seals heard:
 *       the proposer produces extraData carrying a five-seal certificate.
 * </ol>
 *
 * <p>NOT MEASURED here, deliberately, and named so it is not mistaken for covered: how many rounds a
 * live fleet takes to stop once every proposer refuses, and what a syncing node does meanwhile.
 * Those need a network, and the network run is separate evidence.
 */
// The D-078 label is our internal finding id. It names a fact about this
// code, not anything outside it.
public class PqForkValidatorSetChangeTest {

  /** Anchor activation height H used throughout. */
  private static final long H = 1_000L;

  /** Seal-attachment height, comfortably below H. */
  private static final long ATTACH = 900L;

  /** Height from which the staged threshold K is 5, i.e. the armed regime. */
  private static final long K_AT = H + 10L;

  private static final int K = 5;

  private static final int N = 7;

  private static final long CHAIN_ID = 220_878L;

  @TempDir private Path tmp;

  private final List<Address> keyedValidators = new ArrayList<>();
  private final List<FalconPrivateKeyParameters> privateKeys = new ArrayList<>();
  private Address newcomer;
  private Path genesisPath;
  private Path key0Path;

  @BeforeEach
  public void setUp() throws Exception {
    // The genesis-anchored path is only satisfied when keccak256(addr20 || pk, indices ascending)
    // equals the hash stored in the genesis alloc. The digest is accumulated here in lockstep with
    // the manifest text, so the fixture is anchored the same way a real genesis is.
    //
    // AERE D-146 (2026-08-06): v2, proof-bound, bound at H. The addresses come from PqV2Fixture and
    // are DERIVED from real secp256k1 keys, because a claim has to be signed by the validator whose
    // address is on the row and no key produces the 0xA00+i addresses this used to spell.
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest = new StringBuilder();
    manifest
        .append("{\"config\":{\"aereFalconRegistry\":{")
        .append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
    for (int i = 0; i < N; i++) {
      final FalconPrivateKeyParameters priv = PqV2Fixture.privateKey(i);
      privateKeys.add(priv);
      keyedValidators.add(PqV2Fixture.address(i));
      final byte[] anchoredRow = PqV2Fixture.anchorPreimageRow(i);
      kd.update(anchoredRow, 0, anchoredRow.length);
      manifest.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, H));
      if (i == 0) {
        key0Path = tmp.resolve("falcon-key-0.properties");
        Files.writeString(
            key0Path,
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
        System.setProperty("aere.falcon.key", key0Path.toAbsolutePath().toString());
      }
    }
    manifest.append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x");
    final byte[] anchoredHash = new byte[32];
    kd.doFinal(anchoredHash, 0);
    manifest.append(Bytes.wrap(anchoredHash).toUnprefixedHexString()).append("\"}}}}");
    // The eighth validator: a perfectly ordinary node that an ordinary vote admits, and that has no
    // Falcon key because the manifest that is anchored on chain was written for seven. It is row N
    // of the same probe pool, so it is a REAL address with a REAL key behind it that simply was not
    // filed in the registry - which is the situation this test is about.
    newcomer = PqV2Fixture.address(N);

    genesisPath = tmp.resolve("genesis-registry.json");
    Files.writeString(genesisPath, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesisPath.toAbsolutePath().toString());
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));

    resetFalconSingleton();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0, K_AT, K), OptionalInt.empty(), false));
  }

  @AfterEach
  public void tearDown() throws Exception {
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty("aere.falcon.key");
    System.clearProperty("aere.falcon.attachBlock");
    resetFalconSingleton();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
  }

  // -----------------------------------------------------------------------------------------
  // 1. Negative control for the fixture itself.
  // -----------------------------------------------------------------------------------------

  @Test
  public void baselineTheGateIsArmedWhileTheRegistryCoversTheSet() {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.genesisAnchored())
        .describedAs("the fixture must load a GENESIS-ANCHORED registry, or nothing below means anything")
        .isTrue();
    assertThat(pqc.addressBound()).isTrue();
    assertThat(pqc.registrySize()).isEqualTo(N);
    assertThat(pqc.signingEnabled()).isTrue();

    pqc.observeValidators(H + 1L, keyedValidators);
    assertThat(pqc.attachmentArmed(H + 2L))
        .describedAs("with the registry covering all %d validators the gate must be ARMED", N)
        .isTrue();
    final Optional<FalconSeal> seal = pqc.sign(H + 2L, message(H + 1L));
    assertThat(seal).isPresent();
    assertThat(pqc.verify(0, message(H + 1L), seal.get().getSignature())).isTrue();
  }

  // -----------------------------------------------------------------------------------------
  // 2. D-078 on its own stimulus: one validator added.
  // -----------------------------------------------------------------------------------------

  @Test
  public void addingOneValidatorMustNotTurnSealAttachmentOff() {
    final FalconSealSupport pqc = FalconSealSupport.instance();

    pqc.observeValidators(H + 1L, keyedValidators);
    assertThat(pqc.attachmentArmed(H + 2L))
        .describedAs("armed before the set changes")
        .isTrue();

    final List<Address> afterVote = new ArrayList<>(keyedValidators);
    afterVote.add(newcomer);
    pqc.observeValidators(H + 2L, afterVote);

    assertThat(pqc.attachmentArmed(H + 3L))
        .describedAs(
            "D-078: one ordinary add-validator vote must not switch Falcon seal ATTACHMENT off. "
                + "It is a fleet-wide fact, so it turns off on EVERY node at the same height; with "
                + "no node attaching, no proposer can gather K=%d seals and the chain stops with no "
                + "way to carry the re-anchoring transaction that would repair it.",
            K)
        .isTrue();
    assertThat(pqc.sign(H + 3L, message(H + 2L)))
        .describedAs("and the seal must actually be produced, not merely permitted")
        .isPresent();
  }

  // -----------------------------------------------------------------------------------------
  // 3. The same halt through a restart, which needs no vote at all.
  // -----------------------------------------------------------------------------------------

  @Test
  public void aNodeStartedAboveTheAnchorHeightMustStillAttach() {
    // No observeValidators call at all. Above H the only caller of it, FalconSealValidationRule,
    // returns at its retirement gate before observing, so this is exactly the state of a node whose
    // chain head is already above H when the process starts.
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.attachmentArmed(H + 50L))
        .describedAs(
            "a node that starts above the anchor height has observed no validator set, and "
                + "\"I could not measure the set\" must not be answered with \"stop signing\": that "
                + "answer is the halt. Restarting a node is an ordinary operation.")
        .isTrue();
    assertThat(pqc.sign(H + 50L, message(H + 49L))).isPresent();
  }

  // -----------------------------------------------------------------------------------------
  // 4. The causal link, measured in BOTH directions.
  // -----------------------------------------------------------------------------------------

  @Test
  public void theProposerRefusesWhenNothingWasAttachedAndProposesWhenSomethingWas() {
    final BlockHeader parent = new BlockHeaderTestFixture().number(K_AT + 20L).buildHeader();
    final ProtocolContext context = contextWith(keyedValidators);
    final BftExtraData base =
        new BftExtraData(
            Bytes32.ZERO,
            Collections.emptyList(),
            Optional.empty(),
            0,
            keyedValidators,
            Collections.emptyList(), java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND);

    // (a) nothing heard, because nothing was attached: the proposer cannot propose.
    assertThatThrownBy(() -> PqAnchorProducer.apply(base, parent, context))
        .isInstanceOf(PqAnchorNotReadyException.class);

    // (b) five real Falcon seals heard: the same proposer, same inputs, produces a certificate.
    //     Without this half, (a) would be satisfied by a producer that always refuses.
    final Bytes32 m =
        PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<FalconSeal> heard = new ArrayList<>();
    for (int i = 0; i < K; i++) {
      heard.add(new FalconSeal(i, Bytes.wrap(falconSign(privateKeys.get(i), m))));
    }
    PqSealCache.instance().record(parent.getNumber(), parent.getHash(), 0, heard);

    final BftExtraData produced = PqAnchorProducer.apply(base, parent, context);
    assertThat(produced.getFalconSeals()).hasSize(K);
    assertThat(produced.getVanityData())
        .isEqualTo(
            PqAnchor.anchorDigest(
                CHAIN_ID,
                parent.getNumber(),
                parent.getHash().getBytes(),
                PqAnchor.sortedByIndex(heard)));
  }

  // -----------------------------------------------------------------------------------------
  // 4b. What an unkeyed validator actually costs, as a number rather than as a worry.
  // -----------------------------------------------------------------------------------------

  /**
   * Removing coverage from the attachment gate stops the halt; it does not make adding an unkeyed
   * validator free. The price is the guaranteed number of anchored-key holders among a block's ECDSA
   * committers, and it is arithmetic, not opinion: a block needs {@code ceil(2N/3)} committers, and
   * the unluckiest committer set takes every unkeyed validator first.
   *
   * <p>The three rows below are the ones that decide the project's own arming order, so they are
   * measured here rather than reasoned about in a document:
   *
   * <pre>
   *   N=7, keyed 7, quorum 5 -&gt; 5 guaranteed   K=5 is met, with EXACTLY zero margin
   *   N=8, keyed 7, quorum 6 -&gt; 5 guaranteed   K=5 is still met, still zero margin
   *   N=9, keyed 7, quorum 6 -&gt; 4 guaranteed   K=5 is NOT guaranteed any more
   * </pre>
   *
   * <p>Read against the standing rule "grow to N=9 BEFORE arming", that third row is the warning:
   * growing to nine while the anchored manifest still names seven is exactly the state in which a
   * proposer can legitimately fail to assemble a certificate. The manifest has to grow with the set.
   */
  @Test
  public void theCostOfAnUnkeyedValidatorIsANumberAndTheNumberIsThis() {
    assertThat(FalconSealSupport.worstCaseKeyedSigners(7, 7))
        .describedAs("N=7 fully keyed: K=5 is met with zero margin")
        .isEqualTo(5);
    assertThat(FalconSealSupport.worstCaseKeyedSigners(8, 7))
        .describedAs("one validator added without re-anchoring: K=5 still met, still zero margin")
        .isEqualTo(5);
    assertThat(FalconSealSupport.worstCaseKeyedSigners(9, 7))
        .describedAs(
            "two added without re-anchoring: below K=5, so a proposer can legitimately fail. This "
                + "is the row that constrains growing to N=9 before arming.")
        .isEqualTo(4);
    assertThat(FalconSealSupport.worstCaseKeyedSigners(7, 0)).isZero();
    assertThat(FalconSealSupport.worstCaseKeyedSigners(0, 0)).isZero();
  }

  // -----------------------------------------------------------------------------------------
  // 5. NEGATIVE CONTROL for this whole file: the gate must still refuse what it must refuse.
  // -----------------------------------------------------------------------------------------

  /**
   * Every other test here asserts that the gate says YES. Replace {@code attachmentArmed} with
   * {@code return true} and all of them still pass, which would make this file a proof that cannot
   * fail. These four assertions are what makes that substitution impossible: each names a condition
   * the D-078 repair deliberately did NOT touch.
   *
   * @throws Exception if the fixture cannot be rebuilt
   */
  @Test
  public void theGateStillRefusesEverythingItMustStillRefuse() throws Exception {
    // (1) below the configured attachment height.
    assertThat(FalconSealSupport.instance().attachmentArmed(ATTACH - 1L))
        .describedAs("below the attachment height nothing may be attached")
        .isFalse();

    // (2) no attachment height configured at all, which is the default and the state of chain 2800.
    System.clearProperty("aere.falcon.attachBlock");
    resetFalconSingleton();
    assertThat(FalconSealSupport.instance().attachmentArmed(H + 5L))
        .describedAs("with aere.falcon.attachBlock unset a node holding a key attaches nothing")
        .isFalse();

    // (3) attachment height reached, but no anchored registry to be checked against.
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.clearProperty("aere.falcon.genesis");
    resetFalconSingleton();
    assertThat(FalconSealSupport.instance().attachmentArmed(H + 5L))
        .describedAs("a seal is never emitted against a registry that cannot be checked")
        .isFalse();

    // (4) anchored, address-bound registry, but it does not bind THIS node's index. The seal would
    //     be unattributable, so the seals rule would refuse the whole header carrying it.
    System.setProperty("aere.falcon.genesis", genesisPath.toAbsolutePath().toString());
    final Path strayKey = tmp.resolve("falcon-key-stray.properties");
    Files.writeString(strayKey, Files.readString(key0Path).replace("index=0", "index=42"));
    System.setProperty("aere.falcon.key", strayKey.toAbsolutePath().toString());
    resetFalconSingleton();
    final FalconSealSupport stray = FalconSealSupport.instance();
    assertThat(stray.genesisAnchored())
        .describedAs("the registry must still load, or (4) would pass for the wrong reason")
        .isTrue();
    assertThat(stray.attachmentArmed(H + 5L))
        .describedAs("an index the anchored registry does not bind must not attach")
        .isFalse();
    assertThat(stray.sign(H + 5L, message(H + 4L))).isEmpty();
  }

  // -----------------------------------------------------------------------------------------
  // Helpers.
  // -----------------------------------------------------------------------------------------

  private static Bytes32 message(final long blockNumber) {
    return PqAnchor.commitMessage(CHAIN_ID, blockNumber, Bytes32.leftPad(Bytes.of(1)));
  }

  private static byte[] falconSign(final FalconPrivateKeyParameters key, final Bytes32 m) {
    final FalconSigner signer = new FalconSigner();
    signer.init(true, key);
    return signer.generateSignature(m.toArray());
  }

  private static ProtocolContext contextWith(final Collection<Address> validators) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validators);
    when(validatorProvider.getValidatorsAfterBlock(any())).thenReturn(validators);
    final BftContext bftContext =
        mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bftContext.getValidatorProvider()).thenReturn(validatorProvider);
    when(bftContext.as(any())).thenReturn(bftContext);
    return new ProtocolContext.Builder().withConsensusContext(bftContext).build();
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
