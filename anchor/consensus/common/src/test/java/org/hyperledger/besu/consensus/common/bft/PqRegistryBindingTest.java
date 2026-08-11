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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.Util;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.pqc.crypto.falcon.FalconKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator;
import org.bouncycastle.pqc.crypto.falcon.FalconParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPublicKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconSigner;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE REGISTRY BINDING. The registry says validator i has Falcon key k. Nothing said validator i
 * ever agreed to that, or that anybody holds k's secret.
 *
 * <p>WHAT WAS MEASURED BEFORE THIS TEST EXISTED, on the real verification path, with the startup
 * gate reporting MATCH and the header ACCEPTED every time:
 *
 * <ul>
 *   <li>T3, one row's address repointed: a seal made by validator 0's key credited to validator 1.
 *   <li>T4, one key at two indices: two seals from a SINGLE private key satisfy a threshold of 2.
 *   <li>T6A, two rows' keys swapped: accepted, and the registry has NO duplicate key and NO
 *       duplicate address, so no uniqueness rule can ever see it.
 *   <li>T6B, two rows' addresses swapped: accepted, again with nothing duplicated, and every seal
 *       attributed to the wrong validator.
 * </ul>
 *
 * <p>T6A and T6B are the reason this test class needs signatures and not just a set. Uniqueness
 * makes the THRESHOLD honest again; only a signature by the validator's own consensus key makes the
 * ATTRIBUTION honest.
 *
 * <p>KEYS. Every Falcon and ECDSA key here is generated in memory, used inside one test method, and
 * never written anywhere but a JUnit temporary directory. Nothing in this file touches the key
 * ceremony or the controls that stand in front of real key generation.
 */
class PqRegistryBindingTest {

  private static final long CHAIN_ID = 2800L;
  private static final long OTHER_CHAIN_ID = 442807L;
  private static final long BIND_HEIGHT = 12_000_000L;
  private static final int N = 4;

  /** One validator's material: a Falcon pair and the ECDSA consensus key that must vouch for it. */
  private record Holder(
      byte[] falconPublicKey, FalconPrivateKeyParameters falconPrivate, KeyPair ecdsa) {
    Address address() {
      return Util.publicKeyToAddress(ecdsa.getPublicKey());
    }
  }

  private static List<Holder> holders;
  private static SignatureAlgorithm ecdsa;

  @BeforeAll
  static void generateProbeKeys() {
    ecdsa = SignatureAlgorithmFactory.getInstance();
    final SecureRandom rnd = SecureRandomProvider.publicSecureRandom();
    final FalconKeyPairGenerator gen = new FalconKeyPairGenerator();
    gen.init(new FalconKeyGenerationParameters(rnd, FalconParameters.falcon_512));
    holders = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      final AsymmetricCipherKeyPair kp = gen.generateKeyPair();
      holders.add(
          new Holder(
              ((FalconPublicKeyParameters) kp.getPublic()).getH(),
              (FalconPrivateKeyParameters) kp.getPrivate(),
              ecdsa.generateKeyPair()));
    }
  }

  // ===================================================================================
  // The positive control. Without this, every refusal below proves only that the loader
  // refuses everything.
  // ===================================================================================

  @Test
  void anHonestlySignedRegistryLoadsAndIsProofBound(@TempDir final Path dir) throws IOException {
    final Path f = writeRegistry(dir, "honest.properties", rows(), CHAIN_ID, BIND_HEIGHT);

    final PqRegistryHash.Registry r = PqRegistryHash.loadAuto(f);

    assertThat(r.count()).isEqualTo(N);
    assertThat(r.addressBound()).isTrue();
    assertThat(r.proofBound()).isTrue();
    assertThat(r.declaredChainId()).isEqualTo(CHAIN_ID);
    assertThat(r.bindHeight()).isEqualTo(BIND_HEIGHT);
    for (final PqRegistryHash.Entry e : r.entries()) {
      assertThat(e.possessionProof()).isNotNull().isNotEmpty();
      assertThat(e.claimProof()).hasSize(65);
    }
  }

  // ===================================================================================
  // T3 and T6: attribution. These are the cases NO uniqueness rule can catch.
  // ===================================================================================

  @Test
  void t6aSwappingTwoRowsPublicKeysIsRefused(@TempDir final Path dir) throws IOException {
    final List<Row> rows = rows();
    final byte[] pk0 = rows.get(0).publicKey;
    rows.get(0).publicKey = rows.get(2).publicKey;
    rows.get(2).publicKey = pk0;
    final Path f = writeRegistry(dir, "t6a.properties", rows, CHAIN_ID, BIND_HEIGHT);

    // The registry still has four distinct keys and four distinct addresses. Measured on the real
    // path on 2026-08-06, exactly this file produced an ACCEPTED header.
    assertThat(distinct(rows, true)).isEqualTo(N);
    assertThat(distinct(rows, false)).isEqualTo(N);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-03");
  }

  @Test
  void t6bSwappingTwoRowsAddressesIsRefused(@TempDir final Path dir) throws IOException {
    final List<Row> rows = rows();
    final Address a0 = rows.get(0).address;
    rows.get(0).address = rows.get(2).address;
    rows.get(2).address = a0;
    final Path f = writeRegistry(dir, "t6b.properties", rows, CHAIN_ID, BIND_HEIGHT);

    assertThat(distinct(rows, true)).isEqualTo(N);
    assertThat(distinct(rows, false)).isEqualTo(N);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-03");
  }

  @Test
  void t3AKeyFiledUnderAnotherValidatorsAddressIsRefused(@TempDir final Path dir)
      throws IOException {
    // The exact T3 shape, with the proofs re-signed by the party that WOULD hold them at a key
    // ceremony: the registry writer, who has every FALCON secret. It signs a perfectly valid
    // possession proof for key 0 sitting under validator 1's address. Only the ECDSA claim, which
    // needs validator 1's consensus key, stops it - and that is the whole argument for why a Falcon
    // proof-of-possession alone does not repair the attribution gap.
    final List<Row> rows = rows();
    rows.get(0).address = holders.get(1).address();
    rows.get(1).address = holders.get(3).address(); // keep addresses distinct
    rows.get(3).address = holders.get(0).address();
    resignAsRegistryWriter(rows);
    final Path f = writeRegistry(dir, "t3.properties", rows, CHAIN_ID, BIND_HEIGHT);

    assertThat(distinct(rows, false)).isEqualTo(N);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-04");
  }

  @Test
  void aFalconPossessionProofAloneDoesNotBindTheAddress(@TempDir final Path dir) throws IOException {
    // Stated as a test so nobody can quietly ship "we added proof of possession" as the repair.
    // The possession proof below is genuine and verifies; the row is still a lie.
    final List<Row> rows = rows();
    rows.get(0).address = holders.get(1).address();
    rows.get(1).address = holders.get(0).address();
    resignAsRegistryWriter(rows);
    final Path f = writeRegistry(dir, "pop-only.properties", rows, CHAIN_ID, BIND_HEIGHT);

    final Row r0 = rows.get(0);
    final Bytes32 popDigest =
        PqRegistryBinding.possessionDigest(
            CHAIN_ID, BIND_HEIGHT, N, 0, r0.address.getBytes().toArray(), r0.publicKey);
    assertThat(PqRegistryBinding.verifyPossession(r0.publicKey, popDigest, r0.possession))
        .as("the Falcon possession proof is genuine and verifies")
        .isTrue();

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .as("and the registry is still refused, by the ECDSA half")
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-04");
  }

  // ===================================================================================
  // T4 and T5: the threshold. Uniqueness, no signature involved.
  // ===================================================================================

  @Test
  void t4TheSameKeyAtTwoIndicesIsRefused(@TempDir final Path dir) throws IOException {
    final List<Row> rows = rows();
    rows.get(2).publicKey = rows.get(0).publicKey;
    final Path f = writeRegistry(dir, "t4.properties", rows, CHAIN_ID, BIND_HEIGHT);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-LOAD-19");
  }

  @Test
  void t5TheSameAddressAtTwoIndicesIsRefused(@TempDir final Path dir) throws IOException {
    final List<Row> rows = rows();
    rows.get(2).address = rows.get(0).address;
    final Path f = writeRegistry(dir, "t5.properties", rows, CHAIN_ID, BIND_HEIGHT);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-LOAD-20");
  }

  @Test
  void t4AndT5AreRefusedInALEGACYRegistryToo(@TempDir final Path dir) throws IOException {
    // The uniqueness half must not be reachable only through the new format, or a v1 file remains
    // the way to ship a duplicated key. This is the ONE case where the before/after can be measured
    // on the SAME bytes by the unpatched binary, and it is: the probe loads this file on the old
    // tree and refuses it on the new one.
    final StringBuilder b = new StringBuilder("count=" + N + "\n");
    for (int i = 0; i < N; i++) {
      b.append(i).append('=').append(hex(holders.get(i == 2 ? 0 : i).falconPublicKey())).append('\n');
      b.append(i).append(".addr=").append(hex(holders.get(i).address().getBytes().toArray())).append('\n');
    }
    final Path f = dir.resolve("legacy-dup.properties");
    Files.writeString(f, b.toString(), StandardCharsets.UTF_8);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-LOAD-19");
  }

  // ===================================================================================
  // Replay: the fields that are inside the signed message earn their place here.
  // ===================================================================================

  @Test
  void aProofLiftedToAnotherIndexIsRefused(@TempDir final Path dir) throws IOException {
    final List<Row> rows = rows();
    final byte[] pop0 = rows.get(0).possession;
    rows.get(0).possession = rows.get(1).possession;
    rows.get(1).possession = pop0;
    final Path f = writeRegistry(dir, "lift.properties", rows, CHAIN_ID, BIND_HEIGHT);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-03");
  }

  @Test
  void aRegistrySignedForAnotherHeightIsRefused(@TempDir final Path dir) throws IOException {
    final Path f = writeRegistry(dir, "height.properties", rows(), CHAIN_ID, BIND_HEIGHT + 1);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-03");
  }

  @Test
  void aRegistryLiftedFromTheScratchChainIsRefusedAtTheGate(@TempDir final Path dir)
      throws IOException {
    // Signed for 442807, declared as 442807, internally perfect. It loads - the proofs really do
    // verify - and the GATE refuses it, because the node is on 2800.
    final Path f =
        writeRegistry(dir, "scratch.properties", rows(OTHER_CHAIN_ID), OTHER_CHAIN_ID, BIND_HEIGHT);
    final PqRegistryHash.Registry r = PqRegistryHash.loadAuto(f);
    assertThat(r.proofBound()).isTrue();

    assertThatThrownBy(
            () ->
                PqRegistryHash.verifyOrAbort(
                    PqRegistryHash.emptySchedule(), r, BIND_HEIGHT, CHAIN_ID))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-07");
  }

  @Test
  void aTruncatedProofIsRefused(@TempDir final Path dir) throws IOException {
    final List<Row> rows = rows();
    final byte[] cut = new byte[rows.get(1).possession.length - 8];
    System.arraycopy(rows.get(1).possession, 0, cut, 0, cut.length);
    rows.get(1).possession = cut;
    final Path f = writeRegistry(dir, "cut.properties", rows, CHAIN_ID, BIND_HEIGHT);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-03");
  }

  @Test
  void aClaimSignedByTheWrongValidatorIsRefused(@TempDir final Path dir) throws IOException {
    final List<Row> rows = rows();
    rows.get(1).claim =
        signClaim(holders.get(2).ecdsa(), CHAIN_ID, BIND_HEIGHT, 1, rows.get(1));
    final Path f = writeRegistry(dir, "wrongsigner.properties", rows, CHAIN_ID, BIND_HEIGHT);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-BIND-04");
  }

  @Test
  void aPartiallyBoundRegistryIsRefused(@TempDir final Path dir) throws IOException {
    final List<Row> rows = rows();
    rows.get(3).claim = null;
    final Path f = writeRegistry(dir, "partial.properties", rows, CHAIN_ID, BIND_HEIGHT);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-LOAD-21");
  }

  @Test
  void proofsWithoutAChainIdOrBindHeightAreRefused(@TempDir final Path dir) throws IOException {
    final Path f = writeRegistry(dir, "noheader.properties", rows(), -1L, -1L);

    assertThatThrownBy(() -> PqRegistryHash.loadAuto(f))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-LOAD-22");
  }

  // ===================================================================================
  // The hash must COVER the proofs, or they are advisory and can be stripped.
  // ===================================================================================

  @Test
  void theCanonicalHashCoversBothProofsOfEveryRow(@TempDir final Path dir) throws IOException {
    final List<Row> rows = rows();
    final PqRegistryHash.Registry r =
        PqRegistryHash.loadAuto(writeRegistry(dir, "cover.properties", rows, CHAIN_ID, BIND_HEIGHT));

    final Bytes pre = Bytes.wrap(PqRegistryHash.canonicalPreimageV2(r, CHAIN_ID));
    for (final Row row : rows) {
      assertThat(indexOf(pre, Bytes.wrap(row.possession)))
          .as("possession proof is inside the hashed pre-image")
          .isNotNegative();
      assertThat(indexOf(pre, Bytes.wrap(row.claim)))
          .as("claim is inside the hashed pre-image")
          .isNotNegative();
    }
    assertThat(PqRegistryHash.hashFor(r, CHAIN_ID)).isEqualTo(PqRegistryHash.hashV2(r, CHAIN_ID));
  }

  @Test
  void strippingTheProofsChangesTheHashSoADowngradeCannotSatisfyASchedule(@TempDir final Path dir)
      throws IOException {
    final List<Row> rows = rows();
    final PqRegistryHash.Registry bound =
        PqRegistryHash.loadAuto(writeRegistry(dir, "bound.properties", rows, CHAIN_ID, BIND_HEIGHT));

    // The same rows with the proof lines deleted: what an attacker writes to make the check
    // disappear. It must not hash to the value genesis anchored.
    final StringBuilder b = new StringBuilder("count=" + N + "\n");
    for (int i = 0; i < N; i++) {
      b.append(i).append('=').append(hex(rows.get(i).publicKey)).append('\n');
      b.append(i).append(".addr=").append(hex(rows.get(i).address.getBytes().toArray())).append('\n');
    }
    final Path stripped = dir.resolve("stripped.properties");
    Files.writeString(stripped, b.toString(), StandardCharsets.UTF_8);
    final PqRegistryHash.Registry v1 = PqRegistryHash.loadAuto(stripped);

    assertThat(v1.proofBound()).isFalse();
    assertThat(PqRegistryHash.hashFor(v1, CHAIN_ID))
        .isNotEqualTo(PqRegistryHash.hashFor(bound, CHAIN_ID));

    final PqRegistryHash.Schedule schedule =
        PqRegistryHash.parseSchedule(
            scheduleNode(PqRegistryHash.hashFor(bound, CHAIN_ID)), "test");
    assertThat(PqRegistryHash.matchesAt(schedule, bound, BIND_HEIGHT, CHAIN_ID)).isTrue();
    assertThat(PqRegistryHash.matchesAt(schedule, v1, BIND_HEIGHT, CHAIN_ID)).isFalse();
  }

  // ===================================================================================
  // Domain separation: a possession proof must never be usable as an anchor seal.
  // ===================================================================================

  @Test
  void aPossessionProofIsNotASealForTheSameHeight(@TempDir final Path dir) throws IOException {
    final List<Row> rows = rows();
    final Row r0 = rows.get(0);
    final Bytes32 pop =
        PqRegistryBinding.possessionDigest(
            CHAIN_ID, BIND_HEIGHT, N, 0, r0.address.getBytes().toArray(), r0.publicKey);
    final Bytes32 commit =
        PqAnchor.commitMessage(CHAIN_ID, BIND_HEIGHT, Bytes32.repeat((byte) 0x7e));

    assertThat(pop).isNotEqualTo(commit);
    // The tag is at offset 0 of the pre-image, so the two message spaces cannot overlap by
    // construction rather than by luck.
    final byte[] pre =
        PqRegistryBinding.bindingPreimage(
            CHAIN_ID, BIND_HEIGHT, N, 0, r0.address.getBytes().toArray(), r0.publicKey);
    assertThat(new String(pre, 0, PqRegistryBinding.DOMAIN_POSSESSION.length(), StandardCharsets.US_ASCII))
        .isEqualTo(PqRegistryBinding.DOMAIN_POSSESSION);
    // A seal signed over the COMMIT message does not verify as a possession proof.
    final byte[] sealOverCommit = falconSign(holders.get(0).falconPrivate(), commit);
    assertThat(PqRegistryBinding.verifyPossession(r0.publicKey, pop, sealOverCommit)).isFalse();
    // ... and the possession proof does not verify as a seal.
    assertThat(PqRegistryBinding.verifyPossession(r0.publicKey, commit, r0.possession)).isFalse();
    assertThat(dir).exists();
  }

  // ===================================================================================
  // The arming precondition.
  // ===================================================================================

  @Test
  void armingOverAnUnboundRegistryIsRefused(@TempDir final Path dir) throws IOException {
    final StringBuilder b = new StringBuilder("count=" + N + "\n");
    for (int i = 0; i < N; i++) {
      b.append(i).append('=').append(hex(holders.get(i).falconPublicKey())).append('\n');
      b.append(i).append(".addr=").append(hex(holders.get(i).address().getBytes().toArray())).append('\n');
    }
    final Path f = dir.resolve("unbound.properties");
    Files.writeString(f, b.toString(), StandardCharsets.UTF_8);
    final PqRegistryHash.Registry v1 = PqRegistryHash.loadAuto(f);

    assertThatThrownBy(() -> PqRegistryHash.requireBindingsOrThrow(v1))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("AERE-PQC-REG-ARM-02");

    final PqRegistryHash.Registry v2 =
        PqRegistryHash.loadAuto(writeRegistry(dir, "armed.properties", rows(), CHAIN_ID, BIND_HEIGHT));
    PqRegistryHash.requireBindingsOrThrow(v2); // must not throw
  }

  // ===================================================================================
  // Fixtures
  // ===================================================================================

  private static final class Row {
    private byte[] publicKey;
    private Address address;
    private byte[] possession;
    private byte[] claim;
  }

  /** Honest rows for CHAIN_ID at BIND_HEIGHT, every proof signed by the party that should sign it. */
  private static List<Row> rows() {
    return rows(CHAIN_ID);
  }

  private static List<Row> rows(final long chainId) {
    final List<Row> out = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      final Row r = new Row();
      r.publicKey = holders.get(i).falconPublicKey();
      r.address = holders.get(i).address();
      out.add(r);
    }
    for (int i = 0; i < N; i++) {
      final Row r = out.get(i);
      r.possession =
          falconSign(
              holders.get(i).falconPrivate(),
              PqRegistryBinding.possessionDigest(
                  chainId, BIND_HEIGHT, N, i, r.address.getBytes().toArray(), r.publicKey));
      r.claim = signClaim(holders.get(i).ecdsa(), chainId, BIND_HEIGHT, i, r);
    }
    return out;
  }

  /**
   * Re-sign every row the way THE REGISTRY WRITER would at a key ceremony: it holds every FALCON
   * secret, so it can always produce a valid possession proof for whatever row it just wrote. The
   * ECDSA claim it can produce is the one belonging to the holder of the key on that row, never the
   * one belonging to the address it filed the key under. That gap is the whole of the attribution
   * problem this class exists for, and it is why the Falcon half alone repairs nothing.
   */
  private static void resignAsRegistryWriter(final List<Row> rows) {
    for (int i = 0; i < rows.size(); i++) {
      final Row r = rows.get(i);
      final Holder owner = ownerOfKey(r.publicKey);
      r.possession =
          falconSign(
              owner.falconPrivate(),
              PqRegistryBinding.possessionDigest(
                  CHAIN_ID, BIND_HEIGHT, N, i, r.address.getBytes().toArray(), r.publicKey));
      r.claim = signClaim(owner.ecdsa(), CHAIN_ID, BIND_HEIGHT, i, r);
    }
  }

  private static Holder ownerOfKey(final byte[] publicKey) {
    for (final Holder h : holders) {
      if (java.util.Arrays.equals(h.falconPublicKey(), publicKey)) {
        return h;
      }
    }
    throw new IllegalStateException("no probe holder owns that key");
  }

  private static byte[] signClaim(
      final KeyPair kp, final long chainId, final long height, final int index, final Row r) {
    final Bytes32 d =
        PqRegistryBinding.claimDigest(
            chainId, height, N, index, r.address.getBytes().toArray(), r.publicKey);
    final SECPSignature s = ecdsa.sign(d, kp);
    return s.encodedBytes().toArrayUnsafe();
  }

  private static byte[] falconSign(final FalconPrivateKeyParameters priv, final Bytes32 message) {
    final FalconSigner signer = new FalconSigner();
    signer.init(true, priv);
    return signer.generateSignature(message.toArray());
  }

  private static Path writeRegistry(
      final Path dir,
      final String name,
      final List<Row> rows,
      final long chainId,
      final long bindHeight)
      throws IOException {
    final StringBuilder b = new StringBuilder();
    b.append("formatVersion=").append(PqRegistryBinding.FORMAT_VERSION).append('\n');
    if (chainId >= 0) {
      b.append("chainId=").append(chainId).append('\n');
    }
    if (bindHeight >= 0) {
      b.append("bindHeight=").append(bindHeight).append('\n');
    }
    b.append("count=").append(rows.size()).append('\n');
    for (int i = 0; i < rows.size(); i++) {
      final Row r = rows.get(i);
      b.append(i).append('=').append(hex(r.publicKey)).append('\n');
      b.append(i).append(".addr=").append(hex(r.address.getBytes().toArray())).append('\n');
      if (r.possession != null) {
        b.append(i).append(".pop=").append(hex(r.possession)).append('\n');
      }
      if (r.claim != null) {
        b.append(i).append(".claim=").append(hex(r.claim)).append('\n');
      }
    }
    final Path f = dir.resolve(name);
    Files.writeString(f, b.toString(), StandardCharsets.UTF_8);
    return f;
  }

  private static long distinct(final List<Row> rows, final boolean keys) {
    return rows.stream()
        .map(r -> keys ? hex(r.publicKey) : hex(r.address.getBytes().toArray()))
        .distinct()
        .count();
  }

  private static int indexOf(final Bytes haystack, final Bytes needle) {
    for (int i = 0; i + needle.size() <= haystack.size(); i++) {
      if (haystack.slice(i, needle.size()).equals(needle)) {
        return i;
      }
    }
    return -1;
  }

  private static com.fasterxml.jackson.databind.JsonNode scheduleNode(final String hash) {
    final com.fasterxml.jackson.databind.node.ArrayNode a =
        new com.fasterxml.jackson.databind.ObjectMapper().createArrayNode();
    a.addObject().put("block", BIND_HEIGHT).put("hash", "0x" + hash);
    return a;
  }

  private static String hex(final byte[] b) {
    final StringBuilder s = new StringBuilder(b.length * 2);
    for (final byte x : b) {
      s.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
    }
    return s.toString();
  }
}
