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

import org.hyperledger.besu.datatypes.Address;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * D-705. The registry COVERAGE report ({@code FalconSealSupport.reportRegistryCoverage}, D-078: it decides nothing, its only
 * effect is a log line) counted the members of the observed validator set that are in the v2 registry's ADDRESSES. From
 * H_id the set carries the ids of the v3 epoch in force, so the count was 0 on every node and every Besu validator wrote
 * "0 of N validators hold an anchored Falcon key ... RE-ANCHOR the manifest or lower K" at startup, on a fleet in which every
 * validator seals (measured on 2800, validator 9, 28 nov 2026, next to anchors carrying 10 Falcon members of 10).
 *
 * <p>The fixture is the one of {@code PqForkValidatorSetChangeTest}: a REAL genesis-anchored, address-bound v2 registry of seven
 * rows with real Falcon-512 keys, this node holding index 0, attachment armed. On top of it a v3 epoch is installed in {@link
 * AerePqIdentity}, built directly from its records (the loader's proofs are measured in {@code PqRegistryV3Test}; what is measured
 * here is only how the coverage report reads ids): seven ids, each linked to the v2 address of its row and carrying a falcon-512
 * key. Each test observes a set, arms the gate, and reads the coverage line the report wrote, through the log tap of {@code
 * PqAnchorThresholdGuardRound06Test} (with a positive control: the "seal ATTACHMENT ARMED" line of the same call is heard).
 *
 * <ul>
 *   <li>below H_id, addresses: 7 of 7 before and after the repair (the regression control of the address regime);
 *   <li>from H_id to H_k, ids counted through their ECDSA link into the v2 registry: 7 of 7 (before the repair: 0 of 7);
 *   <li>from H_k, ids counted by the falcon-512 key of their row in the epoch in force: 7 of 7 (before: 0 of 7);
 *   <li>a key that is REALLY missing is still reported: a link to an address the v2 registry does not bind (H_id to H_k), and a
 *       row without a falcon-512 key (from H_k), each give 6 of 7 (before: 0 of 7, which could not tell a lack from blindness).
 * </ul>
 */
public class AereD705RegistryCoverageByIdTest {

  private static final long H = 1_000L;
  private static final long ATTACH = 900L;
  private static final long H_ID = 1_100L;
  private static final int N = 7;
  private static final long CHAIN_ID = 220_878L;
  private static final String FSS = FalconSealSupport.class.getName();

  @TempDir private Path tmp;

  private final List<Address> v2Addresses = new ArrayList<>();
  private final List<Address> ids = new ArrayList<>();

  @BeforeEach
  public void setUp() throws Exception {
    // the v2 registry of PqForkValidatorSetChangeTest, byte for byte the same construction
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest = new StringBuilder();
    manifest.append("{\"config\":{\"aereFalconRegistry\":{").append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
    for (int i = 0; i < N; i++) {
      v2Addresses.add(PqV2Fixture.address(i));
      ids.add(Address.wrap(Bytes.fromHexString(String.format(Locale.ROOT, "0x%040x", 0xD7050000L + i))));
      final byte[] anchoredRow = PqV2Fixture.anchorPreimageRow(i);
      kd.update(anchoredRow, 0, anchoredRow.length);
      manifest.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, H));
      if (i == 0) {
        final FalconPrivateKeyParameters priv = PqV2Fixture.privateKey(i);
        final Path key0Path = tmp.resolve("falcon-key-0.properties");
        Files.writeString(
            key0Path,
            "index=0\nf="
                + Bytes.wrap(priv.getSpolyf()).toHexString()
                + "\ng="
                + Bytes.wrap(priv.getG()).toHexString()
                + "\nF="
                + Bytes.wrap(priv.getSpolyF()).toHexString()
                + "\npk="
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
    final Path genesisPath = tmp.resolve("genesis-registry.json");
    Files.writeString(genesisPath, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesisPath.toAbsolutePath().toString());
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    AerePqIdentity.uninstall();
    resetFalconSingleton();
  }

  @AfterEach
  public void tearDown() throws Exception {
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty("aere.falcon.key");
    System.clearProperty("aere.falcon.attachBlock");
    AerePqIdentity.uninstall();
    resetFalconSingleton();
  }

  @Test
  public void belowTheIdentityHeightTheAddressesAreCounted() throws Exception {
    final List<String> lines = coverage(epoch(-1, -1), AerePqIdentity.NEVER, H + 1L, v2Addresses);
    assertThat(lines)
        .describedAs("D-705 address regime: below H_id the v2 addresses are counted, 7 of 7 (lines %s)", lines)
        .anyMatch(l -> l.contains("COVERS the validator set") && l.contains("(7 of 7 validators keyed)"));
  }

  @Test
  public void fromTheIdentityHeightIdsAreKeyedThroughTheirEcdsaLink() throws Exception {
    final List<String> lines = coverage(epoch(-1, -1), AerePqIdentity.NEVER, H_ID + 1L, ids);
    assertThat(lines)
        .describedAs("D-705 keyed by id through the ECDSA link: from H_id the ids are counted, 7 of 7 (lines %s)", lines)
        .anyMatch(l -> l.contains("COVERS the validator set") && l.contains("(7 of 7 validators keyed)"));
  }

  @Test
  public void fromHkIdsAreKeyedByTheKeyOfTheirRow() throws Exception {
    final List<String> lines = coverage(epoch(-1, -1), H_ID, H_ID + 1L, ids);
    assertThat(lines)
        .describedAs("D-705 keyed by the v3 row key: from H_k the ids are counted, 7 of 7 (lines %s)", lines)
        .anyMatch(l -> l.contains("COVERS the validator set") && l.contains("(7 of 7 validators keyed)"));
  }

  @Test
  public void aLinkOutsideTheV2RegistryIsStillAMissingKey() throws Exception {
    final List<String> lines = coverage(epoch(3, -1), AerePqIdentity.NEVER, H_ID + 1L, ids);
    assertThat(lines)
        .describedAs("D-705 a real lack through the ECDSA link is still reported, 6 of 7 (lines %s)", lines)
        .anyMatch(l -> l.contains("does NOT cover the validator set") && l.contains(": 6 of 7 validators hold"));
  }

  @Test
  public void aRowWithoutAFalconKeyIsStillAMissingKey() throws Exception {
    final List<String> lines = coverage(epoch(-1, 4), H_ID, H_ID + 1L, ids);
    assertThat(lines)
        .describedAs("D-705 a real lack of the v3 row key is still reported, 6 of 7 (lines %s)", lines)
        .anyMatch(l -> l.contains("does NOT cover the validator set") && l.contains(": 6 of 7 validators hold"));
  }

  /**
   * Arms the fixture, installs the identity epoch, observes {@code set} at {@code at}, calls the gate at {@code at + 1}, and returns
   * the lines FalconSealSupport wrote. The tap's positive control is the "seal ATTACHMENT ARMED" line of the same call.
   */
  private List<String> coverage(
      final PqRegistryV3.Registry e, final long keysFrom, final long at, final List<Address> set) throws Exception {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    assertThat(pqc.genesisAnchored()).describedAs("the fixture loads a genesis-anchored v2 registry").isTrue();
    assertThat(pqc.addressBound()).isTrue();
    assertThat(pqc.registrySize()).isEqualTo(N);
    final NavigableMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(H_ID, e);
    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs, keysFrom));
    try (PqAnchorThresholdGuardRound06Test.LogTap tap = new PqAnchorThresholdGuardRound06Test.LogTap("aere-d705-coverage")) {
      pqc.observeValidators(at, set);
      assertThat(pqc.attachmentArmed(at + 1L)).describedAs("the gate is armed (fixture control)").isTrue();
      final List<String> lines = tap.lines(FSS);
      assertThat(lines)
          .describedAs("positive control of the tap: the ARMED line of the same call is heard (lines %s)", lines)
          .anyMatch(l -> l.contains("seal ATTACHMENT ARMED"));
      return lines;
    }
  }

  /**
   * The v3 epoch bound at H_id: row i has id {@code ids[i]}, an ECDSA link to the v2 address of row i, and a falcon-512 key.
   *
   * @param foreignLink the row whose link names an address the v2 registry does not bind (-1: none)
   * @param noFalcon the row that carries only an SLH-DSA key (-1: none)
   */
  private PqRegistryV3.Registry epoch(final int foreignLink, final int noFalcon) {
    final List<PqRegistryV3.Row> rows = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      final TreeMap<Integer, PqRegistryV3.Key> keys = new TreeMap<>();
      if (i != noFalcon) {
        keys.put(SealSchemes.FALCON_512.wireId() & 0xff, new PqRegistryV3.Key(SealSchemes.FALCON_512, new byte[897], new byte[0]));
      }
      keys.put(SealSchemes.SLH_DSA_128S.wireId() & 0xff, new PqRegistryV3.Key(SealSchemes.SLH_DSA_128S, new byte[32], new byte[0]));
      final Address link = i == foreignLink ? PqV2Fixture.address(N) : v2Addresses.get(i);
      rows.add(
          new PqRegistryV3.Row(
              i, ids.get(i).getBytes().toArray(), keys, null, Map.of(), link.getBytes().toArray(), null));
    }
    return new PqRegistryV3.Registry(CHAIN_ID, H_ID, N, rows, List.of(), Bytes32.ZERO, Bytes32.ZERO);
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
