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
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.LongFunction;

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
 * AERE 1(b), D-470, pasul 4 (2026-10-01): the AIP-21 window journal from H_r - 1 (project section 3.1 G, SEALWINDOW-2), on
 * the fixture of {@link PqSealWindowPersistenceTest} (genesis registry bound the way a live node binds it, so the history
 * door answers). A round-bound height is journaled as one frame per (n, r, hash) and comes back under its round after a
 * restart, each seal re-verified over M_r; a SEALWINDOW-1 frame at a round-bound height is dropped (never read as round
 * 0), while below H_r the SEALWINDOW-1 frame is restored as before (L1).
 */
public class PqSealWindowRoundTest {

  private static final long H = 1_000L;
  private static final long ATTACH = 900L;
  private static final int N = 7;
  private static final long CHAIN_ID = 220_889L;
  private static final long V2 = 1_005L;
  // inside the restored window (the last 256 heights below HEAD), so both sides of H_r are read back
  private static final long HR = 4_900L;
  private static final long HEAD = 5_000L;

  @TempDir private Path tmp;

  private Path dataDirectory;
  private final List<FalconPrivateKeyParameters> privateKeys = new ArrayList<>();
  private final Map<Long, BlockHeader> chain = new HashMap<>();

  @BeforeEach
  public void setUp() throws Exception {
    dataDirectory = Files.createDirectories(tmp.resolve("besu-data"));
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest =
        new StringBuilder("{\"config\":{\"aereFalconRegistry\":{").append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
    for (int i = 0; i < N; i++) {
      privateKeys.add(PqV2Fixture.privateKey(i));
      final byte[] anchoredRow = PqV2Fixture.anchorPreimageRow(i);
      kd.update(anchoredRow, 0, anchoredRow.length);
      manifest.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, H));
    }
    final byte[] anchoredHash = new byte[32];
    kd.doFinal(anchoredHash, 0);
    manifest
        .append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x")
        .append(Bytes.wrap(anchoredHash).toUnprefixedHexString())
        .append("\"}}}}");
    final Path genesisPath = tmp.resolve("genesis-registry.json");
    Files.writeString(genesisPath, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesisPath.toAbsolutePath().toString());
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.clearProperty(PqSealWindowStore.PROPERTY_PERSIST);
    resetFalconSingleton();
    final PqRegistryHash.Registry held = PqRegistryHash.loadAuto(genesisPath);
    String hash = PqRegistryHash.hashFor(held, CHAIN_ID);
    if (!hash.startsWith("0x")) {
      hash = "0x" + hash;
    }
    final Path schedule = tmp.resolve("genesis-schedule.json");
    Files.writeString(schedule, "{\"config\":{\"pqRegistryHash\":[{\"block\":" + H + ",\"hash\":\"" + hash + "\"}]}}");
    FalconSealSupport.instance()
        .verifyRegistryBindingOrAbort(0L, CHAIN_ID, PqRegistryHash.loadScheduleFromGenesis(schedule));
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0, H + 10L, 3), OptionalInt.empty(), false)
            .withAnchorV2Block(V2)
            .withCommitRoundBlock(HR));
    chain.clear();
  }

  @AfterEach
  public void tearDown() throws Exception {
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty("aere.falcon.attachBlock");
    resetFalconSingleton();
  }

  @Test
  public void aRoundBoundHeightIsJournaledPerRoundAndComesBackUnderItsRound() {
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    final BlockHeader block = header(HEAD - 3L);
    PqSealCache.instance().record(block.getNumber(), block.getHash(), 2, roundSeals(block, 2, 0, 3));
    PqSealCache.instance().record(block.getNumber(), block.getHash(), 0, roundSeals(block, 0, 3, 5));
    // a new height begins: the heights below it go to the journal
    final BlockHeader next = header(HEAD - 2L);
    PqSealCache.instance().record(next.getNumber(), next.getHash(), 0, roundSeals(next, 0, 0, 1));
    PqSealCache.instance().clear();
    final LongFunction<Optional<Hash>> canonical = n -> Optional.of(header(n).getHash());
    final int restored =
        PqSealCache.instance().restoreWindowFromDisk(next.getNumber(), canonical, PqSignerRegistry.falconSealSupport());
    assertThat(restored).as("3 seals of round 2 and 2 of round 0, each re-verified over its own M_r").isEqualTo(5);
    final java.util.NavigableMap<Integer, PqSealCache.RoundSeals> rounds =
        PqSealCache.instance().roundsFor(block.getNumber(), block.getHash());
    assertThat(rounds.keySet()).containsExactly(0, 2);
    assertThat(rounds.get(2).falcon()).extracting(FalconSeal::getValidatorIndex).containsExactly(0, 1, 2);
    assertThat(rounds.get(0).falcon()).extracting(FalconSeal::getValidatorIndex).containsExactly(3, 4);
  }

  @Test
  public void aFormOneFrameAtARoundBoundHeightIsDroppedButBelowHrItComesBack() throws Exception {
    PqSealCache.instance().enablePersistence(dataDirectory, CHAIN_ID);
    final Path journal = PqSealWindowStore.directoryIn(dataDirectory);
    Files.createDirectories(journal);
    final BlockHeader roundBound = header(HEAD - 3L);
    final BlockHeader below = header(HR - 100L);
    PqSealWindowStore.append(
        journal, CHAIN_ID, PqSealWindowStore.heard(below.getNumber(), below.getHash().getBytes(), commit1Seals(below)));
    PqSealWindowStore.append(
        journal,
        CHAIN_ID,
        PqSealWindowStore.heard(roundBound.getNumber(), roundBound.getHash().getBytes(), commit1Seals(roundBound)));
    PqSealCache.instance().clear();
    final LongFunction<Optional<Hash>> canonical = n -> Optional.of(header(n).getHash());
    PqSealCache.instance().restoreWindowFromDisk(HEAD - 1L, canonical, PqSignerRegistry.falconSealSupport());
    assertThat(PqSealCache.instance().roundsFor(roundBound.getNumber(), roundBound.getHash()))
        .as("a SEALWINDOW-1 frame at a round-bound height is dropped, never read as round 0")
        .isEmpty();
    assertThat(PqSealCache.instance().sealsFor(below.getNumber(), below.getHash(), 0))
        .as("positive control: below H_r the SEALWINDOW-1 frame comes back, as before")
        .hasSize(3);
  }

  // ------------------------------------------------------------------------------------------------------------------

  private BlockHeader header(final long number) {
    return chain.computeIfAbsent(number, n -> new BlockHeaderTestFixture().number(n).buildHeader());
  }

  /** Genuine seals of indices [from, to) over M_r (COMMIT-2, from the primitive, not the code under test). */
  private List<FalconSeal> roundSeals(final BlockHeader block, final int round, final int from, final int to) {
    final Bytes32 m = PqAnchor.commitMessageRound(CHAIN_ID, block.getNumber(), round, block.getHash().getBytes());
    final List<FalconSeal> out = new ArrayList<>();
    for (int i = from; i < to; i++) {
      out.add(new FalconSeal(i, Bytes.wrap(falconSign(privateKeys.get(i), m))));
    }
    return out;
  }

  private List<FalconSeal> commit1Seals(final BlockHeader block) {
    final Bytes32 m = PqAnchor.commitMessage(CHAIN_ID, block.getNumber(), block.getHash().getBytes());
    final List<FalconSeal> out = new ArrayList<>();
    for (int i = 0; i < 3; i++) {
      out.add(new FalconSeal(i, Bytes.wrap(falconSign(privateKeys.get(i), m))));
    }
    return out;
  }

  private static byte[] falconSign(final FalconPrivateKeyParameters key, final Bytes32 m) {
    final FalconSigner signer = new FalconSigner();
    signer.init(true, key);
    return signer.generateSignature(m.toArray());
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
