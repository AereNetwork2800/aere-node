/*
 * Copyright contributors to Aere Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in
 * compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is
 * distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing permissions and limitations under the
 * License.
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
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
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
 * AERE 1(b), D-470, pasul 4 (2026-10-01): the store of heard seals keyed by (hash, round) from H_r - 1 (project section 3.1 D, F
 * and G). Below H_r the round is ignored and a block has ONE record, exactly as before (L1). From H_r - 1 each round is its own
 * record, with its own slot per index; at most eight rounds per block, the weakest leaving; the D-339 seals of a round r &gt; 0
 * heard without the proposal wait under their commit digest and move under their round once the block is known; and the head
 * file is SEALSTORE-2, every round with its seals, each seal re-verified over M_r at the restore, a seal of another round
 * dropped, and a SEALSTORE-1 file at a round-bound height ignored (never reinterpreted as round 0).
 */
class PqSealCacheRoundTest {

  private static final long CHAIN_ID = 220_879L;
  private static final long H = 1_000L;
  private static final long V2 = 1_005L;
  private static final long HR = 1_100L;
  private static final int N = 10;

  @TempDir private Path tmp;

  private final List<FalconPrivateKeyParameters> keys = new ArrayList<>();

  @BeforeEach
  void setUp() throws Exception {
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest = new StringBuilder();
    manifest.append("{\"config\":{\"aereFalconRegistry\":{").append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
    for (int i = 0; i < N; i++) {
      keys.add(PqV2Fixture.privateKey(i));
      final byte[] row = PqV2Fixture.anchorPreimageRow(i);
      kd.update(row, 0, row.length);
      manifest.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, H));
    }
    manifest
        .append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x");
    final byte[] anchoredHash = new byte[32];
    kd.doFinal(anchoredHash, 0);
    manifest.append(Bytes.wrap(anchoredHash).toUnprefixedHexString()).append("\"}}}}");
    final Path genesis = tmp.resolve("genesis-registry.json");
    Files.writeString(genesis, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesis.toAbsolutePath().toString());
    resetFalconSingleton();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(config());
  }

  @AfterEach
  void tearDown() throws Exception {
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty(HybridSealSupport.PROPERTY_SCHEDULE);
    System.clearProperty(HybridSealSupport.PROPERTY_REGISTRY);
    HybridSealSupport.resetForTesting();
    resetFalconSingleton();
  }

  @Test
  void belowHrTheRoundIsIgnoredAndTheBlockKeepsOneRecord() {
    final long n = HR - 2L; // COMMIT-1 still: the last round-free block
    final Hash h = header(n).getHash();
    PqSealCache.instance().record(n, h, 0, List.of(seal(0, (byte) 1), seal(1, (byte) 1)));
    PqSealCache.instance().record(n, h, 5, List.of(seal(2, (byte) 1)));
    final NavigableMap<Integer, PqSealCache.RoundSeals> rounds = PqSealCache.instance().roundsFor(n, h);
    assertThat(rounds.keySet())
        .describedAs("L1: below H_r - 1 one record per block, under ANY, whatever round the caller names")
        .containsExactly(PqSealCache.ANY_ROUND);
    assertThat(PqSealCache.instance().sealsFor(n, h, 0)).hasSize(3);
    assertThat(PqSealCache.instance().sealsFor(n, h, 7)).hasSize(3);
  }

  @Test
  void fromHrMinusOneEachRoundIsItsOwnRecord() {
    final long n = HR - 1L; // H3: the parent of the first v3 anchor is already round-bound
    final Hash h = header(n).getHash();
    PqSealCache.instance().record(n, h, 0, seals(0, 4, (byte) 1));
    PqSealCache.instance().record(n, h, 2, seals(4, 7, (byte) 2));
    final NavigableMap<Integer, PqSealCache.RoundSeals> rounds = PqSealCache.instance().roundsFor(n, h);
    assertThat(rounds.keySet()).containsExactly(0, 2);
    assertThat(rounds.get(0).falcon()).hasSize(4);
    assertThat(rounds.get(2).falcon()).hasSize(3);
    assertThat(PqSealCache.instance().sealsFor(n, h, 0)).hasSize(4);
    assertThat(PqSealCache.instance().sealsFor(n, h, 2)).hasSize(3);
    assertThat(PqSealCache.instance().sealsFor(n, h, 1))
        .describedAs("a round nothing was heard in holds nothing; seals of two rounds are never pooled")
        .isEmpty();
  }

  @Test
  void aRoundOutsideTheRangeIsDroppedAndNothingThrows() {
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    PqSealCache.instance().record(n, h, PqAnchorV3.MAX_ROUND + 1, List.of(seal(0, (byte) 1)));
    PqSealCache.instance().record(n, h, -5, List.of(seal(1, (byte) 1)));
    PqSealCache.instance()
        .recordExtras(
            n, h, PqAnchorV3.MAX_ROUND + 1, List.of(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 0, Bytes.of(1))));
    assertThat(PqSealCache.instance().roundsFor(n, h))
        .describedAs("H11: a round outside 0..MAX_ROUND is not a key, and it is not an exception either")
        .isEmpty();
    assertThat(PqSealCache.instance().sealsFor(n, h, PqAnchorV3.MAX_ROUND + 1)).isEmpty();
  }

  @Test
  void atMostEightRoundsPerBlockAndOnATieTheLargerRoundLeaves() {
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    PqSealCache.instance().record(n, h, 0, seals(0, 5, (byte) 1));
    for (int r = 1; r <= 8; r++) {
      PqSealCache.instance().record(n, h, r, List.of(seal(r % N, (byte) (10 + r))));
    }
    assertThat(PqSealCache.instance().roundsFor(n, h).keySet())
        .describedAs("nine rounds offered, eight kept; nothing verifies (no judge armed), so the LARGER round leaves")
        .containsExactly(0, 1, 2, 3, 4, 5, 6, 7);
    PqSealCache.instance().record(n, h, 9, seals(0, 2, (byte) 9));
    assertThat(PqSealCache.instance().roundsFor(n, h).keySet())
        .describedAs("a newcomer that verifies no more than the others is itself the larger round: it leaves")
        .containsExactly(0, 1, 2, 3, 4, 5, 6, 7);
    assertThat(PqSealCache.instance().sealsFor(n, h, 0)).hasSize(5);
  }

  @Test
  void eightRoundsOfGarbageCannotPushOutTheRoundThatVerifies() {
    // the blocker of the step-4 review: one validator sends late Commits of eight rounds it chooses, each with garbage
    // seals of EVERY index; ranked by seals heard, the honest round left. Ranked by seals that verify over their round's
    // message (the store's judge, the producer's door), garbage counts nothing.
    PqSealCache.instance().judgeWith(PqSealCache::verifiesAsTheProducerDoes);
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    PqSealCache.instance().record(n, h, 0, genuine(n, h, 0, 0, 7));
    for (int r = 1; r <= 12; r++) {
      PqSealCache.instance().record(n, h, r, seals(0, N, (byte) (40 + r)));
    }
    assertThat(PqSealCache.instance().roundsFor(n, h)).containsKey(0).hasSize(PqSealCache.MAX_ROUNDS_PER_BLOCK);
    assertThat(PqSealCache.instance().sealsFor(n, h, 0)).hasSize(7);
  }

  @Test
  void aRecordKeepsAtMostSixtyFourIndicesAndAFloodAboveTheSetDisplacesNoHonestIndex() {
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    PqSealCache.instance().record(n, h, 1, seals(100, 100 + PqSealCache.MAX_SEALS_PER_ROUND, (byte) 7));
    assertThat(PqSealCache.instance().sealsFor(n, h, 1)).hasSize(PqSealCache.MAX_SEALS_PER_ROUND);
    PqSealCache.instance().record(n, h, 1, seals(0, N, (byte) 8));
    final List<FalconSeal> held = PqSealCache.instance().sealsFor(n, h, 1);
    assertThat(held).hasSize(PqSealCache.MAX_SEALS_PER_ROUND);
    assertThat(held)
        .extracting(FalconSeal::getValidatorIndex)
        .describedAs("the ten honest indices entered; the highest of the flood left")
        .contains(0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
        .doesNotContain(163, 162);
  }

  @Test
  void aValidatorThatFloodsPendingDigestsDisplacesOnlyItsOwnEntries() {
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    final org.hyperledger.besu.datatypes.Address attacker =
        org.hyperledger.besu.datatypes.Address.fromHexString("0x" + "0".repeat(38) + "a1");
    final org.hyperledger.besu.datatypes.Address honest =
        org.hyperledger.besu.datatypes.Address.fromHexString("0x" + "0".repeat(38) + "b2");
    final Hash honestDigest = Hash.hash(Bytes.of(2, 2, 2));
    PqSealCache.instance().recordPendingRound(n, honestDigest, 2, honest, seals(4, 5, (byte) 2), List.of());
    for (int i = 0; i < 300; i++) {
      PqSealCache.instance()
          .recordPendingRound(n, Hash.hash(Bytes.ofUnsignedInt(i)), 2, attacker, seals(0, 1, (byte) 9), List.of());
    }
    assertThat(PqSealCache.instance().pendingCount())
        .describedAs("the attacker keeps its own quota, the honest entry stays")
        .isEqualTo(PqSealCache.MAX_PENDING_PER_AUTHOR + 1);
    // the same seal offered twice is one slot
    PqSealCache.instance().recordPendingRound(n, honestDigest, 2, honest, seals(4, 5, (byte) 2), List.of());
    assertThat(PqSealCache.instance().resolvePending(n, h, r -> r == 2 ? honestDigest : Hash.ZERO)).isEqualTo(1);
    assertThat(PqSealCache.instance().sealsFor(n, h, 2)).hasSize(1);
  }

  @Test
  void theSlotOfAnIndexInOneRoundIsNotTheSlotOfAnotherRound() {
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    PqSealCache.instance().record(n, h, 0, List.of(seal(0, (byte) 0x30)));
    PqSealCache.instance().record(n, h, 2, List.of(seal(0, (byte) 0x32)));
    assertThat(PqSealCache.instance().sealsFor(n, h, 2))
        .describedAs("index 0 of round 2 is not blocked by index 0 of round 0 (D-454 is per round)")
        .singleElement()
        .satisfies(s -> assertThat(s.getSignature()).isEqualTo(seal(0, (byte) 0x32).getSignature()));
    assertThat(PqSealCache.instance().sealsFor(n, h, 0))
        .singleElement()
        .satisfies(s -> assertThat(s.getSignature()).isEqualTo(seal(0, (byte) 0x30).getSignature()));
  }

  @Test
  void pendingSealsOfARoundMoveUnderItWhenTheBlockIsKnown() {
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    final Hash digest3 = Hash.hash(Bytes.of(3, 3, 3));
    final Hash losing = Hash.hash(Bytes.of(2, 2, 2));
    PqSealCache.instance().recordPendingRound(n, digest3, 3, null, seals(0, 2, (byte) 3), List.of());
    PqSealCache.instance().recordPendingRound(n, losing, 2, null, seals(2, 3, (byte) 2), List.of());
    PqSealCache.instance().recordPendingRound(n, h, 0, null, seals(5, 6, (byte) 0), List.of());
    PqSealCache.instance().recordPendingRound(HR - 50L, digest3, 3, null, seals(0, 1, (byte) 3), List.of());
    assertThat(PqSealCache.instance().pendingCount())
        .describedAs("round 0 (its digest IS the on-chain hash) and heights below H_r are never held aside")
        .isEqualTo(2);
    final int moved = PqSealCache.instance().resolvePending(n, h, r -> r == 3 ? digest3 : Hash.ZERO);
    assertThat(moved).isEqualTo(1);
    assertThat(PqSealCache.instance().sealsFor(n, h, 3))
        .describedAs("the Commit of round 3 heard without the proposal is now under (n, hash, 3)")
        .hasSize(2);
    assertThat(PqSealCache.instance().sealsFor(n, h, 2))
        .describedAs("a pending entry whose digest is not this block's at its round (a losing proposal) is not moved")
        .isEmpty();
    assertThat(PqSealCache.instance().pendingCount()).isEqualTo(1);
  }

  @Test
  void theHeadFileKeepsEveryRoundAndTheRestoreReVerifiesOverItsOwnRound() throws Exception {
    final long n = HR + 50L;
    final BlockHeader head = header(n);
    final Hash h = head.getHash();
    final Path data = Files.createDirectories(tmp.resolve("data"));
    PqSealCache.instance().enablePersistence(data, CHAIN_ID);
    PqSealCache.instance().record(n, h, 0, genuine(n, h, 0, 0, 4));
    final List<FalconSeal> round2 = new ArrayList<>(genuine(n, h, 2, 4, 7));
    // index 7 signed over M_0, offered as a seal of round 2: it must not survive the restore
    round2.addAll(genuine(n, h, 0, 7, 8));
    PqSealCache.instance().record(n, h, 2, round2);
    final Path file = PqSealCache.instance().persistenceFile();
    assertThat(Files.isRegularFile(file)).isTrue();
    final byte[] raw = Files.readAllBytes(file);
    assertThat(Bytes.wrap(raw).toHexString())
        .describedAs("the head file at a round-bound height is SEALSTORE-2")
        .contains(Bytes.wrap(PqSealStore.DOMAIN_2.getBytes(java.nio.charset.StandardCharsets.US_ASCII)).toUnprefixedHexString());
    PqSealCache.instance().clear();
    final int restored =
        PqSealCache.instance().restoreFromDisk(n, h, PqSignerRegistry.falconSealSupport());
    assertThat(restored).describedAs("4 of round 0 and 3 of round 2; the seal over another round's message is dropped").isEqualTo(7);
    final NavigableMap<Integer, PqSealCache.RoundSeals> rounds = PqSealCache.instance().roundsFor(n, h);
    assertThat(rounds.keySet()).containsExactly(0, 2);
    assertThat(rounds.get(0).falcon()).hasSize(4);
    assertThat(rounds.get(2).falcon()).extracting(FalconSeal::getValidatorIndex).containsExactly(4, 5, 6);
  }

  @Test
  void theHeadFileKeepsTheExtrasOfARoundAndTheRestoreReVerifiesThemOverItsMessage() throws Exception {
    // the gap that stopped 2800 on 2026-09-04: the extras (SLH-DSA) of the head were never persisted
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    final List<SealScheme.GeneratedPair> slh = armHybrid();
    final Path data = Files.createDirectories(tmp.resolve("data-extras"));
    PqSealCache.instance().enablePersistence(data, CHAIN_ID);
    PqSealCache.instance().record(n, h, 1, genuine(n, h, 1, 0, 3));
    final Bytes32 m1 = PqAnchor.commitMessageRound(CHAIN_ID, n, 1, h.getBytes());
    final Bytes32 m0 = PqAnchor.commitMessageRound(CHAIN_ID, n, 0, h.getBytes());
    PqSealCache.instance()
        .recordExtras(
            n,
            h,
            1,
            List.of(
                new SchemeSeal(
                    SealSchemes.SLH_DSA_128S.wireId(),
                    0,
                    Bytes.wrap(SealSchemes.SLH_DSA_128S.sign(slh.get(0).privateKey(), m1.toArray()).orElseThrow())),
                // index 1 signed over M_0: dropped at the restore
                new SchemeSeal(
                    SealSchemes.SLH_DSA_128S.wireId(),
                    1,
                    Bytes.wrap(SealSchemes.SLH_DSA_128S.sign(slh.get(1).privateKey(), m0.toArray()).orElseThrow()))));
    PqSealCache.instance().clear();
    PqSealCache.instance().restoreFromDisk(n, h, PqSignerRegistry.falconSealSupport());
    assertThat(PqSealCache.instance().sealsFor(n, h, 1)).hasSize(3);
    assertThat(PqSealCache.instance().extrasFor(n, h, 1))
        .describedAs("the extra of round 1 over M_1 came back; the one over M_0 did not")
        .extracting(SchemeSeal::getValidatorIndex)
        .containsExactly(0);
  }

  @Test
  void theHeadFileHoldsOnlyRowsThatVerify() throws Exception {
    // second review of step 4: rows that do not verify never reach the head file, so a round of garbage cannot push the
    // round that decided out of the file's 1 MiB
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    final Path data = Files.createDirectories(tmp.resolve("data-garbage"));
    PqSealCache.instance().enablePersistence(data, CHAIN_ID);
    PqSealCache.instance().record(n, h, 0, genuine(n, h, 0, 0, 3));
    final byte[] marker = new byte[40];
    java.util.Arrays.fill(marker, (byte) 0xab);
    marker[0] = 0x29;
    PqSealCache.instance()
        .record(n, h, 5, List.of(new FalconSeal(4, Bytes.wrap(marker)), new FalconSeal(5, Bytes.wrap(marker))));
    final byte[] raw = Files.readAllBytes(PqSealCache.instance().persistenceFile());
    assertThat(Bytes.wrap(raw).toUnprefixedHexString())
        .describedAs("the garbage rows of round 5 are not in the file")
        .doesNotContain("ab".repeat(39));
    PqSealCache.instance().clear();
    assertThat(PqSealCache.instance().restoreFromDisk(n, h, PqSignerRegistry.falconSealSupport()))
        .describedAs("control: the genuine rows of round 0 are")
        .isEqualTo(3);
  }

  @Test
  void aNegativeVerdictFromARegistryNotReadyIsJudgedAgainOnceItIs() throws Exception {
    // third review of step 4: "false" from a door that was not ready (registry PENDING, D-358) is "not shown valid",
    // never "shown invalid"; genuine seals heard then must count once the registry works
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    final List<FalconSeal> early = genuine(n, h, 0, 0, 3);
    final List<FalconSeal> late = genuine(n, h, 0, 3, 4);
    final String genesis = System.getProperty("aere.falcon.genesis");
    System.clearProperty("aere.falcon.genesis");
    resetFalconSingleton();
    final Path data = Files.createDirectories(tmp.resolve("data-pending-registry"));
    PqSealCache.instance().enablePersistence(data, CHAIN_ID);
    PqSealCache.instance().record(n, h, 0, early);
    // the registry comes up
    System.setProperty("aere.falcon.genesis", genesis);
    resetFalconSingleton();
    PqSealCache.instance().record(n, h, 0, late);
    PqSealCache.instance().clear();
    assertThat(PqSealCache.instance().restoreFromDisk(n, h, PqSignerRegistry.falconSealSupport()))
        .describedAs("the three seals heard while the registry was not ready are judged again and written")
        .isEqualTo(4);
  }

  @Test
  void aGarbageVariantNamedFirstDoesNotWinThePendingSlot() {
    // second review of step 4: one slot per (index, author) in the pending store, the variant that verifies first at
    // resolution; a byzantine author naming honest index 2 with garbage BEFORE index 2's own late Commit arrives
    PqSealCache.instance().judgeWith(PqSealCache::verifiesAsTheProducerDoes);
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    final Hash digest = Hash.hash(Bytes.of(7, 7, 7));
    final org.hyperledger.besu.datatypes.Address byzantine =
        org.hyperledger.besu.datatypes.Address.fromHexString("0x" + "0".repeat(38) + "c3");
    final org.hyperledger.besu.datatypes.Address honest =
        org.hyperledger.besu.datatypes.Address.fromHexString("0x" + "0".repeat(38) + "d4");
    PqSealCache.instance().recordPendingRound(n, digest, 2, byzantine, List.of(seal(2, (byte) 0x66)), List.of());
    final List<FalconSeal> genuine2 = genuine(n, h, 2, 2, 3);
    PqSealCache.instance().recordPendingRound(n, digest, 2, honest, genuine2, List.of());
    assertThat(PqSealCache.instance().resolvePending(n, h, r -> r == 2 ? digest : Hash.ZERO)).isEqualTo(1);
    assertThat(PqSealCache.instance().sealsFor(n, h, 2))
        .singleElement()
        .satisfies(s -> assertThat(s.getSignature()).isEqualTo(genuine2.get(0).getSignature()));
  }

  @Test
  void aGarbageExtraNamedFirstDoesNotWinThePendingSlotOfItsScheme() throws Exception {
    // third review of step 4: the same rule for the extras, per (index, scheme)
    final List<SealScheme.GeneratedPair> slh = armHybrid();
    PqSealCache.instance().judgeWith(PqSealCache::verifiesAsTheProducerDoes);
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    final Hash digest = Hash.hash(Bytes.of(8, 8, 8));
    final Bytes32 m2 = PqAnchor.commitMessageRound(CHAIN_ID, n, 2, h.getBytes());
    final SchemeSeal garbage = new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 2, Bytes.of(1, 2, 3, 4));
    final SchemeSeal genuine =
        new SchemeSeal(
            SealSchemes.SLH_DSA_128S.wireId(),
            2,
            Bytes.wrap(SealSchemes.SLH_DSA_128S.sign(slh.get(2).privateKey(), m2.toArray()).orElseThrow()));
    PqSealCache.instance()
        .recordPendingRound(
            n, digest, 2, org.hyperledger.besu.datatypes.Address.fromHexString("0x" + "0".repeat(38) + "c3"), List.of(), List.of(garbage));
    PqSealCache.instance()
        .recordPendingRound(
            n, digest, 2, org.hyperledger.besu.datatypes.Address.fromHexString("0x" + "0".repeat(38) + "d4"), genuine(n, h, 2, 2, 3),
            List.of(genuine));
    assertThat(PqSealCache.instance().resolvePending(n, h, r -> r == 2 ? digest : Hash.ZERO)).isEqualTo(1);
    assertThat(PqSealCache.instance().extrasFor(n, h, 2))
        .singleElement()
        .satisfies(s -> assertThat(s.getSignature()).isEqualTo(genuine.getSignature()));
  }

  @Test
  void aSealstore1FileAtARoundBoundHeightIsIgnoredNeverReadAsRoundZero() throws Exception {
    final long n = HR + 50L;
    final Hash h = header(n).getHash();
    final Path data = Files.createDirectories(tmp.resolve("data1"));
    PqSealCache.instance().enablePersistence(data, CHAIN_ID);
    final Bytes32 m1 = PqAnchor.commitMessage(CHAIN_ID, n, h.getBytes());
    final List<FalconSeal> overCommit1 = new ArrayList<>();
    for (int i = 0; i < 4; i++) {
      overCommit1.add(new FalconSeal(i, Bytes.wrap(sign(keys.get(i), m1))));
    }
    PqSealStore.writeAtomically(
        PqSealCache.instance().persistenceFile(), PqSealStore.encode(CHAIN_ID, n, h.getBytes(), overCommit1));
    final int restored = PqSealCache.instance().restoreFromDisk(n, h, PqSignerRegistry.falconSealSupport());
    assertThat(restored).isZero();
    assertThat(PqSealCache.instance().roundsFor(n, h)).isEmpty();
    // control of the fixture: the same seals ARE restored below H_r, where SEALSTORE-1 is the form
    final long below = HR - 50L;
    final Hash hb = header(below).getHash();
    final Bytes32 mb = PqAnchor.commitMessage(CHAIN_ID, below, hb.getBytes());
    final List<FalconSeal> belowSeals = new ArrayList<>();
    for (int i = 0; i < 4; i++) {
      belowSeals.add(new FalconSeal(i, Bytes.wrap(sign(keys.get(i), mb))));
    }
    PqSealStore.writeAtomically(
        PqSealCache.instance().persistenceFile(), PqSealStore.encode(CHAIN_ID, below, hb.getBytes(), belowSeals));
    PqSealCache.instance().clear();
    assertThat(PqSealCache.instance().restoreFromDisk(below, hb, PqSignerRegistry.falconSealSupport()))
        .describedAs("positive control: a SEALSTORE-1 file below H_r is restored as before")
        .isEqualTo(4);
  }

  // ------------------------------------------------------------------------------------ helpers

  /** A hybrid-1 registry with the ten Falcon addresses and ten SLH-DSA probe keys; Falcon + SLH-DSA from 0. */
  private List<SealScheme.GeneratedPair> armHybrid() throws Exception {
    final java.security.SecureRandom random = org.hyperledger.besu.crypto.SecureRandomProvider.createSecureRandom();
    final List<SealScheme.GeneratedPair> slh = new ArrayList<>();
    final StringBuilder p = new StringBuilder();
    p.append("formatVersion=hybrid-1\nchainId=").append(CHAIN_ID).append("\ncount=").append(N).append('\n');
    for (int i = 0; i < N; i++) {
      slh.add(SealSchemes.SLH_DSA_128S.generate(random));
      p.append(i).append(".addr=").append(PqV2Fixture.address(i).toHexString()).append('\n');
      p.append(i).append(".key.slh-dsa-sha2-128s=")
          .append(Bytes.wrap(slh.get(i).publicRegistryForm()).toHexString()).append('\n');
    }
    final Path reg = tmp.resolve("hybrid-registry.properties");
    Files.writeString(reg, p.toString());
    System.setProperty(HybridSealSupport.PROPERTY_SCHEDULE, "0:falcon-512+slh-dsa-sha2-128s");
    System.setProperty(HybridSealSupport.PROPERTY_REGISTRY, reg.toAbsolutePath().toString());
    HybridSealSupport.resetForTesting();
    assertThat(HybridSealSupport.instance().registry()).describedAs("hybrid registry loaded").isPresent();
    return slh;
  }

  private static PqAnchorConfig config() {
    return new PqAnchorConfig(
            CHAIN_ID, H, Map.of(H, 3), OptionalInt.empty(), false, OptionalInt.empty(), OptionalInt.empty(), V2)
        .withCommitRoundBlock(HR);
  }

  private static BlockHeader header(final long number) {
    return new BlockHeaderTestFixture().number(number).buildHeader();
  }

  private static FalconSeal seal(final int index, final byte fill) {
    final byte[] b = new byte[40];
    java.util.Arrays.fill(b, fill);
    b[0] = 0x29;
    b[1] = (byte) index;
    return new FalconSeal(index, Bytes.wrap(b));
  }

  private static List<FalconSeal> seals(final int from, final int to, final byte fill) {
    final List<FalconSeal> out = new ArrayList<>();
    for (int i = from; i < to; i++) {
      out.add(seal(i, fill));
    }
    return out;
  }

  /** Genuine seals of indices [from, to) over M_r(n) (COMMIT-2), computed with the primitive, not the code under test. */
  private List<FalconSeal> genuine(final long n, final Hash h, final int round, final int from, final int to) {
    final Bytes32 m = PqAnchor.commitMessageRound(CHAIN_ID, n, round, h.getBytes());
    final List<FalconSeal> out = new ArrayList<>();
    for (int i = from; i < to; i++) {
      out.add(new FalconSeal(i, Bytes.wrap(sign(keys.get(i), m))));
    }
    return out;
  }

  private static byte[] sign(final FalconPrivateKeyParameters key, final Bytes32 m) {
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
