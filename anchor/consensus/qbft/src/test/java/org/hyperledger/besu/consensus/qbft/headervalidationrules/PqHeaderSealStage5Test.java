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
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqHeaderSeal;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftBlockHashing;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.mainnet.AttachedBlockHeaderValidationRule;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPException;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AIP-22 stage 5 in the Besu-derived client, with real Falcon-512 keys generated for the run: the
 * seventh extraData element (the proposer's seal) round-trips canonically, stays outside BOTH hashes,
 * and the header rule admits a header from H_hdr iff its ECDSA committed seals are empty and the seal
 * of its coinbase's index verifies over the proposal message recomputed from the stored header. Each
 * refusal is asserted BY ITS REASON. Below H_hdr the upstream rule decides. The runner's negative
 * control plants "never refuse" in the rule at run time and these probes turn red.
 */
public class PqHeaderSealStage5Test {

  private static final long CHAIN = 28001;
  private static final long BIND = 10;
  private static final long H_ID = 10;
  private static final long H_FIN = 20;
  private static final long H_HDR = 30;
  private static final int N = 4;
  private static final SealScheme FALCON = SealSchemes.FALCON_512;
  private static final QbftExtraDataCodec CODEC = new QbftExtraDataCodec();

  private final List<SealScheme.PrivateHandle> falcon = new ArrayList<>();
  private final List<Address> ids = new ArrayList<>();
  private PqHeaderSealRule rule;

  @BeforeEach
  public void arm() {
    final List<PqRegistryV3.Row> rows = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      final NodeKey nk = NodeKeyUtils.generate();
      final SealScheme.GeneratedPair p = FALCON.generate(SecureRandomProvider.createSecureRandom());
      falcon.add(p.privateKey());
      final byte[] std = new byte[897];
      std[0] = 0x09;
      System.arraycopy(p.publicRegistryForm(), 0, std, 1, 896);
      final byte[] id = PqRegistryV3.idOf(std);
      final Bytes32 popMsg = PqRegistryV3.popMessage(CHAIN, BIND, N, i, id, FALCON.wireId(), std);
      final byte[] pop = FALCON.sign(p.privateKey(), popMsg.toArrayUnsafe()).orElseThrow();
      final TreeMap<Integer, PqRegistryV3.Key> keys = new TreeMap<>();
      keys.put(FALCON.wireId() & 0xff, new PqRegistryV3.Key(FALCON, std, pop));
      final PqRegistryV3.Row bare = new PqRegistryV3.Row(i, id, keys, null, Map.of(), null, null);
      final SECPSignature claim = nk.sign(PqRegistryV3.claimDigest(CHAIN, PqRegistryV3.rowHash(CHAIN, BIND, N, bare)));
      rows.add(
          new PqRegistryV3.Row(
              i, id, keys, null, Map.of(),
              Util.publicKeyToAddress(nk.getPublicKey()).getBytes().toArrayUnsafe(),
              claim.encodedBytes().toArrayUnsafe()));
      ids.add(Address.wrap(Bytes.wrap(id)));
    }
    final List<Bytes32> hashes = new ArrayList<>();
    for (final PqRegistryV3.Row r : rows) {
      hashes.add(PqRegistryV3.rowHash(CHAIN, BIND, N, r));
    }
    final Bytes32 root = PqRegistryV3.merkleRoot(hashes);
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(
        BIND,
        new PqRegistryV3.Registry(CHAIN, BIND, N, rows, hashes, root, PqRegistryV3.registryHash(CHAIN, BIND, N, root)));
    AerePqHeaderSeal.uninstall();
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs, H_ID));
    final AerePqFinality.SealVerifier v =
        (h, i, m, s) ->
            AerePqIdentity.v3KeyAt(h, i, "falcon-512")
                .map(k -> FALCON.verifyRaw(k, m.toArrayUnsafe(), s.toArrayUnsafe()))
                .orElse(false);
    AerePqFinality.install(H_FIN, CHAIN, v);
    AerePqHeaderSeal.install(H_HDR);
    rule = new PqHeaderSealRule(sentinel(false), CODEC, CHAIN, v);
  }

  @AfterEach
  public void disarm() {
    AerePqHeaderSeal.uninstall();
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
  }

  private static AttachedBlockHeaderValidationRule sentinel(final boolean answer) {
    return (header, parent, ctx) -> answer;
  }

  private BftExtraData extra(final int round, final List<SECPSignature> seals, final Optional<FalconSeal> ps) {
    return new BftExtraData(
        Bytes.wrap(new byte[32]), seals, Optional.empty(), round, ids, Collections.emptyList(), Collections.emptyList(), BftExtraData.NO_CERTIFICATE_ROUND, ps);
  }

  private static BlockHeader header(final long h, final Address coinbase, final BftExtraData ed) {
    return new BlockHeaderTestFixture().number(h).coinbase(coinbase).extraData(CODEC.encode(ed)).buildHeader();
  }

  /** The proposer seal of {@code signer} over the header's own proposal message (for the index {@code index}). */
  private Optional<FalconSeal> sealOver(final BlockHeader unsealed, final int round, final int index, final int signer) {
    final Bytes32 m =
        PqAnchor.proposalMessage(
            CHAIN, unsealed.getNumber(), round, new BftBlockHashing(CODEC).calculateDataHashForCommittedSeal(unsealed).getBytes());
    return Optional.of(new FalconSeal(index, Bytes.wrap(FALCON.sign(falcon.get(signer), m.toArrayUnsafe()).orElseThrow())));
  }

  private BlockHeader sealedHeader(final long h, final int round, final int coinbase, final int index, final int signer) {
    final BlockHeader unsealed = header(h, ids.get(coinbase), extra(round, List.of(), Optional.empty()));
    return header(h, ids.get(coinbase), extra(round, List.of(), sealOver(unsealed, round, index, signer)));
  }

  @Test
  public void theProposerSealIsTheSeventhElementCanonicalAndOutsideBothHashes() {
    final BlockHeader unsealed = header(H_HDR, ids.get(1), extra(2, List.of(), Optional.empty()));
    final BlockHeader sealed = sealedHeader(H_HDR, 2, 1, 1, 1);
    final BftExtraData back = CODEC.decode(sealed);
    assertThat(back.getPqProposerSeal()).isPresent();
    assertThat(back.getPqProposerSeal().get().getValidatorIndex()).isEqualTo(1);
    assertThat(back.getSeals()).isEmpty();
    assertThat(back.getRound()).isEqualTo(2);
    final BftBlockHashing hashing = new BftBlockHashing(CODEC);
    assertThat(hashing.calculateHashOfBftBlockOnchain(sealed)).isEqualTo(hashing.calculateHashOfBftBlockOnchain(unsealed));
    assertThat(hashing.calculateDataHashForCommittedSeal(sealed)).isEqualTo(hashing.calculateDataHashForCommittedSeal(unsealed));
    assertThat(sealed.getExtraData().size()).isGreaterThan(unsealed.getExtraData().size() + 600);
  }

  @Test
  public void anEmptyCertificateSlotWithoutTheProposerSealIsNonCanonicalAndRefused() {
    // six elements whose sixth is an explicit empty list: two encodings of one value, refused as before
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeBytes(Bytes.wrap(new byte[32]));
    o.writeList(ids, (a, rlp) -> rlp.writeBytes(a.getBytes()));
    o.writeEmptyList();
    o.writeIntScalar(0);
    o.writeEmptyList();
    o.writeEmptyList();
    o.endList();
    assertThatThrownBy(() -> CODEC.decodeRaw(o.encoded())).hasMessageContaining("Non-canonical");
  }

  @Test
  public void fromHhdrAHeaderWithAVerifiedProposerSealOfItsCoinbaseAndNoEcdsaSealIsAdmitted() {
    for (int i = 0; i < N; i++) {
      assertThat(rule.refusal(sealedHeader(H_HDR, 0, i, i, i))).as("proposer %s", i).isEmpty();
    }
    assertThat(rule.validate(sealedHeader(H_HDR + 7, 3, 2, 2, 2), null, null)).isTrue();
  }

  @Test
  public void fromHhdrEachWayOfBeingWrongIsRefusedByItsReason() {
    // an ECDSA committed seal present
    final SECPSignature ecdsa = NodeKeyUtils.generate().sign(Bytes32.ZERO);
    final BlockHeader unsealed = header(H_HDR, ids.get(0), extra(0, List.of(), Optional.empty()));
    final BlockHeader withEcdsa = header(H_HDR, ids.get(0), extra(0, List.of(ecdsa), sealOver(unsealed, 0, 0, 0)));
    assertThat(rule.refusal(withEcdsa)).get().asString().contains("MUST be empty");
    // no proposer seal
    assertThat(rule.refusal(unsealed)).get().asString().contains("no proposer seal");
    // index 0 sealed by key 1
    assertThat(rule.refusal(sealedHeader(H_HDR, 0, 0, 0, 1))).get().asString().contains("does not verify");
    // a valid seal of index 1 on a header whose coinbase is id 0
    assertThat(rule.refusal(sealedHeader(H_HDR, 0, 0, 1, 1))).get().asString().contains("cannot vouch");
    // an index with no row
    assertThat(rule.refusal(sealedHeader(H_HDR, 0, 0, N, 0))).get().asString().contains("names no row");
    // a seal over another round than the header's
    final BlockHeader r1 = header(H_HDR, ids.get(0), extra(1, List.of(), Optional.empty()));
    final BlockHeader sealedAtRound0 = header(H_HDR, ids.get(0), extra(1, List.of(), sealOver(unsealed, 0, 0, 0)));
    assertThat(rule.refusal(sealedAtRound0)).get().asString().contains("does not verify");
    assertThat(rule.refusal(header(H_HDR, ids.get(0), extra(1, List.of(), sealOver(r1, 1, 0, 0))))).isEmpty();
  }

  // ---- AERE D-406 (2026-09-25): a block re-proposed at round r carries the seal of round r's proposer ----

  /** The validator list as a real header stores it: ascending. */
  private List<Address> sortedIds() {
    final List<Address> s = new ArrayList<>(ids);
    Collections.sort(s);
    return s;
  }

  /**
   * The proposer of round r written HERE, independently of the rule (which calls upstream's selector): the
   * existing-proposer case is list[(indexOf(prev) + 1 + r) mod n], the missing-proposer case seeds from the first
   * validator strictly above prev (the first if none) with no +1.
   */
  private static Address expectedProposer(final List<Address> sorted, final Address prev, final int r) {
    final int n = sorted.size();
    final int i = sorted.indexOf(prev);
    if (i >= 0) {
      return sorted.get((i + 1 + r) % n);
    }
    int seed = 0;
    for (int k = 0; k < n; k++) {
      if (sorted.get(k).compareTo(prev) > 0) {
        seed = k;
        break;
      }
    }
    return sorted.get((seed + r) % n);
  }

  private BlockHeader parentWithCoinbase(final long h, final Address coinbase) {
    return new BlockHeaderTestFixture().number(h - 1).coinbase(coinbase).buildHeader();
  }

  /** A header at h, round r, built by {@code coinbase}, sealed as index {@code index} by key {@code signer}. */
  private BlockHeader reproposed(final long h, final int round, final Address coinbase, final int index, final int signer) {
    final List<Address> sorted = sortedIds();
    final BftExtraData bare =
        new BftExtraData(
            Bytes.wrap(new byte[32]), List.of(), Optional.empty(), round, sorted, Collections.emptyList(),
            Collections.emptyList(), BftExtraData.NO_CERTIFICATE_ROUND, Optional.empty());
    final BlockHeader unsealed = header(h, coinbase, bare);
    final BftExtraData sealed =
        new BftExtraData(
            Bytes.wrap(new byte[32]), List.of(), Optional.empty(), round, sorted, Collections.emptyList(),
            Collections.emptyList(), BftExtraData.NO_CERTIFICATE_ROUND, sealOver(unsealed, round, index, signer));
    return header(h, coinbase, sealed);
  }

  @Test
  public void aReProposedHeaderSealedByTheProposerOfItsRoundIsAdmittedOnlyWithItsParent() {
    final List<Address> sorted = sortedIds();
    final long h = H_HDR + 5;
    int judged = 0;
    for (int p = 0; p < N; p++) {
      final Address prev = sorted.get(p);
      final Address builder = expectedProposer(sorted, prev, 0);
      for (int r = 1; r < 2 * N; r++) {
        final Address roundProposer = expectedProposer(sorted, prev, r);
        if (roundProposer.equals(builder)) {
          continue;
        }
        final int idx = ids.indexOf(roundProposer);
        final BlockHeader hd = reproposed(h, r, builder, idx, idx);
        final BlockHeader parent = parentWithCoinbase(h, prev);
        assertThat(rule.refusal(hd, parent)).as("prev %s round %s", p, r).isEmpty();
        assertThat(rule.validate(hd, parent, null)).as("prev %s round %s", p, r).isTrue();
        // without the parent the round's proposer is not known: refused, and the reason says why
        assertThat(rule.refusal(hd)).get().asString()
            .contains("cannot vouch").contains("not known without the parent");
        judged++;
      }
    }
    // every (prev, round) pair whose round proposer differs from the builder was judged: 4 x (7 - 1) at N = 4
    assertThat(judged).isEqualTo(N * (2 * N - 1 - 1));
  }

  @Test
  public void aReProposedHeaderSealedByAThirdValidatorIsRefusedAndTheReasonNamesTheRoundsProposer() {
    final List<Address> sorted = sortedIds();
    final long h = H_HDR + 6;
    final Address prev = sorted.get(0);
    final Address builder = expectedProposer(sorted, prev, 0);
    final int r = 1;
    final Address roundProposer = expectedProposer(sorted, prev, r);
    Address third = null;
    for (final Address a : sorted) {
      if (!a.equals(builder) && !a.equals(roundProposer)) {
        third = a;
        break;
      }
    }
    final int idx = ids.indexOf(third);
    final Optional<String> why = rule.refusal(reproposed(h, r, builder, idx, idx), parentWithCoinbase(h, prev));
    assertThat(why).get().asString()
        .contains("cannot vouch")
        .contains("the proposer of round " + r + " is " + roundProposer);
    // the round proposer's key over ANOTHER round than element 3: the id passes, the signature does not
    final int rp = ids.indexOf(roundProposer);
    final List<Address> s2 = sortedIds();
    final BlockHeader atRound0 =
        header(h, builder, new BftExtraData(Bytes.wrap(new byte[32]), List.of(), Optional.empty(), 0, s2,
            Collections.emptyList(), Collections.emptyList(), BftExtraData.NO_CERTIFICATE_ROUND, Optional.empty()));
    final BlockHeader wrongRound =
        header(h, builder, new BftExtraData(Bytes.wrap(new byte[32]), List.of(), Optional.empty(), r, s2,
            Collections.emptyList(), Collections.emptyList(), BftExtraData.NO_CERTIFICATE_ROUND, sealOver(atRound0, 0, rp, rp)));
    assertThat(rule.refusal(wrongRound, parentWithCoinbase(h, prev))).get().asString().contains("does not verify");
  }

  @Test
  public void theSealMustBeExactlyTheProposerOfRoundRNotOfAnEarlierRound() {
    // found by the adversarial review of 2026-09-25: an implementation admitting ANY P(r') with r' <= r passed every probe above
    final List<Address> sorted = sortedIds();
    final long h = H_HDR + 9;
    final Address prev = sorted.get(0);
    final Address builder = expectedProposer(sorted, prev, 0);
    final Address p1 = expectedProposer(sorted, prev, 1);
    final Address p2 = expectedProposer(sorted, prev, 2);
    assertThat(p1).isNotEqualTo(p2);
    final int i1 = ids.indexOf(p1);
    assertThat(rule.refusal(reproposed(h, 2, builder, i1, i1), parentWithCoinbase(h, prev))).get().asString()
        .contains("cannot vouch").contains("the proposer of round 2 is " + p2);
    final int i2 = ids.indexOf(p2);
    assertThat(rule.refusal(reproposed(h, 2, builder, i2, i2), parentWithCoinbase(h, prev))).isEmpty();
  }

  @Test
  public void withTheParentTheCoinbaseMustBeTheProposerOfSomeRoundUpToElement3() {
    // the second client has refused this since D-331; the Besu-derived rule did not, so the two judged such a header differently
    final List<Address> sorted = sortedIds();
    final long h = H_HDR + 10;
    final Address prev = sorted.get(0);
    final Address p1 = expectedProposer(sorted, prev, 1);
    final Address p3 = expectedProposer(sorted, prev, 3);
    final int i1 = ids.indexOf(p1);
    // round 1, built by P(3) (a proposer of a LATER round), sealed by P(1): the seal is the round's, the builder is impossible
    assertThat(rule.refusal(reproposed(h, 1, p3, i1, i1), parentWithCoinbase(h, prev))).get().asString()
        .contains("is not the proposer of any round 0..1");
    // and a coinbase-sealed header at round 0 whose coinbase is not P(0)
    final int i3 = ids.indexOf(p3);
    assertThat(rule.refusal(reproposed(h, 0, p3, i3, i3), parentWithCoinbase(h, prev))).get().asString()
        .contains("is not the proposer of any round 0..0");
    // without the parent the builder cannot be judged, and the coinbase's own seal is admitted as before
    assertThat(rule.refusal(reproposed(h, 0, p3, i3, i3))).isEmpty();
  }

  @Test
  public void theRoundInElement3IsBoundedAndTheBoundIsInclusive() {
    final List<Address> sorted = sortedIds();
    final long h = H_HDR + 11;
    final Address prev = sorted.get(2);
    final int max = PqHeaderSealRule.MAX_ROUND;
    // at the bound: a re-proposal sealed by P(max) is admitted (upstream's int arithmetic stays in range)
    final Address builder = expectedProposer(sorted, prev, 0);
    final Address pm = expectedProposer(sorted, prev, max);
    final int im = ids.indexOf(pm);
    final int ib = ids.indexOf(builder);
    final Address sealer = pm.equals(builder) ? builder : pm;
    final int is = sealer.equals(builder) ? ib : im;
    assertThat(rule.refusal(reproposed(h, max, builder, is, is), parentWithCoinbase(h, prev))).isEmpty();
    // above it: refused by the bound, with or without the parent, whoever sealed
    assertThat(rule.refusal(reproposed(h, max + 1, builder, ib, ib), parentWithCoinbase(h, prev))).get().asString()
        .contains("is outside 0.." + max);
    assertThat(rule.refusal(reproposed(h, max + 1, builder, ib, ib))).get().asString().contains("is outside 0.." + max);
  }

  @Test
  public void atRoundZeroOnlyTheCoinbaseSealIsAdmittedEvenWithTheParent() {
    final List<Address> sorted = sortedIds();
    final long h = H_HDR + 7;
    final Address prev = sorted.get(1);
    final Address builder = expectedProposer(sorted, prev, 0);
    for (final Address other : sorted) {
      if (other.equals(builder)) {
        continue;
      }
      final int idx = ids.indexOf(other);
      final Optional<String> why = rule.refusal(reproposed(h, 0, builder, idx, idx), parentWithCoinbase(h, prev));
      assertThat(why).get().asString().contains("cannot vouch").doesNotContain("proposer of round");
    }
    final int b = ids.indexOf(builder);
    assertThat(rule.refusal(reproposed(h, 0, builder, b, b), parentWithCoinbase(h, prev))).isEmpty();
  }

  @Test
  public void whenTheParentsProposerLeftTheSetTheRoundsProposerFollowsUpstreamsMissingProposerSeed() {
    final List<Address> sorted = sortedIds();
    final long h = H_HDR + 8;
    // a parent proposer below every id (the seed is the first validator) and one above every id (it wraps to the first)
    final Address below = Address.fromHexString("0x0000000000000000000000000000000000000001");
    final Address above = Address.fromHexString("0xffffffffffffffffffffffffffffffffffffffff");
    // and one strictly between the second and the third id, so the seed is the third (index 2), not the first
    final byte[] mid = sorted.get(1).getBytes().toArrayUnsafe().clone();
    int k = mid.length - 1;
    while (k >= 0 && mid[k] == (byte) 0xff) {
      mid[k--] = 0;
    }
    mid[k]++;
    final Address middle = Address.wrap(Bytes.wrap(mid));
    assertThat(middle.compareTo(sorted.get(1)) > 0 && middle.compareTo(sorted.get(2)) < 0).isTrue();
    assertThat(expectedProposer(sorted, middle, 0)).isEqualTo(sorted.get(2));
    int judged = 0;
    for (final Address prev : List.of(below, above, middle)) {
      final Address builder = expectedProposer(sorted, prev, 0);
      for (int r = 1; r < N; r++) {
        final Address rp = expectedProposer(sorted, prev, r);
        final int idx = ids.indexOf(rp);
        assertThat(rule.refusal(reproposed(h, r, builder, idx, idx), parentWithCoinbase(h, prev)))
            .as("prev %s round %s", prev, r).isEmpty();
        judged++;
      }
    }
    assertThat(judged).isEqualTo(3 * (N - 1));
  }

  // ---- AERE D-415 (2026-09-25): the vanity field is exactly 32 bytes at EVERY height, in the codec, as in the second client ----

  /** The genesis extraData of chains 2800 and 28001 (both a 32-zero vanity), as published. */
  private static final String GENESIS_2800_EXTRA =
      "0xf865a00000000000000000000000000000000000000000000000000000000000000000f83f94b5e768cb3117ea25175f51aa956b48691025c2a894f73bbbd26a82dbc769066550d8d4585eab2fc00d944bf6f91d84b37454544279cba152581ed6820044c080c0";
  private static final String GENESIS_28001_EXTRA =
      "0xf87aa00000000000000000000000000000000000000000000000000000000000000000f8549404211fd71c1eae94f560e7e173399c91c15fd9b394070d5e1534a367430307a6e56bef29ddff79c0e394b84ec13c5811264f60a8bc392634709558223ea694fb6be1504acf8262cf98669f7833b9cf1cbfabb9c080c0";
  /** A real 32-byte vanity between anchors on 28001 today: the client version string, not a digest. */
  private static final String VANITY_VERSIUNE = "0x626573752032362e342e302d616572652e312d643230333230312d7774396239";

  private BlockHeader cuVanity(final long h, final Bytes vanity) {
    final BftExtraData ed =
        new BftExtraData(vanity, List.of(), Optional.empty(), 0, ids, Collections.emptyList(), Collections.emptyList(), BftExtraData.NO_CERTIFICATE_ROUND, Optional.empty());
    return new BlockHeaderTestFixture().number(h).coinbase(ids.get(0)).extraData(CODEC.encode(ed)).buildHeader();
  }

  @Test
  public void theVanityFieldIsExactly32BytesAtEveryHeightAndBothGenesesStillDecode() {
    // the two real geneses and a real between-anchors vanity decode as before (the check cannot touch the chain)
    for (final String g : List.of(GENESIS_2800_EXTRA, GENESIS_28001_EXTRA)) {
      assertThat(CODEC.decodeRaw(Bytes.fromHexString(g)).getVanityData().size()).as("genesis").isEqualTo(32);
    }
    assertThat(CODEC.decode(cuVanity(H_HDR - 5, Bytes.fromHexString(VANITY_VERSIUNE))).getVanityData().size()).isEqualTo(32);
    // found by the differential fuzzer: a 0-, 31-, 33- or 64-byte vanity between anchors was admitted here and refused by the
    // second client; now the codec refuses it at any height, above and below H_hdr, and the header rule reports the reason
    for (final int n : new int[] {0, 31, 33, 64}) {
      final Bytes v = Bytes.wrap(new byte[n]);
      assertThatThrownBy(() -> CODEC.decode(cuVanity(H_HDR + 12, v))).as("vanity %s above H_hdr", n)
          .isInstanceOf(RLPException.class).hasMessageContaining("AERE-D415");
      assertThatThrownBy(() -> CODEC.decode(cuVanity(H_HDR - 5, v))).as("vanity %s below H_hdr", n)
          .isInstanceOf(RLPException.class).hasMessageContaining("AERE-D415");
      assertThat(rule.refusal(cuVanity(H_HDR + 12, v))).get().asString().contains("does not decode").contains("AERE-D415");
    }
  }

  @Test
  public void belowHhdrTheUpstreamRuleDecidesAndHhdrNeedsHfin() {
    final BlockHeader below = sealedHeader(H_HDR - 1, 0, 0, 0, 0);
    assertThat(new PqHeaderSealRule(sentinel(false), CODEC, CHAIN, (h, i, m, s) -> true).validate(below, null, null)).isFalse();
    assertThat(new PqHeaderSealRule(sentinel(true), CODEC, CHAIN, (h, i, m, s) -> false).validate(below, null, null)).isTrue();
    assertThatThrownBy(() -> AerePqHeaderSeal.install(H_FIN - 1)).hasMessageStartingWith("AERE-PQC-HDR-01");
    AerePqFinality.uninstall();
    assertThatThrownBy(() -> AerePqHeaderSeal.install(H_HDR)).hasMessageStartingWith("AERE-PQC-HDR-01");
  }
}
