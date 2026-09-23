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
        Bytes.wrap(new byte[32]), seals, Optional.empty(), round, ids, Collections.emptyList(), Collections.emptyList(), ps);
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
