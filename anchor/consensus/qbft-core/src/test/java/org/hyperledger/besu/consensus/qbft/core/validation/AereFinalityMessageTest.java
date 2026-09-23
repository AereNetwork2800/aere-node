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
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.QbftBlockTestFixture;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.payload.ProposalPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * AIP-22 stage 4 on the REAL QBFT payloads, with real Falcon-512 keys generated for the run: from H_fin
 * the author of a PREPARE, a PROPOSAL and a ROUND-CHANGE is the id of its seal's index only when the
 * seal verifies over the message its own layer builds, and a COMMIT's only when that index names the
 * commit seal signer's id. Every envelope is signed by a FOREIGN node key, so a validator's id can only
 * come from the seal. Each positive has its negative on the same fixture: another index's seal, a seal
 * over another round, a ROUND-CHANGE with prepared metadata sealed in the unprepared form, a proposal
 * sealed over another block, a commit seal of another validator. The runner's negative control plants
 * "every seal verifies" at run time and these probes turn red.
 */
@ExtendWith(MockitoExtension.class)
public class AereFinalityMessageTest {

  private static final long CHAIN = 28001;
  private static final long BIND = 10;   // H_k must be the bindHeight of a v3 epoch at or above H_id
  private static final long H_ID = 10;
  private static final long H_FIN = 20;
  private static final int N = 4;
  private static final SealScheme FALCON = SealSchemes.FALCON_512;

  private final Hash digest = Hash.hash(Bytes.of(7));
  private final NodeKey foreign = NodeKeyUtils.generate();
  private final List<NodeKey> ecdsa = new ArrayList<>();
  private final List<SealScheme.PrivateHandle> falcon = new ArrayList<>();
  private final List<Address> ids = new ArrayList<>();
  private @Mock QbftBlockCodec blockCodec;

  @BeforeEach
  public void registry() {
    final List<PqRegistryV3.Row> rows = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      final NodeKey nk = NodeKeyUtils.generate();
      ecdsa.add(nk);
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
      final Bytes32 rh = PqRegistryV3.rowHash(CHAIN, BIND, N, bare);
      final SECPSignature claim = nk.sign(PqRegistryV3.claimDigest(CHAIN, rh));
      final Address addr = org.hyperledger.besu.ethereum.core.Util.publicKeyToAddress(nk.getPublicKey());
      rows.add(
          new PqRegistryV3.Row(
              i, id, keys, null, Map.of(), addr.getBytes().toArrayUnsafe(),
              claim.encodedBytes().toArrayUnsafe()));
      ids.add(Address.wrap(Bytes.wrap(id)));
    }
    final List<Bytes32> hashes = new ArrayList<>();
    for (final PqRegistryV3.Row r : rows) {
      hashes.add(PqRegistryV3.rowHash(CHAIN, BIND, N, r));
    }
    final Bytes32 root = PqRegistryV3.merkleRoot(hashes);
    final PqRegistryV3.Registry reg =
        new PqRegistryV3.Registry(
            CHAIN, BIND, N, rows, hashes, root, PqRegistryV3.registryHash(CHAIN, BIND, N, root));
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(BIND, reg);
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs, H_ID));
    // the production verifier reads the same v3 key from H_k (FalconSealSupport.verifyAtOwnHead)
    AerePqFinality.install(
        H_FIN,
        CHAIN,
        (h, i, m, s) ->
            AerePqIdentity.v3KeyAt(h, i, "falcon-512")
                .map(k -> FALCON.verifyRaw(k, m.toArrayUnsafe(), s.toArrayUnsafe()))
                .orElse(false));
  }

  @AfterEach
  public void disarm() {
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
  }

  private Optional<FalconSeal> seal(final int index, final int signer, final Bytes32 message) {
    return Optional.of(
        new FalconSeal(index, Bytes.wrap(FALCON.sign(falcon.get(signer), message.toArrayUnsafe()).orElseThrow())));
  }

  private <P extends Payload> Address authorOf(final P payload) {
    return SignedData.create(payload, foreign.sign(Bytes32.wrap(payload.hashForSignature().getBytes())))
        .getAuthor();
  }

  private static ConsensusRoundIdentifier round(final int r) {
    return new ConsensusRoundIdentifier(H_FIN, r);
  }

  @Test
  public void aPrepareIsAuthoredOnlyByAVerifiedSealOfItsIndex() {
    final Bytes32 m = PqAnchor.prepareMessage(CHAIN, H_FIN, 0, digest.getBytes());
    for (int i = 0; i < N; i++) {
      assertThat(authorOf(new PreparePayload(round(0), digest, seal(i, i, m)))).as("node %s", i).isEqualTo(ids.get(i));
    }
    // index 0 with node 1's seal; node 0's seal over round 1; no seal
    assertThat(authorOf(new PreparePayload(round(0), digest, seal(0, 1, m)))).isEqualTo(AerePqFinality.NO_AUTHOR);
    assertThat(
            authorOf(
                new PreparePayload(
                    round(0), digest, seal(0, 0, PqAnchor.prepareMessage(CHAIN, H_FIN, 1, digest.getBytes())))))
        .isEqualTo(AerePqFinality.NO_AUTHOR);
    assertThat(authorOf(new PreparePayload(round(0), digest, Optional.empty()))).isEqualTo(AerePqFinality.NO_AUTHOR);
  }

  @Test
  public void aRoundChangeIsAuthoredOnlyByASealInTheFormItsMetadataNames() {
    final Bytes32 bare = PqAnchor.roundChangeMessage(CHAIN, H_FIN, 2);
    assertThat(authorOf(new RoundChangePayload(round(2), Optional.empty(), seal(1, 1, bare)))).isEqualTo(ids.get(1));
    final Optional<PreparedRoundMetadata> meta = Optional.of(new PreparedRoundMetadata(digest, 1));
    final Bytes32 prepared = PqAnchor.roundChangeMessage(CHAIN, H_FIN, 2, 1, digest.getBytes());
    assertThat(authorOf(new RoundChangePayload(round(2), meta, seal(1, 1, prepared)))).isEqualTo(ids.get(1));
    // the prepared claim sealed in the unprepared form does not author: the seal must cover the claim
    assertThat(authorOf(new RoundChangePayload(round(2), meta, seal(1, 1, bare)))).isEqualTo(AerePqFinality.NO_AUTHOR);
  }

  @Test
  public void aProposalIsAuthoredOnlyByASealOverItsOwnBlock() {
    final QbftBlock block =
        new QbftBlockTestFixture()
            .blockHeader(new QbftBlockHeaderTestFixture().number(H_FIN).buildHeader())
            .build();
    final Bytes32 m = PqAnchor.proposalMessage(CHAIN, H_FIN, 0, block.getHash().getBytes());
    assertThat(authorOf(new ProposalPayload(round(0), block, blockCodec, Optional.empty(), seal(2, 2, m))))
        .isEqualTo(ids.get(2));
    final Bytes32 other = PqAnchor.proposalMessage(CHAIN, H_FIN, 0, digest.getBytes());
    assertThat(authorOf(new ProposalPayload(round(0), block, blockCodec, Optional.empty(), seal(2, 2, other))))
        .isEqualTo(AerePqFinality.NO_AUTHOR);
  }

  @Test
  public void aCommitIsAuthoredByItsIndexOnlyWhenThatIsTheCommitSealSigner() {
    final Optional<FalconSeal> any = Optional.of(new FalconSeal(3, Bytes.of(1)));
    final SECPSignature own = ecdsa.get(3).sign(Bytes32.wrap(digest.getBytes()));
    final SECPSignature other = ecdsa.get(0).sign(Bytes32.wrap(digest.getBytes()));
    assertThat(authorOf(new CommitPayload(round(0), digest, own, any))).isEqualTo(ids.get(3));
    assertThat(authorOf(new CommitPayload(round(0), digest, other, any))).isEqualTo(AerePqFinality.NO_AUTHOR);
  }
}
