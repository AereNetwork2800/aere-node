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
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.mockito.Mockito;

/**
 * AIP-22 stage 4: the WRITER of the shared authorship vectors. Real QBFT messages, encoded on the wire
 * exactly as this client sends them, each ENVELOPE signed by a FOREIGN node key, each carrying a real
 * Falcon-512 seal (keys generated for the run, nothing here touches a real key): the second client must
 * decode every one to the SAME author this client gives it. Every expected author is asserted here, at
 * writing time, through this client's own decoding path (SignedData), so a vector cannot say what this
 * client does not do. Runs only with AERE_T4_VECTORS_OUT set to the output directory.
 */
@EnabledIfEnvironmentVariable(named = "AERE_T4_VECTORS_OUT", matches = ".+")
public class AereFinalityVectorsWriter {

  private static final long CHAIN = 28001;
  private static final long BIND = 10;
  private static final long H_ID = 10;
  private static final long H_FIN = 20;
  private static final int N = 4;
  private static final SealScheme FALCON = SealSchemes.FALCON_512;

  @AfterEach
  public void disarm() {
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
  }

  private static String hex(final Bytes b) {
    return b.toUnprefixedHexString();
  }

  @Test
  public void writeTheSharedAuthorshipVectors() throws IOException {
    final List<NodeKey> ecdsa = new ArrayList<>();
    final List<SealScheme.PrivateHandle> falcon = new ArrayList<>();
    final List<byte[]> std = new ArrayList<>();
    final List<Address> ids = new ArrayList<>();
    final List<PqRegistryV3.Row> rows = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      final NodeKey nk = NodeKeyUtils.generate();
      ecdsa.add(nk);
      final SealScheme.GeneratedPair p = FALCON.generate(SecureRandomProvider.createSecureRandom());
      falcon.add(p.privateKey());
      final byte[] s = new byte[897];
      s[0] = 0x09;
      System.arraycopy(p.publicRegistryForm(), 0, s, 1, 896);
      std.add(s);
      final byte[] id = PqRegistryV3.idOf(s);
      final Bytes32 popMsg = PqRegistryV3.popMessage(CHAIN, BIND, N, i, id, FALCON.wireId(), s);
      final byte[] pop = FALCON.sign(p.privateKey(), popMsg.toArrayUnsafe()).orElseThrow();
      final TreeMap<Integer, PqRegistryV3.Key> keys = new TreeMap<>();
      keys.put(FALCON.wireId() & 0xff, new PqRegistryV3.Key(FALCON, s, pop));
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
        new PqRegistryV3.Registry(
            CHAIN, BIND, N, rows, hashes, root, PqRegistryV3.registryHash(CHAIN, BIND, N, root)));
    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs, H_ID));
    AerePqFinality.install(
        H_FIN,
        CHAIN,
        (h, i, m, s) ->
            AerePqIdentity.v3KeyAt(h, i, "falcon-512")
                .map(k -> FALCON.verifyRaw(k, m.toArrayUnsafe(), s.toArrayUnsafe()))
                .orElse(false));

    final NodeKey foreign = NodeKeyUtils.generate();
    final Address foreignAddr = Util.publicKeyToAddress(foreign.getPublicKey());
    final MessageFactory mf = new MessageFactory(foreign, Mockito.mock(QbftBlockCodec.class));
    final Hash digest = Hash.hash(Bytes.of(7));
    final List<String[]> out = new ArrayList<>(); // name, type, height, wire, expected author

    // 1. a PREPARE sealed by its own index: the index's id
    final Bytes32 pm = PqAnchor.prepareMessage(CHAIN, H_FIN, 0, digest.getBytes());
    final Prepare p1 = mf.createPrepare(new ConsensusRoundIdentifier(H_FIN, 0), digest, seal(falcon, 1, 1, pm));
    assertThat(p1.getAuthor()).isEqualTo(ids.get(1));
    out.add(new String[] {"prepare-own-seal", "prepare", Long.toString(H_FIN), hex(p1.encode()), hex(ids.get(1).getBytes())});
    // 2. a PREPARE naming index 0 with index 1's seal: no author
    final Prepare p2 = mf.createPrepare(new ConsensusRoundIdentifier(H_FIN, 0), digest, seal(falcon, 0, 1, pm));
    assertThat(p2.getAuthor()).isEqualTo(AerePqFinality.NO_AUTHOR);
    out.add(new String[] {"prepare-another-index-seal", "prepare", Long.toString(H_FIN), hex(p2.encode()), hex(AerePqFinality.NO_AUTHOR.getBytes())});
    // 3. a PREPARE one block below H_fin: the envelope's (foreign) signer
    final Bytes32 pmb = PqAnchor.prepareMessage(CHAIN, H_FIN - 1, 0, digest.getBytes());
    final Prepare p3 = mf.createPrepare(new ConsensusRoundIdentifier(H_FIN - 1, 0), digest, seal(falcon, 1, 1, pmb));
    assertThat(p3.getAuthor()).isEqualTo(foreignAddr);
    out.add(new String[] {"prepare-below-hfin", "prepare", Long.toString(H_FIN - 1), hex(p3.encode()), hex(foreignAddr.getBytes())});
    // 4. a ROUND-CHANGE without a prepared claim, sealed by its own index
    final Bytes32 rm = PqAnchor.roundChangeMessage(CHAIN, H_FIN, 2);
    final RoundChange r1 = mf.createRoundChange(new ConsensusRoundIdentifier(H_FIN, 2), Optional.empty(), seal(falcon, 2, 2, rm));
    assertThat(r1.getAuthor()).isEqualTo(ids.get(2));
    out.add(new String[] {"roundchange-own-seal", "roundchange", Long.toString(H_FIN), hex(r1.encode()), hex(ids.get(2).getBytes())});
    // 5. a ROUND-CHANGE sealed over another target round: no author
    final RoundChange r2 =
        mf.createRoundChange(
            new ConsensusRoundIdentifier(H_FIN, 2), Optional.empty(),
            seal(falcon, 2, 2, PqAnchor.roundChangeMessage(CHAIN, H_FIN, 3)));
    assertThat(r2.getAuthor()).isEqualTo(AerePqFinality.NO_AUTHOR);
    out.add(new String[] {"roundchange-other-round", "roundchange", Long.toString(H_FIN), hex(r2.encode()), hex(AerePqFinality.NO_AUTHOR.getBytes())});
    // 6. a COMMIT naming index 3 with validator 3's commit seal: index 3's id
    final SECPSignature own = ecdsa.get(3).sign(Bytes32.wrap(digest.getBytes()));
    final Commit c1 = mf.createCommit(new ConsensusRoundIdentifier(H_FIN, 0), digest, own, Optional.of(new FalconSeal(3, Bytes.of(1))));
    assertThat(c1.getAuthor()).isEqualTo(ids.get(3));
    out.add(new String[] {"commit-own-commit-seal", "commit", Long.toString(H_FIN), hex(c1.encode()), hex(ids.get(3).getBytes())});
    // 7. a COMMIT naming index 3 with validator 0's commit seal: no author
    final SECPSignature other = ecdsa.get(0).sign(Bytes32.wrap(digest.getBytes()));
    final Commit c2 = mf.createCommit(new ConsensusRoundIdentifier(H_FIN, 0), digest, other, Optional.of(new FalconSeal(3, Bytes.of(1))));
    assertThat(c2.getAuthor()).isEqualTo(AerePqFinality.NO_AUTHOR);
    out.add(new String[] {"commit-another-commit-seal", "commit", Long.toString(H_FIN), hex(c2.encode()), hex(AerePqFinality.NO_AUTHOR.getBytes())});

    final StringBuilder j = new StringBuilder();
    j.append("{\n  \"note\": \"AIP-22 stage 4 shared authorship vectors, written by AereFinalityVectorsWriter (Besu-derived client); PROBE keys\",\n");
    j.append("  \"chainId\": ").append(CHAIN).append(",\n  \"bindHeight\": ").append(BIND)
        .append(",\n  \"identityBlock\": ").append(H_ID).append(",\n  \"keysFrom\": ").append(H_ID)
        .append(",\n  \"finalityBlock\": ").append(H_FIN).append(",\n  \"rows\": [\n");
    for (int i = 0; i < N; i++) {
      j.append("    {\"index\": ").append(i).append(", \"id\": \"").append(hex(ids.get(i).getBytes()))
          .append("\", \"falcon\": \"").append(hex(Bytes.wrap(std.get(i))))
          .append("\", \"ecdsa\": \"").append(hex(Util.publicKeyToAddress(ecdsa.get(i).getPublicKey()).getBytes()))
          .append("\"}").append(i + 1 < N ? ",\n" : "\n");
    }
    j.append("  ],\n  \"messages\": [\n");
    for (int k = 0; k < out.size(); k++) {
      final String[] m = out.get(k);
      j.append("    {\"name\": \"").append(m[0]).append("\", \"type\": \"").append(m[1]).append("\", \"height\": ").append(m[2])
          .append(", \"wire\": \"").append(m[3]).append("\", \"author\": \"").append(m[4]).append("\"}")
          .append(k + 1 < out.size() ? ",\n" : "\n");
    }
    j.append("  ]\n}\n");
    final Path dir = Path.of(System.getenv("AERE_T4_VECTORS_OUT"));
    Files.createDirectories(dir);
    Files.writeString(dir.resolve("author-t4.json"), j.toString(), StandardCharsets.UTF_8);
  }

  private static Optional<FalconSeal> seal(
      final List<SealScheme.PrivateHandle> falcon, final int index, final int signer, final Bytes32 message) {
    return Optional.of(
        new FalconSeal(index, Bytes.wrap(FALCON.sign(falcon.get(signer), message.toArrayUnsafe()).orElseThrow())));
  }
}
