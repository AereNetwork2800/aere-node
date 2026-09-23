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

import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.crypto.Hash;
import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AIP-22 stage 4 (iii): from H_fin the author of a message is the id of its post-quantum seal's index,
 * ONCE THE SEAL VERIFIES, and the ECDSA signature of the envelope is not read. Every message here is
 * signed by a FOREIGN key (not any validator's), so a validator's id can only come from the seal. The
 * verifier is injected with the seal layers' contract (height, index, message, signature): it accepts
 * exactly the signature {@code keccak(index || message)}, so a seal of another index, over another
 * message, or of any other bytes does not verify. A COMMIT's author is its index's id only when that is
 * the commit seal signer's id. Below H_fin, and with H_fin unset, the author is the (translated) ECDSA
 * signer, as in stage 3. The runner's negative controls plant "H_fin never active" and "every seal
 * verifies" at run time and these probes turn red.
 */
public class AerePqFinalityAuthorTest {

  private static final SignatureAlgorithm ALG = SignatureAlgorithmFactory.getInstance();
  private static final long CHAIN = 28001L;
  private static final AerePqFinality.SealVerifier V =
      (h, i, m, s) -> s.equals(sigFor(i, m));

  private long hId;
  private final List<Address> id = new ArrayList<>();
  private final List<Address> ecdsa = new ArrayList<>();
  private final KeyPair foreign = ALG.generateKeyPair();

  private static Bytes sigFor(final int index, final Bytes message) {
    // the index as its 32 bits (a negative index has a signature too, it just names no row)
    return Hash.keccak256(Bytes.concatenate(Bytes.ofUnsignedLong(Integer.toUnsignedLong(index)), message));
  }

  private static Bytes32 messageAt(final long height) {
    return Hash.keccak256(Bytes.concatenate(Bytes.wrap("t4-msg".getBytes(java.nio.charset.StandardCharsets.US_ASCII)), Bytes.ofUnsignedLong(height)));
  }

  /** A PREPARE-like payload: its seal signs {@link #messageAt}(height); a COMMIT-like one names a commit seal signer. */
  private static final class Sealed implements Payload, PqSealed {
    private final long height;
    private final Optional<FalconSeal> seal;
    private final Optional<Address> commitSigner;
    private final boolean messageThrows;

    Sealed(final long height, final Optional<FalconSeal> seal, final Optional<Address> commitSigner, final boolean messageThrows) {
      this.height = height;
      this.seal = seal;
      this.commitSigner = commitSigner;
      this.messageThrows = messageThrows;
    }

    @Override
    public void writeTo(final RLPOutput out) {
      out.startList();
      out.writeLongScalar(height);
      out.endList();
    }

    @Override
    public int getMessageType() {
      return 0x12;
    }

    @Override
    public org.hyperledger.besu.datatypes.Hash hashForSignature() {
      return org.hyperledger.besu.datatypes.Hash.hash(Bytes.ofUnsignedLong(height));
    }

    @Override
    public ConsensusRoundIdentifier getRoundIdentifier() {
      return new ConsensusRoundIdentifier(height, 0);
    }

    @Override
    public Optional<FalconSeal> getFalconSeal() {
      return seal;
    }

    @Override
    public Optional<Bytes32> pqSealMessage(final long chainId) {
      if (messageThrows) {
        throw new IllegalArgumentException("cannot build");
      }
      return commitSigner.isPresent() || chainId != CHAIN ? Optional.empty() : Optional.of(messageAt(height));
    }

    @Override
    public Optional<Address> commitSealSigner() {
      return commitSigner;
    }
  }

  private Address signed(final Sealed p) {
    return SignedData.create(p, ALG.sign(Bytes32.wrap(p.hashForSignature().getBytes()), foreign)).getAuthor();
  }

  private static Sealed prepare(final long height, final Optional<FalconSeal> seal) {
    return new Sealed(height, seal, Optional.empty(), false);
  }

  /** A seal of index {@code index} that verifies over the message of {@code signedHeight}. */
  private static Optional<FalconSeal> good(final int index, final long signedHeight) {
    return Optional.of(new FalconSeal(index, sigFor(index, messageAt(signedHeight))));
  }

  @BeforeEach
  public void arm() throws IOException {
    final JsonNode v;
    try (InputStream in = getClass().getResourceAsStream("/aere/registry-v3/ok-epoch-a.json")) {
      assertThat(in).isNotNull();
      v = new ObjectMapper().readTree(in);
    }
    final PqRegistryV3.Registry epoch =
        PqRegistryV3.load(
            v.get("manifest"), v.get("chainId").asLong(),
            List.of("falcon-512", "slh-dsa-sha2-128s"), null, true);
    for (final PqRegistryV3.Row r : epoch.rows()) {
      id.add(Address.wrap(Bytes.wrap(r.id())));
      ecdsa.add(Address.wrap(Bytes.wrap(r.ecdsaAddress())));
    }
    hId = epoch.bindHeight();
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(hId, epoch);
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(hId, epochs, hId));
  }

  @AfterEach
  public void disarm() {
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
  }

  @Test
  public void fromHfinTheAuthorIsTheIdOfAVerifiedSealWhateverKeySignedTheEnvelope() {
    final long hFin = hId + 100;
    AerePqFinality.install(hFin, CHAIN, V);
    final Address foreignAddr = Util.publicKeyToAddress(foreign.getPublicKey());
    assertThat(id).doesNotContain(foreignAddr);
    for (int i = 0; i < id.size(); i++) {
      assertThat(signed(prepare(hFin, good(i, hFin)))).as("index %s at H_fin", i).isEqualTo(id.get(i));
      assertThat(signed(prepare(hFin + 500, good(i, hFin + 500)))).isEqualTo(id.get(i));
    }
    // one block below H_fin the envelope's signer is still the author: a foreign key authors nothing of the set
    assertThat(signed(prepare(hFin - 1, good(0, hFin - 1)))).isEqualTo(foreignAddr);
  }

  @Test
  public void fromHfinASealThatDoesNotVerifyAuthorsNothing() {
    final long hFin = hId + 100;
    AerePqFinality.install(hFin, CHAIN, V);
    // the fixture can express the defect: the same index with its own seal IS an author
    assertThat(signed(prepare(hFin, good(0, hFin)))).isEqualTo(id.get(0));
    // index 0 carrying index 1's seal
    assertThat(signed(prepare(hFin, Optional.of(new FalconSeal(0, sigFor(1, messageAt(hFin)))))))
        .isEqualTo(AerePqFinality.NO_AUTHOR);
    // index 0's seal over another height's message
    assertThat(signed(prepare(hFin, good(0, hFin + 1)))).isEqualTo(AerePqFinality.NO_AUTHOR);
    // any other bytes
    assertThat(signed(prepare(hFin, Optional.of(new FalconSeal(0, Bytes.of(1, 2, 3))))))
        .isEqualTo(AerePqFinality.NO_AUTHOR);
    // no seal, an index outside the epoch, a negative index, a message that cannot be built
    assertThat(signed(prepare(hFin, Optional.empty()))).isEqualTo(AerePqFinality.NO_AUTHOR);
    assertThat(signed(prepare(hFin, good(id.size(), hFin)))).isEqualTo(AerePqFinality.NO_AUTHOR);
    assertThat(signed(prepare(hFin, good(-1, hFin)))).isEqualTo(AerePqFinality.NO_AUTHOR);
    assertThat(signed(new Sealed(hFin, good(0, hFin), Optional.empty(), true)))
        .isEqualTo(AerePqFinality.NO_AUTHOR);
  }

  @Test
  public void fromHfinACommitsAuthorIsItsIndexOnlyWhenThatIsTheCommitSealSigner() {
    final long hFin = hId + 100;
    AerePqFinality.install(hFin, CHAIN, V);
    final Optional<FalconSeal> anySeal = Optional.of(new FalconSeal(0, Bytes.of(9)));
    assertThat(signed(new Sealed(hFin, anySeal, Optional.of(ecdsa.get(0)), false))).isEqualTo(id.get(0));
    assertThat(signed(new Sealed(hFin, anySeal, Optional.of(ecdsa.get(1)), false)))
        .isEqualTo(AerePqFinality.NO_AUTHOR);
    assertThat(
            signed(
                new Sealed(
                    hFin, anySeal, Optional.of(Util.publicKeyToAddress(foreign.getPublicKey())), false)))
        .isEqualTo(AerePqFinality.NO_AUTHOR);
    assertThat(signed(new Sealed(hFin, Optional.empty(), Optional.of(ecdsa.get(0)), false)))
        .isEqualTo(AerePqFinality.NO_AUTHOR);
  }

  @Test
  public void unsetHfinLeavesTheEcdsaSignerAsTheAuthorAndHfinNeedsKeysFromV3AndAChain() {
    final Address foreignAddr = Util.publicKeyToAddress(foreign.getPublicKey());
    assertThat(signed(prepare(hId + 100, good(0, hId + 100)))).isEqualTo(foreignAddr);
    // H_fin below H_k, without a chain id, or without keys read from the v3 epochs refuses to arm
    assertThatThrownBy(() -> AerePqFinality.install(hId - 1, CHAIN, V))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("AERE-PQC-FIN-01");
    assertThatThrownBy(() -> AerePqFinality.install(hId + 100, 0, V))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("AERE-PQC-FIN-01");
    AerePqIdentity.uninstall();
    assertThatThrownBy(() -> AerePqFinality.install(hId + 100, CHAIN, V))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("AERE-PQC-FIN-01");
  }
}
