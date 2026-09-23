/*
 * AERE AIP-22 stage 3b: probes of the keys that seal coming from the v3 epoch in force (AerePqIdentity
 * keysFromV3 / v3KeyAt / v3IdAt / verifyKeyContinuity) and of the ecdsa link inherited by id, on the two
 * shared registry v3 conformance vectors: ok-epoch-a (bound at 1000, three rows, each with its ecdsa link)
 * and ok-epoch-b-rotation (bound at 2000: index 1 rotates both keys under its id, the id of A's index 2
 * moves to index 0, A's index 0 leaves, a new id joins at index 2; no ecdsa links).
 *
 * What must hold, each with its negative: H_k falls on an epoch boundary at or above H_id or the node
 * refuses to arm; below H_k nothing comes from v3; from H_k the key of an index is the key of THAT index in
 * the epoch in force (Falcon without its 0x09 header, SLH-DSA as its 32 bytes), so the rotated key replaces
 * the old one exactly at the rotation epoch and an index the epoch does not have gives NO key; the
 * continuity guard accepts the same keys and refuses one changed byte or a missing key; and an author keeps
 * its id across an epoch that omits the ecdsa links, but a removed id's address authors as nothing.
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.datatypes.Address;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class AereKeysFromV3Test {

  private static final List<String> SCHEMES = List.of("falcon-512", "slh-dsa-sha2-128s");
  private PqRegistryV3.Registry a;
  private PqRegistryV3.Registry b;
  private TreeMap<Long, PqRegistryV3.Registry> epochs;

  private JsonNode vector(final String name) throws IOException {
    try (InputStream in = getClass().getResourceAsStream("/aere/registry-v3/" + name + ".json")) {
      assertThat(in).isNotNull();
      return new ObjectMapper().readTree(in);
    }
  }

  @BeforeEach
  public void load() throws IOException {
    final JsonNode va = vector("ok-epoch-a");
    final JsonNode vb = vector("ok-epoch-b-rotation");
    a = PqRegistryV3.load(va.get("manifest"), va.get("chainId").asLong(), SCHEMES, null, true);
    b = PqRegistryV3.load(vb.get("manifest"), vb.get("chainId").asLong(), SCHEMES, a, false);
    assertThat(a.bindHeight()).isEqualTo(1000L);
    assertThat(b.bindHeight()).isEqualTo(2000L);
    epochs = new TreeMap<>();
    epochs.put(a.bindHeight(), a);
    epochs.put(b.bindHeight(), b);
    AerePqIdentity.uninstall();
  }

  @AfterEach
  public void disarm() {
    AerePqIdentity.uninstall();
  }

  private static byte[] key(final PqRegistryV3.Registry r, final int index, final String scheme) {
    return r.rows().get(index).key(scheme).orElseThrow().publicKey();
  }

  private static Address id(final PqRegistryV3.Registry r, final int index) {
    return Address.wrap(Bytes.wrap(r.rows().get(index).id()));
  }

  private static Address ecdsa(final PqRegistryV3.Registry r, final int index) {
    return Address.wrap(Bytes.wrap(r.rows().get(index).ecdsaAddress()));
  }

  @Test
  public void keysFromMustBeAnEpochBoundaryAtOrAboveTheIdentityHeight() {
    assertThatThrownBy(() -> AerePqIdentity.install(new AerePqIdentity.Config(1000, epochs, 1999)))
        .isInstanceOf(AerePqIdentity.IdentityException.class)
        .hasMessageContaining("must be the bindHeight of a v3 epoch");
    assertThatThrownBy(() -> AerePqIdentity.install(new AerePqIdentity.Config(2000, epochs, 1000)))
        .isInstanceOf(AerePqIdentity.IdentityException.class);
    AerePqIdentity.install(new AerePqIdentity.Config(1000, epochs, 2000));
    assertThat(AerePqIdentity.installed().orElseThrow().keysFrom()).isEqualTo(2000L);
  }

  @Test
  public void belowHkNothingComesFromV3AndStage3aNeverDoes() {
    AerePqIdentity.install(new AerePqIdentity.Config(1000, epochs, 2000));
    assertThat(AerePqIdentity.keysFromV3(1999)).isFalse();
    assertThat(AerePqIdentity.keysFromV3(2000)).isTrue();
    AerePqIdentity.install(new AerePqIdentity.Config(1000, epochs));
    assertThat(AerePqIdentity.keysFromV3(Long.MAX_VALUE - 1)).isFalse();
    AerePqIdentity.uninstall();
    assertThat(AerePqIdentity.keysFromV3(5000)).isFalse();
  }

  @Test
  public void theKeyIsThatIndexOfTheEpochInForceAndTheRotationTakesOverAtItsEpoch() {
    AerePqIdentity.install(new AerePqIdentity.Config(1000, epochs, 1000));
    final byte[] fa1 = AerePqIdentity.v3KeyAt(1999, 1, "falcon-512").orElseThrow();
    final byte[] fb1 = AerePqIdentity.v3KeyAt(2000, 1, "falcon-512").orElseThrow();
    // the registry form: 896 bytes, the 0x09 header dropped
    assertThat(fa1).hasSize(896);
    assertThat(fa1).isEqualTo(Arrays.copyOfRange(key(a, 1, "falcon-512"), 1, 897));
    assertThat(fb1).isEqualTo(Arrays.copyOfRange(key(b, 1, "falcon-512"), 1, 897));
    assertThat(fb1).isNotEqualTo(fa1);
    final byte[] sa1 = AerePqIdentity.v3KeyAt(1999, 1, "slh-dsa-sha2-128s").orElseThrow();
    assertThat(sa1).hasSize(32).isEqualTo(key(a, 1, "slh-dsa-sha2-128s"));
    assertThat(AerePqIdentity.v3KeyAt(2000, 1, "slh-dsa-sha2-128s").orElseThrow())
        .isEqualTo(key(b, 1, "slh-dsa-sha2-128s"))
        .isNotEqualTo(sa1);
    // indices belong to the epoch: at 2000 index 0 is the validator that was index 2 in epoch A
    assertThat(AerePqIdentity.v3KeyAt(2000, 0, "falcon-512").orElseThrow())
        .isEqualTo(Arrays.copyOfRange(key(a, 2, "falcon-512"), 1, 897));
    assertThat(AerePqIdentity.v3IdAt(2000, 0)).contains(id(a, 2));
    assertThat(AerePqIdentity.v3IdAt(2000, 2)).contains(id(b, 2));
    // an index the epoch does not have: NO key (fail closed), never a fall-back
    assertThat(AerePqIdentity.v3KeyAt(2000, 3, "falcon-512")).isEmpty();
    assertThat(AerePqIdentity.v3KeyAt(2000, -1, "falcon-512")).isEmpty();
    assertThat(AerePqIdentity.v3IdAt(2000, 3)).isEmpty();
  }

  @Test
  public void theContinuityGuardAcceptsTheSameKeysAndRefusesAnyOther() {
    AerePqIdentity.install(new AerePqIdentity.Config(1000, epochs, 1000));
    // the existing registries give exactly the keys of epoch A: accepted
    AerePqIdentity.verifyKeyContinuity(
        (i, s) -> AerePqIdentity.v3KeyAt(1000, i, s).map(byte[]::clone));
    // one byte of one SLH-DSA key differs: refused, naming the row and the scheme
    assertThatThrownBy(
            () ->
                AerePqIdentity.verifyKeyContinuity(
                    (i, s) -> {
                      final byte[] k = AerePqIdentity.v3KeyAt(1000, i, s).orElseThrow().clone();
                      if (i == 2 && s.equals("slh-dsa-sha2-128s")) {
                        k[5] ^= 1;
                      }
                      return Optional.of(k);
                    }))
        .isInstanceOf(AerePqIdentity.IdentityException.class)
        .hasMessageContaining("row 2 slh-dsa-sha2-128s differs");
    // a key the existing registries cannot produce: refused
    assertThatThrownBy(
            () ->
                AerePqIdentity.verifyKeyContinuity(
                    (i, s) -> i == 0 ? Optional.empty() : AerePqIdentity.v3KeyAt(1000, i, s)))
        .isInstanceOf(AerePqIdentity.IdentityException.class)
        .hasMessageContaining("row 0");
    // no H_k configured: the guard is inert even with a function that has no keys at all
    AerePqIdentity.install(new AerePqIdentity.Config(1000, epochs));
    AerePqIdentity.verifyKeyContinuity((i, s) -> Optional.empty());
  }

  @Test
  public void theFalconSealSupportDoorsTakeTheirKeyAndIdFromV3FromHk() {
    // the WIRING, not only the helper: FalconSealSupport.keyAt (behind every Falcon verification) and the index -> identity doors
    // must answer from the v3 epoch in force from H_k. This node has no registry schedule at all, so any answer from H_k on can
    // only come from v3; below H_k the doors fall back to the (absent) registries and answer nothing.
    AerePqIdentity.install(new AerePqIdentity.Config(1000, epochs, 2000));
    final FalconSealSupport fs = FalconSealSupport.instance();
    assertThat(fs.publicKeyBytesAtHistoric(2000, 1))
        .contains(Arrays.copyOfRange(key(b, 1, "falcon-512"), 1, 897));
    assertThat(fs.publicKeyBytesAtHistoric(2000, 0))
        .contains(Arrays.copyOfRange(key(a, 2, "falcon-512"), 1, 897));
    assertThat(fs.publicKeyBytesAtHistoric(2000, 3)).isEmpty();
    assertThat(fs.addressForIndexAtHistoric(2000, 2)).isEqualTo(id(b, 2));
    assertThat(fs.addressForIndexAtOwnHead(2000, 0)).isEqualTo(id(a, 2));
    assertThat(fs.addressForIndexAtHistoric(2000, 3)).isNull();
    // below H_k: not from v3 (a v3 answer here would be the rotation taking effect early)
    assertThat(fs.publicKeyBytesAtHistoric(1999, 1))
        .isNotEqualTo(Optional.of(Arrays.copyOfRange(key(a, 1, "falcon-512"), 1, 897)));
  }

  @Test
  public void anAuthorKeepsItsIdAcrossAnEpochWithoutLinksAndARemovedIdAuthorsNothing() {
    AerePqIdentity.install(new AerePqIdentity.Config(1000, epochs, 1000));
    // epoch B carries no ecdsa links; the id of A's index 1 is still registered, so its address keeps it
    assertThat(b.rows().get(1).ecdsaAddress()).isNull();
    assertThat(AerePqIdentity.author(ecdsa(a, 1), 1999)).isEqualTo(id(a, 1));
    assertThat(AerePqIdentity.author(ecdsa(a, 1), 2000)).isEqualTo(id(a, 1));
    assertThat(AerePqIdentity.author(ecdsa(a, 2), 2500)).isEqualTo(id(a, 2));
    // A's index 0 left in B: its address is itself again, which is not in the set
    assertThat(AerePqIdentity.author(ecdsa(a, 0), 1999)).isEqualTo(id(a, 0));
    assertThat(AerePqIdentity.author(ecdsa(a, 0), 2000)).isEqualTo(ecdsa(a, 0));
  }
}
