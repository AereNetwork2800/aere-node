/*
 * AERE AIP-22 stage 3: probes of the identity translation (AerePqIdentity), on the registry v3
 * conformance vector ok-epoch-a (three rows, each with its ecdsa link, row 0 with a transport).
 *
 * What must hold, each with its negative: disarmed, every function is the identity (the build that
 * carries the class and is never configured is byte for byte the old one); armed, an address becomes
 * its id exactly from H_id and not one block earlier; an address without a row stays itself (so its
 * message is simply not in the set); the set after H_id - 1 becomes the sorted ids and a member
 * without a row REFUSES instead of being dropped; the local node is recognised in both forms and only
 * its own; ids reach peers through their transport, and an id with no transport means "every peer".
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.datatypes.Address;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class AerePqIdentityTest {

  private static final long H_ID = 1500;
  private PqRegistryV3.Registry epoch;
  private final List<Address> addr = new ArrayList<>();
  private final List<Address> id = new ArrayList<>();

  @BeforeEach
  public void armOnTheVector() throws IOException {
    final JsonNode v;
    try (InputStream in = getClass().getResourceAsStream("/aere/registry-v3/ok-epoch-a.json")) {
      assertThat(in).isNotNull();
      v = new ObjectMapper().readTree(in);
    }
    epoch =
        PqRegistryV3.load(
            v.get("manifest"), v.get("chainId").asLong(),
            List.of("falcon-512", "slh-dsa-sha2-128s"), null, true);
    for (final PqRegistryV3.Row r : epoch.rows()) {
      addr.add(Address.wrap(Bytes.wrap(r.ecdsaAddress())));
      id.add(Address.wrap(Bytes.wrap(r.id())));
    }
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(epoch.bindHeight(), epoch);
    AerePqIdentity.uninstall();
    assertThat(epoch.bindHeight()).isLessThanOrEqualTo(H_ID);
    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs));
  }

  @AfterEach
  public void disarm() {
    AerePqIdentity.uninstall();
  }

  @Test
  public void disarmedEverythingIsTheIdentity() {
    AerePqIdentity.uninstall();
    assertThat(AerePqIdentity.author(addr.get(0), H_ID + 10)).isEqualTo(addr.get(0));
    final Collection<Address> set = new java.util.TreeSet<>(addr);
    assertThat(AerePqIdentity.translateSetAfter(set, H_ID - 1)).isSameAs(set);
    assertThat(AerePqIdentity.isLocal(id.get(0), addr.get(0))).isFalse();
    assertThat(AerePqIdentity.transportTargets(addr)).contains(addr);
  }

  @Test
  public void anAddressBecomesItsIdExactlyFromHid() {
    assertThat(AerePqIdentity.author(addr.get(1), H_ID - 1)).isEqualTo(addr.get(1));
    assertThat(AerePqIdentity.author(addr.get(1), H_ID)).isEqualTo(id.get(1));
    assertThat(AerePqIdentity.author(addr.get(2), H_ID + 1000)).isEqualTo(id.get(2));
    // an address the registry does not link stays itself: its message is then not in the set
    final Address stranger = Address.fromHexString("0x00000000000000000000000000000000000000aa");
    assertThat(AerePqIdentity.author(stranger, H_ID + 5)).isEqualTo(stranger);
  }

  @Test
  public void theSetAfterHidMinusOneBecomesTheSortedIdsAndNowhereElse() {
    final Collection<Address> set = new java.util.TreeSet<>(addr);
    assertThat(AerePqIdentity.translateSetAfter(set, H_ID - 2)).isSameAs(set);
    assertThat(AerePqIdentity.translateSetAfter(set, H_ID)).isSameAs(set);
    final Collection<Address> t = AerePqIdentity.translateSetAfter(set, H_ID - 1);
    assertThat(t).containsExactlyElementsOf(new java.util.TreeSet<>(id));
  }

  @Test
  public void aMemberWithoutARowRefusesInsteadOfBeingDropped() {
    final Collection<Address> set = new java.util.TreeSet<>(addr);
    set.add(Address.fromHexString("0x00000000000000000000000000000000000000bb"));
    assertThatThrownBy(() -> AerePqIdentity.translateSetAfter(set, H_ID - 1))
        .isInstanceOf(AerePqIdentity.IdentityException.class)
        .hasMessageContaining("has no row");
  }

  @Test
  public void theLocalNodeIsRecognisedInBothFormsAndOnlyItsOwn() {
    assertThat(AerePqIdentity.isLocal(addr.get(0), addr.get(0))).isTrue();
    assertThat(AerePqIdentity.isLocal(id.get(0), addr.get(0))).isTrue();
    assertThat(AerePqIdentity.isLocal(id.get(1), addr.get(0))).isFalse();
    assertThat(AerePqIdentity.local(addr.get(0), H_ID - 1)).isEqualTo(addr.get(0));
    assertThat(AerePqIdentity.local(addr.get(0), H_ID)).isEqualTo(id.get(0));
  }

  @Test
  public void idsReachPeersThroughTheirTransportOrEveryPeer() {
    final byte[] t0 = epoch.rows().get(0).transport();
    assertThat(t0).isNotNull();
    assertThat(AerePqIdentity.transportTargets(List.of(id.get(0))))
        .contains(List.of(Address.wrap(Bytes.wrap(t0))));
    assertThat(epoch.rows().get(1).transport()).isNull();
    assertThat(AerePqIdentity.transportTargets(List.of(id.get(0), id.get(1)))).isEqualTo(Optional.empty());
    // below H_id the recipients are addresses and go out as before
    assertThat(AerePqIdentity.transportTargets(addr)).contains(addr);
  }

  @Test
  public void anIdentityHeightWithNoEpochAtOrBelowItRefusesToArm() {
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(epoch.bindHeight(), epoch);
    assertThatThrownBy(
            () -> AerePqIdentity.install(new AerePqIdentity.Config(epoch.bindHeight() - 1, epochs)))
        .isInstanceOf(AerePqIdentity.IdentityException.class);
  }
}
