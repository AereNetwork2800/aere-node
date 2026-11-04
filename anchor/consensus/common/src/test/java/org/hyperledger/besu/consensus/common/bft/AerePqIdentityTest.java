/*
 * AERE AIP-22 stage 3: probes of the identity translation (AerePqIdentity), on the registry v3
 * conformance vector ok-epoch-a (three rows, each with its ecdsa link, row 0 with a transport).
 *
 * What must hold, each with its negative: disarmed, every function is the identity (the build that
 * carries the class and is never configured is byte for byte the old one); armed, an address becomes
 * its id exactly from H_id and not one block earlier; an address without a row stays itself (so its
 * message is simply not in the set); the set after H_id - 1 becomes the sorted ids and a member
 * without a row REFUSES instead of being dropped; the local node is recognised AT A HEIGHT, as local()
 * names it there (its address below H_id, its id from it, by the link in force: D-571), and only its
 * own; ids reach peers through their transport, and an id with no transport means "every peer".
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
import java.util.Map;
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
    assertThat(AerePqIdentity.isLocal(id.get(0), addr.get(0), H_ID + 10)).isFalse();
    assertThat(AerePqIdentity.isLocal(addr.get(0), addr.get(0), H_ID + 10)).isTrue();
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
  public void theLocalNodeIsItsAddressBelowHidItsIdFromItAndOnlyItsOwn() {
    assertThat(AerePqIdentity.local(addr.get(0), H_ID - 1)).isEqualTo(addr.get(0));
    assertThat(AerePqIdentity.local(addr.get(0), H_ID)).isEqualTo(id.get(0));
    // below H_id the sets are addresses: the node is its address there, and an id is not this node
    assertThat(AerePqIdentity.isLocal(addr.get(0), addr.get(0), H_ID - 1)).isTrue();
    assertThat(AerePqIdentity.isLocal(id.get(0), addr.get(0), H_ID - 1)).isFalse();
    // from H_id the sets are ids: the node is its linked id, and its bare address is no longer a member form
    assertThat(AerePqIdentity.isLocal(id.get(0), addr.get(0), H_ID)).isTrue();
    assertThat(AerePqIdentity.isLocal(addr.get(0), addr.get(0), H_ID)).isFalse();
    assertThat(AerePqIdentity.isLocal(id.get(1), addr.get(0), H_ID)).isFalse();
  }

  /**
   * D-571: a later epoch moves row 0's ECDSA link to a new key. From that epoch the old key is no
   * longer row 0 (the proposer check, local(), already said so), so the node left on it is no voter
   * there; before that epoch it still is. The form without a height accepted the link of ANY
   * installed epoch and answered true on both sides.
   */
  @Test
  public void aKeyWhoseLinkANewerEpochReplacedIsNotLocalFromThatEpoch() {
    final Address moved = Address.fromHexString("0x00000000000000000000000000000000000000c1");
    final long bindB = H_ID + 100;
    installWithSecondEpoch(bindB, moved);
    assertThat(AerePqIdentity.isLocal(id.get(0), addr.get(0), bindB - 1)).isTrue();
    assertThat(AerePqIdentity.isLocal(id.get(0), addr.get(0), bindB)).isFalse();
    assertThat(AerePqIdentity.isLocal(id.get(0), addr.get(0), bindB + 1000)).isFalse();
    assertThat(AerePqIdentity.local(addr.get(0), bindB)).isEqualTo(addr.get(0));
  }

  /**
   * D-571, the other side: a node already running on the NEW key is row 0 only from the epoch that
   * links it, not while the earlier epoch is in force (local() names it by its bare address there,
   * and that address is in no set).
   */
  @Test
  public void aKeyLinkedOnlyByAFutureEpochIsNotLocalBeforeIt() {
    final Address moved = Address.fromHexString("0x00000000000000000000000000000000000000c1");
    final long bindB = H_ID + 100;
    installWithSecondEpoch(bindB, moved);
    assertThat(AerePqIdentity.isLocal(id.get(0), moved, bindB - 1)).isFalse();
    assertThat(AerePqIdentity.isLocal(id.get(0), moved, bindB)).isTrue();
    assertThat(AerePqIdentity.local(moved, bindB - 1)).isEqualTo(moved);
    assertThat(AerePqIdentity.local(moved, bindB)).isEqualTo(id.get(0));
  }

  /**
   * Installs the vector's epoch and a second one at bindB that differs only in row 0's ECDSA link. The
   * second epoch is built from the records directly (not loaded and verified): only the link rule of
   * the identity is under test here, and it reads nothing but the rows' ids and links.
   */
  private void installWithSecondEpoch(final long bindB, final Address row0Link) {
    final PqRegistryV3.Row r0 = epoch.rows().get(0);
    installWithSecondEpochRow0(
        bindB,
        new PqRegistryV3.Row(
            r0.index(),
            r0.id(),
            r0.keys(),
            r0.transport(),
            Map.of(),
            row0Link.getBytes().toArrayUnsafe(),
            null));
  }

  /** Installs the vector's epoch and a second one at bindB whose row 0 is the given record. */
  private void installWithSecondEpochRow0(final long bindB, final PqRegistryV3.Row row0) {
    installWithSecondEpochRow(bindB, row0);
  }

  /** Installs the vector's epoch and a second one at bindB whose row of the same index is the given record. */
  private void installWithSecondEpochRow(final long bindB, final PqRegistryV3.Row row) {
    final List<PqRegistryV3.Row> rows = new ArrayList<>();
    for (final PqRegistryV3.Row r : epoch.rows()) {
      rows.add(r.index() == row.index() ? row : r);
    }
    final PqRegistryV3.Registry b =
        new PqRegistryV3.Registry(
            epoch.chainId(), bindB, rows.size(), rows, epoch.rowHashes(), epoch.root(), epoch.hash());
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(epoch.bindHeight(), epoch);
    epochs.put(bindB, b);
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs));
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

  /**
   * D-571 (review of the branch): a later epoch that moves row 0's transport, installed before its
   * bind height, must not cut the node that still serves row 0 on the old transport; both are reached
   * while both epochs are installed. The form that read only the last epoch sent row 0's messages to
   * the new transport alone.
   */
  @Test
  public void anIdReachesItsTransportInEveryInstalledEpoch() {
    final PqRegistryV3.Row r0 = epoch.rows().get(0);
    final Address moved = Address.fromHexString("0x00000000000000000000000000000000000000d1");
    installWithSecondEpochRow0(
        H_ID + 100,
        new PqRegistryV3.Row(
            r0.index(),
            r0.id(),
            r0.keys(),
            moved.getBytes().toArrayUnsafe(),
            Map.of(),
            r0.ecdsaAddress(),
            null));
    assertThat(AerePqIdentity.transportTargets(List.of(id.get(0))))
        .as("row 0 reaches its transport in both installed epochs")
        .contains(List.of(Address.wrap(Bytes.wrap(r0.transport())), moved));
  }

  /**
   * D-571 (review of the branch): an id a later epoch no longer lists still reaches the transport an
   * earlier installed epoch gives it, instead of being sent to as if it were a node-key address.
   */
  @Test
  public void anIdALaterEpochDropsStillReachesItsTransport() {
    final PqRegistryV3.Row r0 = epoch.rows().get(0);
    final Address newId = Address.fromHexString("0x00000000000000000000000000000000000000e1");
    installWithSecondEpochRow0(
        H_ID + 100,
        new PqRegistryV3.Row(
            r0.index(),
            newId.getBytes().toArrayUnsafe(),
            r0.keys(),
            r0.transport(),
            Map.of(),
            r0.ecdsaAddress(),
            null));
    assertThat(AerePqIdentity.transportTargets(List.of(id.get(0))))
        .as("an id the later epoch drops reaches the transport of the earlier one")
        .contains(List.of(Address.wrap(Bytes.wrap(r0.transport()))));
  }

  /**
   * D-571 (verification of form 24, N6): an id listed with no transport in an OLDER installed epoch goes
   * to every peer even when a later epoch gives it a transport; the safe form holds in every epoch, not
   * only in the last one (a form that skipped a missing transport in the older epochs would send to the
   * later transport alone).
   */
  @Test
  public void anIdWithNoTransportInAnOlderEpochReachesEveryPeer() {
    final PqRegistryV3.Row r1 = epoch.rows().get(1);
    assertThat(r1.transport()).isNull();
    final Address given = Address.fromHexString("0x00000000000000000000000000000000000000d2");
    installWithSecondEpochRow(
        H_ID + 100,
        new PqRegistryV3.Row(
            r1.index(),
            r1.id(),
            r1.keys(),
            given.getBytes().toArrayUnsafe(),
            Map.of(),
            r1.ecdsaAddress(),
            null));
    assertThat(AerePqIdentity.transportTargets(List.of(id.get(1))))
        .as("row 1 has no transport in the older epoch: every peer, whatever the later epoch gives")
        .isEqualTo(Optional.empty());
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
