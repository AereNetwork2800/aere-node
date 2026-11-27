/*
 * Copyright contributors to the Aere Network.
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
package org.hyperledger.besu.ethereum.mainnet;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.datatypes.Address;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import com.google.common.collect.HashMultimap;
import com.google.common.collect.Multimap;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.bytes.DelegatingBytes;
import org.apache.tuweni.bytes.DelegatingBytes32;
import org.junit.jupiter.api.Test;

/**
 * AERE D-620 p4r9 (GHSA-p4r9-732h-pw8w, upstream d89bec82ce09): the EIP-2930 warm sets a transaction builds from its access list
 * are sorted, not hashed. Address and Bytes32 have a grindable base-31 hashCode and neither declares Comparable of itself, so a
 * hashed set of colliding keys is probed with equals() on every insertion: measured on the -2n jars, 4,000 colliding slots cost
 * 8 million probes and 1.2 s in a HashMultimap, about what one 128 KiB transaction can carry. The first two cases build N keys
 * that share ONE hashCode (checked first: a fixture that does not collide could not express the attack), fill the processor's
 * own structures the way it does (putAll per entry, add per address) and count the probes; the sorted forms make none. The third
 * shows the change is neutral: the sorted structures hold exactly what the hashed ones held, a repeated slot once.
 */
class AereD620Eip2930WarmSetsCollisionTest {

  private static final int N = 2_000;

  /** A storage slot whose equals() is counted: a hashed set probes a bucket with the new key's equals(). */
  private static final class CountedSlot extends DelegatingBytes32 {
    private final AtomicLong probes;

    CountedSlot(final Bytes32 delegate, final AtomicLong probes) {
      super(delegate);
      this.probes = probes;
    }

    @Override
    public boolean equals(final Object o) {
      probes.incrementAndGet();
      return super.equals(o);
    }

    @Override
    public int hashCode() {
      return super.hashCode();
    }
  }

  /** The bytes under an Address: Address.equals() compares toArrayUnsafe() of both sides, so every probe reads them. */
  private static final class CountedBytes extends DelegatingBytes {
    private final AtomicLong probes;

    CountedBytes(final Bytes delegate, final AtomicLong probes) {
      super(delegate);
      this.probes = probes;
    }

    @Override
    public byte[] toArrayUnsafe() {
      probes.incrementAndGet();
      return super.toArrayUnsafe();
    }
  }

  /** N distinct keys of {@code size} bytes sharing one base-31 hashCode: byte pairs (v, 93 - 31 v), v in 0..3. */
  private static List<byte[]> colliding(final int n, final int size) {
    final List<byte[]> out = new ArrayList<>(n);
    for (int k = 0; k < n; k++) {
      final byte[] b = new byte[size];
      int r = k;
      for (int p = 0; 2 * p + 1 < size; p++) {
        final int v = r % 4;
        r /= 4;
        b[2 * p] = (byte) v;
        b[2 * p + 1] = (byte) (93 - 31 * v);
      }
      out.add(b);
    }
    return out;
  }

  private static Address address(final int i) {
    return Address.fromHexString(String.format("0x%040x", i));
  }

  private static Bytes32 slot(final int i) {
    return Bytes32.fromHexString(String.format("0x%064x", i));
  }

  @Test
  void warmStorageTakesCollidingSlotsWithoutProbes() {
    final AtomicLong probes = new AtomicLong();
    final List<Bytes32> slots = new ArrayList<>(N);
    final Set<Integer> hashes = new HashSet<>();
    for (final byte[] b : colliding(N, Bytes32.SIZE)) {
      final CountedSlot s = new CountedSlot(Bytes32.wrap(b), probes);
      slots.add(s);
      hashes.add(s.hashCode());
    }
    assertThat(hashes).as("fixture: the %d slots share one hashCode", N).hasSize(1);
    final Multimap<Address, Bytes32> warm = MainnetTransactionProcessor.eip2930WarmStorage();
    probes.set(0);
    warm.putAll(address(0xaa), slots);
    final long seen = probes.get();
    assertThat(warm.size()).as("every distinct slot is kept").isEqualTo(N);
    assertThat(seen).as("hash probes while inserting %d colliding storage slots", N).isLessThan(N);
  }

  @Test
  void warmAddressSetTakesCollidingAddressesWithoutProbes() {
    final AtomicLong probes = new AtomicLong();
    final List<Address> addresses = new ArrayList<>(N);
    final Set<Integer> hashes = new HashSet<>();
    for (final byte[] b : colliding(N, Address.SIZE)) {
      final Bytes bytes = new CountedBytes(Bytes.wrap(b), probes);
      addresses.add(Address.wrap(bytes));
      hashes.add(bytes.hashCode());
    }
    assertThat(hashes).as("fixture: the %d addresses share one hashCode", N).hasSize(1);
    final Set<Address> warm = MainnetTransactionProcessor.eip2930WarmAddressSet();
    probes.set(0);
    for (final Address a : addresses) {
      warm.add(a);
    }
    final long seen = probes.get();
    assertThat(warm).as("every distinct address is kept").hasSize(N);
    assertThat(seen).as("hash probes while inserting %d colliding addresses", N).isLessThan(N);
  }

  @Test
  void sortedWarmSetsHoldWhatTheHashedOnesHeld() {
    // an access list with repeated addresses and slots, as a transaction may carry them
    final List<Address> entries = List.of(address(1), address(2), address(1), address(3), address(2));
    final List<List<Bytes32>> keys =
        List.of(
            List.of(slot(1), slot(2), slot(1)),
            List.of(),
            List.of(slot(2), slot(3)),
            List.of(slot(9)),
            List.of(slot(2)));
    final Set<Address> hashedAddresses = new HashSet<>();
    final Multimap<Address, Bytes32> hashedStorage = HashMultimap.create();
    final Set<Address> sortedAddresses = MainnetTransactionProcessor.eip2930WarmAddressSet();
    final Multimap<Address, Bytes32> sortedStorage = MainnetTransactionProcessor.eip2930WarmStorage();
    for (int i = 0; i < entries.size(); i++) {
      hashedAddresses.add(entries.get(i));
      hashedStorage.putAll(entries.get(i), keys.get(i));
      sortedAddresses.add(entries.get(i));
      sortedStorage.putAll(entries.get(i), keys.get(i));
    }
    assertThat(sortedAddresses).isEqualTo(hashedAddresses).hasSize(3);
    assertThat(sortedStorage).isEqualTo(hashedStorage);
    assertThat(sortedStorage.size()).as("address 1 holds slots 1, 2, 3 once each").isEqualTo(5);
  }
}
