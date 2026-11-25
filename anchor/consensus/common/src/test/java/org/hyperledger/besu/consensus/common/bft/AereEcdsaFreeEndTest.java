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

import org.hyperledger.besu.datatypes.Address;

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
 * AERE AIP-22 stage E (b), package E14 (written 2026-11-17): the end height of stage E ({@code aere.pq.ecdsaFreeEndBlock},
 * draft 10.2 "Ending stage E", 10.12 (9)). What it asks: stage E is the interval [H_e, end) in the one predicate every reader
 * asks ({@link AerePqEcdsaFree#active}); unset, nothing changes; and the startup guard AERE-PQC-E-07 refuses an end height
 * without H_e, at or below H_e, or at which a row of an epoch in force from it carries no ECDSA link (own or inherited by
 * id), naming the row. The fixture expresses the attack of the guard: two epochs, a row with its own link, a row with an
 * inherited link, a row whose old link a newer epoch gave to another id, and a row that never carried one.
 */
public class AereEcdsaFreeEndTest {

  private static final long H_E = 7_000L;
  private static final long END = 9_000L;

  private static final Address A0 = addr(0xa0);
  private static final Address A1 = addr(0xa1);
  private static final Address A2 = addr(0xa2);
  private static final byte[] ID0 = id(0x10);
  private static final byte[] ID1 = id(0x11);
  private static final byte[] ID2 = id(0x12);
  private static final byte[] ID3 = id(0x13);

  private String propBefore;
  private String endBefore;

  private static Address addr(final int b) {
    final byte[] a = new byte[20];
    java.util.Arrays.fill(a, (byte) b);
    return Address.wrap(Bytes.wrap(a));
  }

  private static byte[] id(final int b) {
    final byte[] a = new byte[20];
    java.util.Arrays.fill(a, (byte) b);
    return a;
  }

  private static PqRegistryV3.Row row(final int index, final byte[] id, final Address link) {
    return new PqRegistryV3.Row(
        index, id, new TreeMap<>(), null, Map.of(), link == null ? null : link.getBytes().toArray(), null);
  }

  private static PqRegistryV3.Registry epoch(final long bind, final List<PqRegistryV3.Row> rows) {
    return new PqRegistryV3.Registry(2800L, bind, rows.size(), rows, List.of(), Bytes32.ZERO, Bytes32.ZERO);
  }

  /** Epoch 1000: three rows, each with its own link. Epoch 2000: the links are inherited by id (null rows). */
  private static void armIdentity(final List<PqRegistryV3.Row> later, final long laterBind) {
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(1000L, epoch(1000L, List.of(row(0, ID0, A0), row(1, ID1, A1), row(2, ID2, A2))));
    epochs.put(2000L, epoch(2000L, List.of(row(0, ID0, null), row(1, ID1, null), row(2, ID2, null))));
    if (later != null) {
      epochs.put(laterBind, epoch(laterBind, later));
    }
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(1000L, epochs, 1000L));
  }

  @BeforeEach
  public void save() {
    propBefore = System.getProperty(AerePqEcdsaFree.PROPERTY);
    endBefore = System.getProperty(AerePqEcdsaFree.PROPERTY_END);
    System.clearProperty(AerePqEcdsaFree.PROPERTY);
    System.clearProperty(AerePqEcdsaFree.PROPERTY_END);
    AerePqEcdsaFree.uninstall();
    AerePqIdentity.uninstall();
  }

  @AfterEach
  public void putBack() {
    AerePqEcdsaFree.uninstall();
    AerePqIdentity.uninstall();
    restore(AerePqEcdsaFree.PROPERTY, propBefore);
    restore(AerePqEcdsaFree.PROPERTY_END, endBefore);
  }

  private static void restore(final String k, final String v) {
    if (v == null) {
      System.clearProperty(k);
    } else {
      System.setProperty(k, v);
    }
  }

  @Test
  public void stageEIsTheIntervalFromHeToTheEnd() {
    AerePqEcdsaFree.install(H_E);
    AerePqEcdsaFree.installEnd(END);
    assertThat(AerePqEcdsaFree.active(H_E - 1)).as("below H_e: the envelope").isFalse();
    assertThat(AerePqEcdsaFree.active(H_E)).as("at H_e: stage E").isTrue();
    assertThat(AerePqEcdsaFree.active(END - 1)).as("the last height of stage E").isTrue();
    assertThat(AerePqEcdsaFree.active(END)).as("at the end height: the envelope again").isFalse();
    assertThat(AerePqEcdsaFree.active(END + 1_000_000L)).as("after the end height: the envelope").isFalse();
    assertThat(AerePqEcdsaFree.active(Long.MAX_VALUE)).isFalse();
  }

  @Test
  public void withTheEndUnsetNothingChangesFromE06() {
    AerePqEcdsaFree.install(H_E);
    assertThat(AerePqEcdsaFree.ecdsaFreeEndBlock()).isEqualTo(AerePqIdentity.NEVER);
    assertThat(AerePqEcdsaFree.active(H_E - 1)).isFalse();
    assertThat(AerePqEcdsaFree.active(H_E)).isTrue();
    assertThat(AerePqEcdsaFree.active(Long.MAX_VALUE - 1)).as("no upper bound with the end unset").isTrue();
    assertThat(AerePqEcdsaFree.endRefusal(H_E, AerePqIdentity.NEVER)).as("unset end: nothing judged").isEmpty();
    assertThat(AerePqEcdsaFree.endRefusal(AerePqIdentity.NEVER, AerePqIdentity.NEVER)).isEmpty();
    AerePqEcdsaFree.uninstall();
    AerePqEcdsaFree.installEnd(END);
    assertThat(AerePqEcdsaFree.active(END - 1)).as("an end height alone arms nothing").isFalse();
    assertThat(AerePqEcdsaFree.active(END)).isFalse();
  }

  @Test
  public void anEndWithoutHeOrNotAboveItIsRefused() {
    armIdentity(null, 0L);
    assertThat(AerePqEcdsaFree.endRefusal(AerePqIdentity.NEVER, END))
        .hasValueSatisfying(
            r -> assertThat(r).startsWith(AerePqEcdsaFree.CODE_E07).contains("is set without aere.pq.ecdsaFreeBlock"));
    for (final long bad : new long[] {H_E, H_E - 1, 1L}) {
      assertThat(AerePqEcdsaFree.endRefusal(H_E, bad))
          .as("end %s", bad)
          .hasValueSatisfying(r -> assertThat(r).startsWith(AerePqEcdsaFree.CODE_E07).contains("is not above H_e=" + H_E));
    }
    assertThat(AerePqEcdsaFree.endRefusal(H_E, H_E + 1)).as("positive control: the first height above H_e").isEmpty();
    assertThat(AerePqEcdsaFree.endRefusal(H_E, END)).as("positive control: every row linked").isEmpty();
  }

  @Test
  public void withoutAnInstalledRegistryTheEndCannotBeJudgedAndIsRefused() {
    assertThat(AerePqEcdsaFree.endRefusal(H_E, END))
        .hasValueSatisfying(r -> assertThat(r).startsWith(AerePqEcdsaFree.CODE_E07).contains("cannot be judged"));
  }

  @Test
  public void anInheritedLinkCountsAndARowNeverLinkedIsRefusedByName() {
    // a later epoch (bound at 8000, in force at END) admits ID3, which never carried a link
    armIdentity(List.of(row(0, ID0, null), row(1, ID1, null), row(2, ID2, null), row(3, ID3, null)), 8000L);
    assertThat(AerePqIdentity.linkedEcdsaOf(ID0, END)).as("inherited by id from epoch 1000").contains(A0);
    assertThat(AerePqIdentity.linkedEcdsaOf(ID3, END)).as("a row never linked").isEmpty();
    final Optional<String> r = AerePqEcdsaFree.endRefusal(H_E, END);
    assertThat(r)
        .hasValueSatisfying(
            v ->
                assertThat(v)
                    .startsWith(AerePqEcdsaFree.CODE_E07)
                    .contains("row 3 (id 0x" + Bytes.wrap(ID3).toUnprefixedHexString() + ")")
                    .contains("epoch bound at 8000")
                    .doesNotContain("row 0 ")
                    .doesNotContain("row 1 ")
                    .doesNotContain("row 2 "));
    // the same epoch bound ABOVE the end height is judged too: from the end every height needs the link
    armIdentity(List.of(row(0, ID0, null), row(1, ID1, null), row(2, ID2, null), row(3, ID3, null)), 9500L);
    assertThat(AerePqEcdsaFree.endRefusal(H_E, END))
        .as("an epoch bound after the end height")
        .hasValueSatisfying(v -> assertThat(v).contains("row 3 ").contains("epoch bound at 9500, judged at 9500"));
    // positive control: the admitted row with its own link passes
    armIdentity(List.of(row(0, ID0, null), row(1, ID1, null), row(2, ID2, null), row(3, ID3, addr(0xa3))), 8000L);
    assertThat(AerePqEcdsaFree.endRefusal(H_E, END)).as("the new row carries its own link").isEmpty();
  }

  @Test
  public void aLinkANewerEpochGaveToAnotherIdIsNoLink() {
    // epoch 8000: ID2 takes A1 (the old address of ID1); ID1 keeps no link of its own, so its inherited A1 now names ID2
    armIdentity(List.of(row(0, ID0, null), row(1, ID1, null), row(2, ID2, A1)), 8000L);
    assertThat(AerePqIdentity.linkedEcdsaOf(ID2, END)).contains(A1);
    assertThat(AerePqIdentity.linkedEcdsaOf(ID1, END)).as("A1 now resolves to ID2").isEmpty();
    assertThat(AerePqEcdsaFree.endRefusal(H_E, END))
        .hasValueSatisfying(v -> assertThat(v).contains("row 1 ").doesNotContain("row 2 ").doesNotContain("row 0 "));
  }

  @Test
  public void theConfiguredEndIsReadFromItsOwnPropertyAndAMalformedValueRefuses() {
    System.setProperty(AerePqEcdsaFree.PROPERTY, Long.toString(H_E));
    System.setProperty(AerePqEcdsaFree.PROPERTY_END, " " + END + " ");
    AerePqEcdsaFree.installFromSystemProperties();
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).isEqualTo(H_E);
    assertThat(AerePqEcdsaFree.ecdsaFreeEndBlock()).isEqualTo(END);
    // "+9000" and an Arabic-Indic digit: Long.parseLong took them, the second client refuses them (revision of E14, 2026-11-18)
    for (final String bad : new String[] {"0", "-5", "9e3", "x", "+9000", "9٠٠٠"}) {
      AerePqEcdsaFree.uninstall();
      System.setProperty(AerePqEcdsaFree.PROPERTY_END, bad);
      assertThatThrownBy(AerePqEcdsaFree::installFromSystemProperties)
          .as("end '%s'", bad)
          .hasMessageStartingWith(AerePqEcdsaFree.CODE_E07)
          .hasMessageContaining("is not a height");
      assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).as("nothing armed on a malformed end").isEqualTo(AerePqIdentity.NEVER);
    }
    System.setProperty(AerePqEcdsaFree.PROPERTY_END, " ");
    AerePqEcdsaFree.uninstall();
    AerePqEcdsaFree.installFromSystemProperties();
    assertThat(AerePqEcdsaFree.ecdsaFreeEndBlock()).as("blank: never").isEqualTo(AerePqIdentity.NEVER);
    assertThatThrownBy(() -> AerePqEcdsaFree.installEnd(0L)).hasMessageStartingWith(AerePqEcdsaFree.CODE_E07);
  }

  @Test
  public void uninstallDropsBothHeights() {
    AerePqEcdsaFree.install(H_E);
    AerePqEcdsaFree.installEnd(END);
    AerePqEcdsaFree.uninstall();
    assertThat(AerePqEcdsaFree.ecdsaFreeBlock()).isEqualTo(AerePqIdentity.NEVER);
    assertThat(AerePqEcdsaFree.ecdsaFreeEndBlock()).isEqualTo(AerePqIdentity.NEVER);
    assertThat(AerePqEcdsaFree.active(END - 1)).isFalse();
  }
}
