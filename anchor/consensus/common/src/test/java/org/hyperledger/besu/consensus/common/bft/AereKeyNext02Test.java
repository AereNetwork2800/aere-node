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

import org.hyperledger.besu.datatypes.Address;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.LongToIntFunction;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE AIP-22 stage E, draft 10.9 "Key registration", package E06 (written 2026-11-01): the startup guard KEY-NEXT-02
 * REFUSES, instead of skipping, a node that holds the Falcon-512 key of a row of a v3 epoch while its node key does not
 * resolve (by the inherited link, {@code idOfEcdsa}) to that row's id there. Both Besu guards are measured: the Falcon one
 * ({@link FalconSealSupport#keyNext02Refusal}) and the hybrid one ({@link HybridSealSupport#keyNext02Refusal}), through
 * their loops over every epoch from H_k, which their instance methods call.
 *
 * <p>The fixture can express each case (two node keys, two epochs, a relink, a row without a link): epoch A bound at 1000
 * (rows 0, 1, 2 linked to node keys A0, A1, A2) and epoch B bound at 2000 (row 0 inherits A0, row 1 RELINKED to A1N, a
 * change of node key with a new link; row 2 inherits A2; row 3 ADMITTED WITHOUT A LINK). Only the links and the rows
 * matter here, so the rows carry no keys and the index this node holds is given (what {@code localAt} resolves).
 *
 * <p>Each refusal is asked for by its REASON (the row, the id, what the node key resolves to), never by the bare fact.
 * The negative control (the runner's planting "key-next-02-continue") puts back the old skip, at run time: the cases
 * "admitted without a link", "old node key after the relink", "node-key change without a new link" and the hybrid one
 * turn red; "a key of one row, a node key of another" stays refused (the node resolves to a registered row there).
 */
public class AereKeyNext02Test {

  private static final Address A0 = addr(0xa0);
  private static final Address A1 = addr(0xa1);
  private static final Address A2 = addr(0xa2);
  private static final Address A1N = addr(0xb1);
  private static final Address A3 = addr(0xa3);
  private static final Address A1X = addr(0xc1);
  private static final Address READER = addr(0xee);
  private static final byte[] ID0 = id(0x10);
  private static final byte[] ID1 = id(0x11);
  private static final byte[] ID2 = id(0x12);
  private static final byte[] ID3 = id(0x13);

  private AerePqIdentity.Config config;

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

  @BeforeEach
  public void arm() {
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(1000L, epoch(1000L, List.of(row(0, ID0, A0), row(1, ID1, A1), row(2, ID2, A2))));
    epochs.put(
        2000L, epoch(2000L, List.of(row(0, ID0, null), row(1, ID1, A1N), row(2, ID2, null), row(3, ID3, null))));
    config = new AerePqIdentity.Config(1000L, epochs, 1000L);
    AerePqIdentity.uninstall();
    AerePqIdentity.install(config);
  }

  @AfterEach
  public void disarm() {
    AerePqIdentity.uninstall();
  }

  /** The index this node holds at a height: {@code below} under epoch A, {@code from} from epoch B (-1 = no key). */
  private static LongToIntFunction holds(final int below, final int from) {
    return h -> h >= 2000L ? from : below;
  }

  private Optional<String> falcon(final Address node, final LongToIntFunction idx) {
    return FalconSealSupport.keyNext02Refusal(node, config, idx);
  }

  private Optional<String> hybrid(final Address node, final LongToIntFunction idx) {
    final HybridSealProducer p =
        new HybridSealProducer(0L, PqSchemeSchedule.parse("0:falcon-512"), -1, Map.of(), 0L, Map.of(), idx);
    return HybridSealSupport.keyNext02Refusal(node, config, PqSchemeSchedule.parse("0:falcon-512"), p);
  }

  @Test
  public void aNodeLinkedInEveryEpochHoldingItsRowsKeyStarts() {
    assertThat(AerePqIdentity.author(A0, 2000L).getBytes().toArrayUnsafe())
        .as("control: the inherited link names the id in the later epoch")
        .isEqualTo(ID0);
    assertThat(falcon(A0, holds(0, 0))).as("today's form, a row linked to its node key").isEmpty();
    assertThat(falcon(A2, holds(2, 2))).isEmpty();
    assertThat(hybrid(A0, holds(0, 0))).isEmpty();
  }

  @Test
  public void aRowAdmittedWithoutALinkIsRefusedNotSkipped() {
    final Optional<String> r = falcon(A3, holds(-1, 3));
    assertThat(r).as("a row admitted without a link: the node does not recognize itself (10.9)").isPresent();
    assertThat(r.get())
        .startsWith("AERE-PQC-KEY-NEXT-02: REFUSING TO START")
        .contains("row 3")
        .contains("bound at 2000")
        .contains("does not resolve to that id")
        .contains("no row: " + A3);
  }

  @Test
  public void theOldNodeKeyAfterARelinkIsRefusedAtTheNewEpoch() {
    final Optional<String> r = falcon(A1, holds(1, 1));
    assertThat(r).as("the old node of the row, after a change of node key with a new link").isPresent();
    assertThat(r.get()).contains("row 1").contains("bound at 2000").contains("no row: " + A1);
  }

  @Test
  public void theSuccessorOfANodeKeyChangeStartsAndWithoutItsLinkIsRefused() {
    assertThat(falcon(A1N, holds(1, 1)))
        .as("the new node key, linked by the later epoch to the same id: not refused for the older epoch")
        .isEmpty();
    final TreeMap<Long, PqRegistryV3.Registry> onlyA = new TreeMap<>();
    onlyA.put(1000L, config.epochs().get(1000L));
    final AerePqIdentity.Config before = new AerePqIdentity.Config(1000L, onlyA, 1000L);
    AerePqIdentity.uninstall();
    AerePqIdentity.install(before);
    final Optional<String> r = FalconSealSupport.keyNext02Refusal(A1N, before, holds(1, 1));
    assertThat(r).as("control: without the later link the same node is refused").isPresent();
    assertThat(r.get()).contains("row 1").contains("bound at 1000");
  }

  @Test
  public void aNodeKeyChangeWithoutANewLinkIsRefused() {
    final Optional<String> r = falcon(A1X, holds(1, 1));
    assertThat(r).as("a node-key change without a new link").isPresent();
    assertThat(r.get()).contains("row 1").contains("bound at 1000").contains("no row: " + A1X);
  }

  @Test
  public void aKeyOfOneRowWithANodeKeyOfAnotherIsRefused() {
    final Optional<String> r = falcon(A2, holds(0, 0));
    assertThat(r).as("the key of row 0 with the node key of row 2").isPresent();
    assertThat(r.get()).contains("row 0").contains("the id of row 2");
  }

  @Test
  public void aReaderAndAValidatorWithoutItsKeyAreJudgedAsToday() {
    assertThat(falcon(READER, holds(-1, -1))).as("a reader: no key of a row, no row").isEmpty();
    assertThat(hybrid(READER, holds(-1, -1))).isEmpty();
    final Optional<String> r = falcon(A0, holds(0, -1));
    assertThat(r).as("today's coverage refusal is unchanged").isPresent();
    assertThat(r.get()).contains("is registered in the v3 epoch bound at 2000").contains("holds no Falcon key");
  }

  @Test
  public void theHybridGuardRefusesTheSameNodeForTheSameReason() {
    final Optional<String> r = hybrid(A3, holds(-1, 3));
    assertThat(r).as("the hybrid guard asks the same question (one function for both)").isPresent();
    assertThat(r.get()).contains("AERE-PQC-KEY-NEXT-02").contains("row 3").contains("no row: " + A3);
    assertThat(hybrid(A1N, holds(1, 1))).as("and excuses the same successor").isEmpty();
  }
}
