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
package org.hyperledger.besu.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), D-470, pasul 4 (2026-10-01): the propagation adoption gate (D-412 rule C) from H_r - 1 (project section 3.1 I).
 * Each round is verified over its own M_r; the MAXIMUM over rounds is compared with the quorum, never the sum. Ten
 * validators, Q = 7: r0 = 4 and r2 = 3 verified is refused under ENFORCE (a sum would adopt it), r2 = 7 is adopted, and a
 * quorum of seals made over another round's message is refused. The verifier here accepts a seal only over the message of
 * the round it was made in, so the gate is measured on WHICH message it asks for, not only on how many it counts.
 */
class PqTipAdoptionGateRoundTest {

  private static final long CHAIN_ID = 28_097L;
  private static final long H = 1_000L;
  private static final long V2 = 1_005L;
  private static final long HR = 1_100L;
  private static final Address LOCAL = Address.fromHexString("0x00000000000000000000000000000000000000b0");
  private static final AtomicLong TS = new AtomicLong(1_950_000_000L);

  private ValidatorProvider provider;
  private final List<Address> set = new ArrayList<>();

  @BeforeEach
  void setUp() {
    AerePqIdentity.uninstall();
    PqSealCache.instance().clear();
    set.clear();
    set.add(LOCAL);
    for (int i = 1; i < 10; i++) {
      set.add(Address.fromHexString(String.format("0x%040x", 0xB0 + i)));
    }
    provider = mock(ValidatorProvider.class);
    when(provider.getValidatorsForBlock(any())).thenReturn(set);
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 3), OptionalInt.empty(), false, OptionalInt.empty(), OptionalInt.empty(), V2)
            .withCommitRoundBlock(HR));
  }

  @AfterEach
  void tearDown() {
    AerePqIdentity.uninstall();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
  }

  @Test
  void theMaximumOverRoundsIsComparedNeverTheSum() {
    final BlockHeader h = header(HR + 10L);
    hear(h, 0, 0, 4);
    hear(h, 2, 4, 7);
    final PqTipAdoptionGate g = gate(h);
    assertThat(g.mayAdopt(h, header(HR + 9L)))
        .as("r0 = 4 and r2 = 3 verified, Q = 7: refused (a sum over rounds would have adopted it)")
        .isFalse();
    assertThat(g.wouldRefuseCount()).isEqualTo(1);
  }

  @Test
  void aQuorumOfOneRoundIsAdopted() {
    final BlockHeader h = header(HR + 11L);
    hear(h, 0, 0, 4);
    hear(h, 2, 0, 7);
    final PqTipAdoptionGate g = gate(h);
    assertThat(g.mayAdopt(h, header(HR + 10L))).isTrue();
    assertThat(g.wouldRefuseCount()).isZero();
  }

  @Test
  void aQuorumOfSealsOverAnotherRoundsMessageIsRefused() {
    final BlockHeader h = header(HR + 12L);
    // seven seals recorded under round 3 but made over M_0: none verifies over M_3
    final List<FalconSeal> copied = new ArrayList<>();
    for (int i = 0; i < 7; i++) {
      copied.add(new FalconSeal(i, Bytes.of(0x29, 0, i)));
    }
    PqSealCache.instance().record(h.getNumber(), h.getHash(), 3, copied);
    final PqTipAdoptionGate g = gate(h);
    assertThat(g.mayAdopt(h, header(HR + 11L))).isFalse();
  }

  // ------------------------------------------------------------------------------------------------------------------

  private static BlockHeader header(final long number) {
    return new BlockHeaderTestFixture().number(number).timestamp(TS.incrementAndGet()).buildHeader();
  }

  /** Seals of indices [from, to) made in {@code round} (its byte 1), recorded under that round. */
  private static void hear(final BlockHeader h, final int round, final int from, final int to) {
    final List<FalconSeal> seals = new ArrayList<>();
    for (int i = from; i < to; i++) {
      seals.add(new FalconSeal(i, Bytes.of(0x29, round, i)));
    }
    PqSealCache.instance().record(h.getNumber(), h.getHash(), round, seals);
  }

  /** ENFORCE, stage 5 active everywhere; a seal verifies only over M_r of the round it was made in (its byte 1). */
  private PqTipAdoptionGate gate(final BlockHeader h) {
    return new PqTipAdoptionGate(
        provider,
        LOCAL,
        CHAIN_ID,
        PqSealCache.instance(),
        (n, i, m, s) -> m.equals(PqAnchor.commitMessageRound(CHAIN_ID, n, s.get(1), h.getHash().getBytes())),
        true,
        x -> true,
        // index i is member i; 10 is bound outside the set, 11 is a second index of member 0
        (n, i) -> i == 10 ? Address.fromHexString("0x" + "e".repeat(40)) : i == 11 ? set.get(0)
            : i >= 0 && i < set.size() ? set.get(i) : null);
  }

  @Test
  void aNonMemberAndASecondIndexOfAMemberCountForNothing() {
    final BlockHeader h = header(HR + 13L);
    hear(h, 1, 0, 6);
    hear(h, 1, 10, 12);
    assertThat(gate(h).mayAdopt(h, header(HR + 12L)))
        .as("six members, an outsider and a second index of member 0: six distinct members, not the quorum of seven")
        .isFalse();
  }
}
