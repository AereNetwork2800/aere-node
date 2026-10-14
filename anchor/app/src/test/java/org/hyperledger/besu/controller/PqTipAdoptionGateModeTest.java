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
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * D-419 (2026-09-27): the Rule C tip adoption gate in its two modes. OBSERVE (the default) computes the same
 * verdict as ENFORCE, counts the blocks it would refuse, and adopts them; ENFORCE refuses. Every case has its
 * opposite: the same block without a quorum is refused under ENFORCE and adopted under OBSERVE, and a quorum of
 * seals that do NOT verify is refused under ENFORCE, so the gate verifies seals and does not merely count them.
 */
class PqTipAdoptionGateModeTest {

  private static final long H_HDR = 100L;
  private static final long CHAIN_ID = 28098L;
  private static final Address LOCAL = Address.fromHexString("0x00000000000000000000000000000000000000a1");
  private static final List<Address> SET =
      List.of(
          LOCAL,
          Address.fromHexString("0x00000000000000000000000000000000000000a2"),
          Address.fromHexString("0x00000000000000000000000000000000000000a3"),
          Address.fromHexString("0x00000000000000000000000000000000000000a4"));
  // a distinct timestamp per header, so every test reads its own seal-cache entry from the shared singleton
  private static final AtomicLong TS = new AtomicLong(1_900_000_000L);

  private ValidatorProvider provider;

  @BeforeEach
  void setUp() {
    // no v3 identity installed: isLocal falls back to address equality, which is what this set uses
    AerePqIdentity.uninstall();
    provider = mock(ValidatorProvider.class);
    when(provider.getValidatorsForBlock(any())).thenReturn(SET);
  }

  @AfterEach
  void tearDown() {
    AerePqIdentity.uninstall();
  }

  private static BlockHeader header(final long number) {
    return new BlockHeaderTestFixture().number(number).timestamp(TS.incrementAndGet()).buildHeader();
  }

  private PqTipAdoptionGate gate(final boolean enforce, final boolean sealsVerify) {
    return new PqTipAdoptionGate(
        provider,
        LOCAL,
        CHAIN_ID,
        PqSealCache.instance(),
        (n, i, m, s) -> sealsVerify,
        enforce,
        h -> h >= H_HDR);
  }

  private static void recordSeals(final BlockHeader h, final int count) {
    final List<FalconSeal> seals =
        java.util.stream.IntStream.range(0, count)
            .mapToObj(i -> new FalconSeal(i, Bytes.of(i + 1)))
            .toList();
    PqSealCache.instance().record(h.getNumber(), h.getHash(), 0, seals);
  }

  @Test
  void enforceRefusesATipBlockWithoutAQuorum() {
    final BlockHeader h = header(150);
    final PqTipAdoptionGate g = gate(true, true);
    assertThat(g.mayAdopt(h, header(149))).isFalse();
    assertThat(g.wouldRefuseCount()).isEqualTo(1);
  }

  @Test
  void observeAdoptsTheSameBlockAndCountsIt() {
    final BlockHeader h = header(150);
    final PqTipAdoptionGate g = gate(false, true);
    assertThat(g.mayAdopt(h, header(149))).isTrue();
    assertThat(g.wouldRefuseCount()).isEqualTo(1);
  }

  @Test
  void enforceAdoptsWithAVerifiedQuorum() {
    final BlockHeader h = header(151);
    recordSeals(h, 3); // quorum of 4 validators is 3
    final PqTipAdoptionGate g = gate(true, true);
    assertThat(g.mayAdopt(h, header(150))).isTrue();
    assertThat(g.wouldRefuseCount()).isZero();
  }

  @Test
  void enforceRefusesAQuorumOfSealsThatDoNotVerify() {
    final BlockHeader h = header(152);
    recordSeals(h, 4);
    final PqTipAdoptionGate g = gate(true, false);
    assertThat(g.mayAdopt(h, header(151))).isFalse();
    assertThat(g.wouldRefuseCount()).isEqualTo(1);
  }

  @Test
  void belowHdrNeitherModeGatesOrCounts() {
    final BlockHeader h = header(H_HDR - 1);
    final PqTipAdoptionGate e = gate(true, true);
    final PqTipAdoptionGate o = gate(false, true);
    assertThat(e.mayAdopt(h, header(H_HDR - 2))).isTrue();
    assertThat(o.mayAdopt(h, header(H_HDR - 2))).isTrue();
    assertThat(e.wouldRefuseCount()).isZero();
    assertThat(o.wouldRefuseCount()).isZero();
  }

  @Test
  void aNodeOutsideTheSetIsNotGatedEvenInEnforce() {
    when(provider.getValidatorsForBlock(any())).thenReturn(SET.subList(1, 4));
    final PqTipAdoptionGate g = gate(true, true);
    assertThat(g.mayAdopt(header(153), header(152))).isTrue();
    assertThat(g.wouldRefuseCount()).isZero();
  }

  @Test
  void enforceMustBeAskedForExplicitly() {
    assertThat(PqTipAdoptionGate.enforceRequested(null, null)).isFalse();
    assertThat(PqTipAdoptionGate.enforceRequested("", "  ")).isFalse();
    assertThat(PqTipAdoptionGate.enforceRequested("observe", null)).isFalse();
    assertThat(PqTipAdoptionGate.enforceRequested("bogus", null)).isFalse();
    assertThat(PqTipAdoptionGate.enforceRequested("enforce", null)).isTrue();
    assertThat(PqTipAdoptionGate.enforceRequested(" ENFORCE ", null)).isTrue();
    assertThat(PqTipAdoptionGate.enforceRequested(null, "enforce")).isTrue();
    // the system property wins over the environment when both are set
    assertThat(PqTipAdoptionGate.enforceRequested("observe", "enforce")).isFalse();
  }

  @Test
  void theProductionConstructorDefaultsToObserve() {
    final String before = System.getProperty(PqTipAdoptionGate.PROPERTY_MODE);
    try {
      System.clearProperty(PqTipAdoptionGate.PROPERTY_MODE);
      if (System.getenv(PqTipAdoptionGate.ENV_MODE) == null) {
        assertThat(new PqTipAdoptionGate(provider, LOCAL, CHAIN_ID).isEnforcing()).isFalse();
      }
      System.setProperty(PqTipAdoptionGate.PROPERTY_MODE, "enforce");
      assertThat(new PqTipAdoptionGate(provider, LOCAL, CHAIN_ID).isEnforcing()).isTrue();
    } finally {
      if (before == null) {
        System.clearProperty(PqTipAdoptionGate.PROPERTY_MODE);
      } else {
        System.setProperty(PqTipAdoptionGate.PROPERTY_MODE, before);
      }
    }
  }
}
