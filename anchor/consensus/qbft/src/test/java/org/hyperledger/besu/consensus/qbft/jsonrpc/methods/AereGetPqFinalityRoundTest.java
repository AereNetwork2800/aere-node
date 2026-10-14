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
package org.hyperledger.besu.consensus.qbft.jsonrpc.methods;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.JsonRpcRequest;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.JsonRpcRequestContext;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.JsonRpcSuccessResponse;
import org.hyperledger.besu.ethereum.api.query.BlockchainQueries;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * AERE 1(b), D-470, pasul 4 (2026-10-01): the AIP-21 record from H_r - 1 (project section 3.1 H; vector class VF). Each
 * round is verified over its own M_r and counted on its own; "post-quantum" iff ONE round reaches the quorum of verified
 * distinct signers. r0 = 4 and r2 = 3 verified at Q = 7 is "partial" (a sum over rounds would say 7); r2 brought to 7 is
 * "post-quantum" with decidedRound = 2. Below H_r the record is today's, field for field (L1).
 */
@ExtendWith(MockitoExtension.class)
public class AereGetPqFinalityRoundTest {

  private static final long CHAIN = 220_885L;
  private static final long H = 1_000L;
  private static final long V2 = 1_005L;
  private static final long HR = 1_100L;
  private static final long NUMBER = HR + 40L;
  private static final long BELOW = HR - 40L;
  private static final Hash HASH = Hash.fromHexString("0x" + "ab".repeat(32));

  @Mock private BlockchainQueries blockchainQueries;
  @Mock private BlockHeader header;
  @Mock private ValidatorProvider validatorProvider;

  private final PqSealCache cache = PqSealCache.instance();
  private final List<Object[]> verifierCalls = new ArrayList<>();

  @BeforeEach
  public void setUp() {
    cache.clear();
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN, H, Map.of(H, 3), OptionalInt.empty(), false, OptionalInt.empty(), OptionalInt.empty(), V2)
            .withCommitRoundBlock(HR));
    lenient().when(header.getHash()).thenReturn(HASH);
    lenient().when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validators(10));
  }

  @AfterEach
  public void tearDown() {
    cache.clear();
    PqAnchorProducer.useConfigForTesting(null);
  }

  @Test
  public void sealsOfDifferentRoundsAreNeverAddedUp() {
    at(NUMBER);
    hear(NUMBER, 0, 0, 4);
    hear(NUMBER, 2, 4, 7);
    final Map<String, Object> r = call(method(), NUMBER);
    assertThat(r.get("sealForm")).isEqualTo("anchor-round");
    assertThat(r.get("quorum")).isEqualTo(7);
    assertThat(r.get("falconSealsHeard")).isEqualTo(7);
    assertThat(r.get("finality"))
        .as("VF: r0 = 4 and r2 = 3 verified, Q = 7: partial, never post-quantum (4 + 3 is no quorum of one round)")
        .isEqualTo("partial");
    assertThat(r.get("decidedRound")).isNull();
    assertThat(r.get("recordRound")).as("the round with the most verified signers").isEqualTo(0);
    assertThat(r.get("falconSealsVerified")).isEqualTo(4);
    assertThat(r.get("commitRoundBlock")).isEqualTo(HR);
    @SuppressWarnings("unchecked")
    final List<Map<String, Object>> rounds = (List<Map<String, Object>>) r.get("rounds");
    assertThat(rounds).extracting(m -> m.get("round")).containsExactly(0, 2);
    assertThat(rounds).extracting(m -> m.get("falconSealsVerified")).containsExactly(4, 3);
    assertThat(rounds.get(1).get("signedMessage"))
        .as("each round carries ITS message")
        .isEqualTo(message(2).toHexString());
    // every seal was verified over the message of its own round
    for (final Object[] call : verifierCalls) {
      final int index = (int) call[1];
      assertThat(call[2]).isEqualTo(message(index < 4 ? 0 : 2));
    }
  }

  @Test
  public void aQuorumOfOneRoundIsPostQuantumAndNamesItsRound() {
    at(NUMBER);
    hear(NUMBER, 0, 0, 4);
    hear(NUMBER, 2, 0, 7);
    final Map<String, Object> r = call(method(), NUMBER);
    assertThat(r.get("finality")).isEqualTo("post-quantum");
    assertThat(r.get("decidedRound")).isEqualTo(2);
    assertThat(r.get("recordRound")).isEqualTo(2);
    assertThat(r.get("falconSealsVerified")).isEqualTo(7);
    assertThat(r.get("signedMessage")).isEqualTo(message(2).toHexString());
  }

  @Test
  public void aNonMemberAndASecondIndexOfAMemberCountForNothing() {
    at(NUMBER);
    hear(NUMBER, 2, 0, 6);
    hear(NUMBER, 2, 10, 12);
    final Map<String, Object> r = call(method(), NUMBER);
    assertThat(r.get("falconSealsHeard")).isEqualTo(8);
    assertThat(r.get("finality"))
        .as("six members, an outsider and a second index of member 0: six distinct members, not the quorum of seven")
        .isEqualTo("partial");
    assertThat(r.get("falconSealsVerified")).isEqualTo(6);
  }

  @Test
  public void belowHrTheRecordIsTodays() {
    at(BELOW);
    final List<FalconSeal> seals = new ArrayList<>();
    for (int i = 0; i < 7; i++) {
      seals.add(new FalconSeal(i, Bytes.of(0x29, i, 0)));
    }
    cache.record(BELOW, HASH, 0, seals);
    final Map<String, Object> r = call(method(), BELOW);
    assertThat(r.get("sealForm")).as("L1: below H_r - 1 the record keeps today's form").isEqualTo("anchor");
    assertThat(r).doesNotContainKeys("rounds", "decidedRound", "commitRoundBlock");
    assertThat(r.get("finality")).isEqualTo("post-quantum");
  }

  // ------------------------------------------------------------------------------------------------------------------

  private void at(final long n) {
    lenient().when(header.getNumber()).thenReturn(n);
    when(blockchainQueries.getBlockHeaderByNumber(n)).thenReturn(Optional.of(header));
  }

  private static Bytes32 message(final int round) {
    return Bytes32.leftPad(Bytes.of(0x5e, round));
  }

  private void hear(final long n, final int round, final int from, final int to) {
    final List<FalconSeal> seals = new ArrayList<>();
    for (int i = from; i < to; i++) {
      seals.add(new FalconSeal(i, Bytes.of(0x29, i, round)));
    }
    cache.record(n, HASH, round, seals);
  }

  private AereGetPqFinality method() {
    return new AereGetPqFinality(
        blockchainQueries,
        validatorProvider,
        cache,
        (n, i, m, s) -> {
          verifierCalls.add(new Object[] {n, i, m, s});
          // a seal verifies only over the message of the round it was made in (its third byte)
          return m.equals(message(s.get(2)));
        },
        (n, h) -> Optional.of(message(0)),
        (n, h, r) -> Optional.of(message(r)),
        // index i is member i of the ten; 10 is bound outside the set, 11 is a second index of member 0
        (n, i) -> i == 10 ? Address.fromHexString(String.format("0x%040x", 0xEEEE)) : i == 11 ? validators(10).get(0)
            : i >= 0 && i < 10 ? validators(10).get(i) : null);
  }

  private static List<Address> validators(final int n) {
    final List<Address> out = new ArrayList<>();
    for (int i = 0; i < n; i++) {
      out.add(Address.fromHexString(String.format("0x%040x", 0xA000 + i)));
    }
    return out;
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> call(final AereGetPqFinality method, final long n) {
    final JsonRpcRequestContext request =
        new JsonRpcRequestContext(new JsonRpcRequest("2.0", method.getName(), new Object[] {"0x" + Long.toHexString(n)}));
    final JsonRpcSuccessResponse response = (JsonRpcSuccessResponse) method.response(request);
    return (Map<String, Object>) response.getResult();
  }
}
