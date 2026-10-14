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
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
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

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * AIP-21: the finality record is a MEASUREMENT of the seals heard, re-verified, against the chain's
 * commit quorum; every claim it can make has its negative pair here (too few signers, none verifying,
 * nothing heard, a form that cannot be rebuilt), and the verifier is consulted with the exact message
 * and signature, so a stub that verifies nothing turns the verdict from post-quantum to none.
 */
@ExtendWith(MockitoExtension.class)
public class AereGetPqFinalityTest {

  private static final long NUMBER = 19_018_096L;
  private static final Hash HASH = Hash.fromHexString("0xf776f80e1710dc0e0f1927958dd589b98fc35ce8b9854e4fdb12320459fbb3f1");
  private static final Bytes MESSAGE = Bytes32.fromHexStringLenient("0x1122");

  @Mock private BlockchainQueries blockchainQueries;
  @Mock private BlockHeader header;
  @Mock private ValidatorProvider validatorProvider;

  private final PqSealCache cache = PqSealCache.instance();
  private final List<Object[]> verifierCalls = new ArrayList<>();

  @BeforeEach
  public void setUp() {
    cache.clear();
    // lenient: the name and unknown-block cases never touch the header, and strict stubs would call that a defect
    lenient().when(header.getNumber()).thenReturn(NUMBER);
    lenient().when(header.getHash()).thenReturn(HASH);
  }

  @AfterEach
  public void tearDown() {
    cache.clear();
  }

  private static List<Address> validators(final int n) {
    final List<Address> out = new ArrayList<>();
    for (int i = 0; i < n; i++) {
      out.add(Address.fromHexString(String.format("0x%040x", 0xA000 + i)));
    }
    return out;
  }

  private void heard(final int count) {
    final List<FalconSeal> seals = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      seals.add(new FalconSeal(i, Bytes.of(0x29, i, 7, 7, 7)));
    }
    cache.record(NUMBER, HASH, 0, seals);
  }

  private AereGetPqFinality method(final int verifyBelowIndex, final Optional<Bytes> message) {
    return new AereGetPqFinality(
        blockchainQueries,
        validatorProvider,
        cache,
        (n, i, m, s) -> {
          verifierCalls.add(new Object[] {n, i, m, s});
          return i < verifyBelowIndex;
        },
        (n, h) -> message);
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> call(final AereGetPqFinality method, final Object... params) {
    final JsonRpcRequestContext request =
        new JsonRpcRequestContext(new JsonRpcRequest("2.0", method.getName(), params));
    final JsonRpcSuccessResponse response = (JsonRpcSuccessResponse) method.response(request);
    return (Map<String, Object>) response.getResult();
  }

  @Test
  public void nameIsTheAipMethod() {
    assertThat(method(7, Optional.of(MESSAGE)).getName()).isEqualTo("aere_getPqFinality");
  }

  @Test
  public void quorumOfVerifiedDistinctSignersIsPostQuantumFinality() {
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validators(7));
    when(blockchainQueries.getBlockHeaderByNumber(NUMBER)).thenReturn(Optional.of(header));
    heard(7);
    final Map<String, Object> r = call(method(5, Optional.of(MESSAGE)), "0x" + Long.toHexString(NUMBER));
    assertThat(r.get("finality")).isEqualTo("post-quantum");
    assertThat(r.get("quorum")).isEqualTo(5);
    assertThat(r.get("falconSealsHeard")).isEqualTo(7);
    assertThat(r.get("falconSealsVerified")).isEqualTo(5);
    assertThat(r.get("sealForm")).isEqualTo("anchor");
    assertThat(r.get("signedMessage")).isEqualTo(MESSAGE.toHexString());
    // the verifier saw exactly the message and each seal's own signature
    assertThat(verifierCalls).hasSize(7);
    assertThat(verifierCalls.get(3)[1]).isEqualTo(3);
    assertThat(verifierCalls.get(3)[2]).isEqualTo(MESSAGE);
    assertThat(verifierCalls.get(3)[3]).isEqualTo(Bytes.of(0x29, 3, 7, 7, 7));
  }

  @Test
  public void oneSignerShortOfQuorumIsPartial() {
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validators(7));
    when(blockchainQueries.getBlockHeaderByNumber(NUMBER)).thenReturn(Optional.of(header));
    heard(7);
    final Map<String, Object> r = call(method(4, Optional.of(MESSAGE)), "0x" + Long.toHexString(NUMBER));
    assertThat(r.get("finality")).isEqualTo("partial");
    assertThat(r.get("falconSealsVerified")).isEqualTo(4);
  }

  @Test
  public void negativeControlNothingVerifiesIsNone() {
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validators(7));
    when(blockchainQueries.getBlockHeaderByNumber(NUMBER)).thenReturn(Optional.of(header));
    heard(7);
    final Map<String, Object> r = call(method(0, Optional.of(MESSAGE)), "0x" + Long.toHexString(NUMBER));
    assertThat(r.get("finality")).isEqualTo("none");
    assertThat(r.get("falconSealsVerified")).isEqualTo(0);
    assertThat(r.get("falconSealsHeard")).isEqualTo(7);
  }

  @Test
  public void nothingHeardIsUnavailableNotFalse() {
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validators(7));
    when(blockchainQueries.getBlockHeaderByNumber(NUMBER)).thenReturn(Optional.of(header));
    final Map<String, Object> r = call(method(7, Optional.of(MESSAGE)), "0x" + Long.toHexString(NUMBER));
    assertThat(r.get("finality")).isEqualTo("unavailable");
    assertThat(r.get("falconSealsHeard")).isEqualTo(0);
    assertThat(verifierCalls).isEmpty();
  }

  @Test
  public void aFormThatCannotBeRebuiltIsSaidNotGuessed() {
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validators(7));
    when(blockchainQueries.getBlockHeaderByNumber(NUMBER)).thenReturn(Optional.of(header));
    heard(7);
    final Map<String, Object> r = call(method(7, Optional.empty()), "0x" + Long.toHexString(NUMBER));
    assertThat(r.get("finality")).isEqualTo("unverifiable-form");
    assertThat(r.get("sealForm")).isEqualTo("commit-digest");
    assertThat(r.get("falconSealsVerified")).isEqualTo(0);
    assertThat(verifierCalls).isEmpty();
  }

  @Test
  public void latestIsTheDefaultBlock() {
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validators(10));
    // "latest" resolves through the head NUMBER, then the header by number (AbstractBlockParameterMethod)
    when(blockchainQueries.headBlockNumber()).thenReturn(NUMBER);
    when(blockchainQueries.getBlockHeaderByNumber(NUMBER)).thenReturn(Optional.of(header));
    heard(10);
    final Map<String, Object> r = call(method(10, Optional.of(MESSAGE)));
    assertThat(r.get("quorum")).isEqualTo(7);
    assertThat(r.get("finality")).isEqualTo("post-quantum");
    assertThat(r.get("blockNumber")).isEqualTo(NUMBER);
  }

  @Test
  public void unknownBlockIsNull() {
    when(blockchainQueries.getBlockHeaderByNumber(5L)).thenReturn(Optional.empty());
    final JsonRpcRequestContext request =
        new JsonRpcRequestContext(new JsonRpcRequest("2.0", "aere_getPqFinality", new Object[] {"0x5"}));
    final JsonRpcSuccessResponse response =
        (JsonRpcSuccessResponse) method(7, Optional.of(MESSAGE)).response(request);
    assertThat(response.getResult()).isNull();
  }
}
