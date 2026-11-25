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
package org.hyperledger.besu.ethereum.api.jsonrpc.internal.methods;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.api.ApiConfiguration;
import org.hyperledger.besu.ethereum.api.ImmutableApiConfiguration;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.JsonRpcRequest;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.JsonRpcRequestContext;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.parameters.TraceCallManyParameter;
import org.hyperledger.besu.ethereum.api.query.BlockchainQueries;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.MutableWorldState;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSchedule;
import org.hyperledger.besu.ethereum.transaction.TransactionSimulator;
import org.hyperledger.besu.ethereum.transaction.TransactionSimulatorResult;
import org.hyperledger.besu.ethereum.vm.DebugOperationTracer;
import org.hyperledger.besu.evm.tracing.OperationTracer;
import org.hyperledger.besu.evm.worldstate.WorldUpdater;

import java.util.Optional;
import java.util.function.Function;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jdk8.Jdk8Module;
import org.junit.jupiter.api.Test;
import org.mockito.Answers;
import org.mockito.ArgumentCaptor;

/**
 * AERE D-620 (2026-11-12): upstream e339b80a4 applies the server step limit of GHSA-4776-8c3f-fx7g to trace_callMany and ships no
 * test. These pin it on the tracer each call of trace_callMany gets: with a configured ceiling the tracer's limit is that ceiling, and
 * without a configuration (the old constructor) it stays unlimited, so the cap comes from the configuration and nowhere else.
 */
public class AereD620TraceCallManyStepLimitTest {

  private static final String ONE_CALL =
      "[[{\"from\":\"0xfe3b557e8fb62b89f4916b721be55ceb828dbd73\","
          + "\"to\":\"0x0010000000000000000000000000000000000000\",\"gas\":\"0xfffff2\",\"data\":\"0x\"},"
          + "[\"vmTrace\"]]]";

  @Test
  public void theServerStepLimitReachesTheTracerOfEachCall() throws Exception {
    final DebugOperationTracer tracer =
        traceOneCall(ImmutableApiConfiguration.builder().debugTraceStepLimit(7L).build());

    assertThat(tracer.getConfig().limit())
        .as("the server step limit must reach the tracer of trace_callMany")
        .isEqualTo(7);
  }

  @Test
  public void withoutAConfigurationTheTracerStaysUnlimited() throws Exception {
    final DebugOperationTracer tracer = traceOneCall(null);

    assertThat(tracer.getConfig().limit()).isEqualTo(0);
  }

  private DebugOperationTracer traceOneCall(final ApiConfiguration apiConfiguration)
      throws Exception {
    final BlockchainQueries blockchainQueries = mock(BlockchainQueries.class);
    final ProtocolSchedule protocolSchedule = mock(ProtocolSchedule.class, Answers.RETURNS_DEEP_STUBS);
    final TransactionSimulator transactionSimulator = mock(TransactionSimulator.class);
    final BlockHeader header = mock(BlockHeader.class);
    when(header.getBlockHash()).thenReturn(Hash.ZERO);
    when(blockchainQueries.getBlockHeaderByNumber(1L)).thenReturn(Optional.of(header));
    when(blockchainQueries.getAndMapWorldState(eq(Hash.ZERO), any()))
        .thenAnswer(
            invocation -> {
              final Function<MutableWorldState, Optional<?>> mapper = invocation.getArgument(1);
              return mapper.apply(mock(MutableWorldState.class));
            });
    final WorldUpdater updater = mock(WorldUpdater.class);
    when(updater.updater()).thenReturn(mock(WorldUpdater.class));
    when(transactionSimulator.getEffectiveWorldStateUpdater(any())).thenReturn(updater);
    // an invalid simulation result ends the call on the TransactionInvalidException path, after the tracer was handed over
    final TransactionSimulatorResult invalid = mock(TransactionSimulatorResult.class);
    when(invalid.isInvalid()).thenReturn(true);
    final ArgumentCaptor<OperationTracer> tracers = ArgumentCaptor.forClass(OperationTracer.class);
    when(transactionSimulator.processWithWorldUpdater(
            any(), any(), any(), tracers.capture(), any(), any(), any(), any()))
        .thenReturn(Optional.of(invalid));

    final TraceCallMany method =
        new TraceCallMany(blockchainQueries, protocolSchedule, transactionSimulator, apiConfiguration);
    final TraceCallManyParameter[] calls =
        new ObjectMapper()
            .registerModule(new Jdk8Module())
            .readValue(ONE_CALL, TraceCallManyParameter[].class);
    method.resultByBlockNumber(
        new JsonRpcRequestContext(
            new JsonRpcRequest("2.0", "trace_callMany", new Object[] {calls, "0x1"})),
        1L);

    assertThat(tracers.getAllValues()).hasSize(1);
    return (DebugOperationTracer) tracers.getValue();
  }
}
