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
package org.hyperledger.besu.ethereum.api.handlers;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.ethereum.api.jsonrpc.JsonRpcConfiguration;
import org.hyperledger.besu.ethereum.api.jsonrpc.context.ContextKey;
import org.hyperledger.besu.ethereum.api.jsonrpc.execution.JsonRpcExecutor;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.RpcErrorType;

import java.util.HashMap;
import java.util.Map;

import io.opentelemetry.api.trace.Tracer;
import io.vertx.core.Handler;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServerResponse;
import io.vertx.ext.web.RoutingContext;
import org.junit.jupiter.api.Test;

/**
 * AERE D-620 (2026-11-27), with the port of upstream 9b5222ea48c6 (#11023). The three places of JsonRpcExecutorHandler that log the
 * request body (the timeout callback, the IOException branch and the catch of a RuntimeException) read the single-request context
 * key, which a batch (array) request never sets, and called toString() on null. Upstream's tests cover the timeout callback; this one
 * covers the catch of a RuntimeException, the branch that a batch on the public endpoint reached on 2026-11-27: with the defect the
 * handler throws a NullPointerException out of the catch and never answers, with the fix it answers the batch with an internal error.
 */
class AereD620JsonRpcBatchErrorTest {

  @Test
  void batchWhoseExecutorThrowsGetsAnInternalErrorInsteadOfANullPointer() {
    final JsonRpcExecutor executor = mock(JsonRpcExecutor.class);
    final Tracer tracer = mock(Tracer.class);
    final JsonRpcConfiguration config = mock(JsonRpcConfiguration.class);
    final RoutingContext ctx = mock(RoutingContext.class);
    final Vertx vertx = mock(Vertx.class);
    final HttpServerResponse response = mock(HttpServerResponse.class);
    when(config.getHttpTimeoutSec()).thenReturn(22L);
    when(ctx.vertx()).thenReturn(vertx);
    when(ctx.response()).thenReturn(response);
    when(response.ended()).thenReturn(false);
    when(response.setStatusCode(anyInt())).thenReturn(response);
    when(vertx.setTimer(anyLong(), any())).thenReturn(1L);
    when(ctx.get("timerId")).thenReturn(1L);
    // classified as a batch (only the array key is set, as JsonRpcParserHandler does for a batch), but the value is not a
    // JsonArray, so the array executor throws a RuntimeException inside the handler's try
    final String notAJsonArray = "not-a-json-array";
    final Map<String, Object> data = new HashMap<>();
    data.put(ContextKey.REQUEST_BODY_AS_JSON_ARRAY.name(), notAJsonArray);
    when(ctx.data()).thenReturn(data);
    when(ctx.get(eq(ContextKey.REQUEST_BODY_AS_JSON_ARRAY.name()))).thenReturn(notAJsonArray);

    final Handler<RoutingContext> handler = JsonRpcExecutorHandler.handler(executor, tracer, config);

    assertThatCode(() -> handler.handle(ctx)).doesNotThrowAnyException();
    verify(response, times(1)).end(contains(RpcErrorType.INTERNAL_ERROR.getMessage()));
    verify(vertx, atLeastOnce()).cancelTimer(1L);
  }
}
