/*
 * Copyright contributors to Besu.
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
package org.hyperledger.besu.ethereum.p2p.discovery.discv4;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;
import org.hyperledger.besu.ethereum.forkid.ForkIdManager;
import org.hyperledger.besu.ethereum.p2p.config.DiscoveryConfiguration;
import org.hyperledger.besu.ethereum.p2p.permissions.PeerPermissions;
import org.hyperledger.besu.ethereum.p2p.rlpx.RlpxAgent;
import org.hyperledger.besu.metrics.noop.NoOpMetricsSystem;
import org.hyperledger.besu.nat.NatService;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import io.vertx.core.Vertx;
import io.vertx.core.VertxOptions;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.datagram.DatagramPacket;
import io.vertx.core.net.SocketAddress;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * AERE D-620 (2026-11-11, GHSA-xw6x-9526-6w9r, upstream 6d731706cb6d): the inbound discv4 pipeline of the Vert.x agent is bounded.
 * The single decode worker is held busy, more datagrams than the bound arrive, and the number in flight must stop at the bound; when
 * the worker is released every admitted packet (all of them undecodable here) must release its slot on the failure path.
 */
public class AereD620DiscoveryAdmissionTest {

  private Vertx vertx;

  @AfterEach
  void closeVertx() {
    if (vertx != null) {
      vertx.close();
    }
  }

  @Test
  void inFlightInboundPacketsStopAtTheBoundAndAreReleased() throws Exception {
    vertx = Vertx.vertx(new VertxOptions().setWorkerPoolSize(1));
    final VertxPeerDiscoveryAgent agent =
        VertxPeerDiscoveryAgent.create(
            vertx,
            NodeKeyUtils.generate(),
            DiscoveryConfiguration.create(),
            PeerPermissions.noop(),
            new NatService(Optional.empty()),
            new NoOpMetricsSystem(),
            new InMemoryKeyValueStorageProvider(),
            mock(ForkIdManager.class),
            mock(RlpxAgent.class));

    final CountDownLatch busy = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    vertx.<Void>executeBlocking(
        promise -> {
          busy.countDown();
          try {
            release.await(60, TimeUnit.SECONDS);
          } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
          }
          promise.complete();
        },
        result -> {});
    assertThat(busy.await(20, TimeUnit.SECONDS))
        .as("AERE-D620-XW6X: the single decode worker is held busy")
        .isTrue();

    final Method handlePacket =
        VertxPeerDiscoveryAgent.class.getDeclaredMethod("handlePacket", DatagramPacket.class);
    handlePacket.setAccessible(true);
    final DatagramPacket datagram = mock(DatagramPacket.class);
    when(datagram.data()).thenReturn(Buffer.buffer(new byte[200]));
    when(datagram.sender()).thenReturn(SocketAddress.inetSocketAddress(30303, "127.0.0.1"));

    final int bound = VertxPeerDiscoveryAgent.MAX_INFLIGHT_INBOUND_PACKETS;
    final int sent = 4 * bound;
    for (int i = 0; i < sent; i++) {
      handlePacket.invoke(agent, datagram);
    }
    final AtomicInteger inFlight = inFlight(agent);
    assertThat(inFlight.get())
        .as("AERE-D620-XW6X: packets in flight with the decoder held busy, after %d datagrams", sent)
        .isEqualTo(bound);

    release.countDown();
    Awaitility.await()
        .alias("AERE-D620-XW6X: every admitted packet released its slot on the failure path")
        .atMost(Duration.ofSeconds(30))
        .until(() -> inFlight.get() == 0);
  }

  private static AtomicInteger inFlight(final VertxPeerDiscoveryAgent agent) throws Exception {
    final Field f = VertxPeerDiscoveryAgent.class.getDeclaredField("inflightInboundPackets");
    f.setAccessible(true);
    return (AtomicInteger) f.get(agent);
  }
}
