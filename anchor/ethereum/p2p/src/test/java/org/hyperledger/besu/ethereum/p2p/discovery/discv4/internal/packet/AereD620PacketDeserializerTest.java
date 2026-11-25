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
package org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet;

import org.hyperledger.besu.crypto.Hash;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.ethereum.p2p.discovery.PeerDiscoveryPacketDecodingException;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.enrrequest.EnrRequestPacketDataFactory;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.enrrequest.EnrRequestPacketDataRlpReader;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.enrrequest.EnrRequestPacketDataRlpWriter;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.enrresponse.EnrResponsePacketDataFactory;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.enrresponse.EnrResponsePacketDataRlpReader;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.enrresponse.EnrResponsePacketDataRlpWriter;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.findneighbors.FindNeighborsPacketDataFactory;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.findneighbors.FindNeighborsPacketDataRlpReader;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.findneighbors.FindNeighborsPacketDataRlpWriter;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.neighbors.NeighborsPacketDataFactory;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.neighbors.NeighborsPacketDataRlpReader;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.neighbors.NeighborsPacketDataRlpWriter;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.ping.PingPacketDataFactory;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.ping.PingPacketDataRlpReader;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.ping.PingPacketDataRlpWriter;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.pong.PongPacketDataFactory;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.pong.PongPacketDataRlpReader;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.pong.PongPacketDataRlpWriter;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.validation.DiscoveryPeersValidator;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.validation.EndpointValidator;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.validation.ExpiryValidator;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.validation.NodeRecordValidator;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.validation.RequestHashValidator;
import org.hyperledger.besu.ethereum.p2p.discovery.discv4.internal.packet.validation.TargetValidator;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;

import io.vertx.core.buffer.Buffer;
import org.apache.tuweni.bytes.Bytes;
import org.ethereum.beacon.discovery.schema.NodeRecordFactory;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE D-620 (2026-11-11), GHSA-h594-ww62-rcxv: the three tests upstream added with its fix (de54bf9be, #11093), adapted to the
 * Vert.x form of our base (decode takes a Buffer). A discv4 packet whose signature is out of range (r = 0, s = 0) or carries an
 * invalid recovery id (2) must be refused as a DECODING error (PeerDiscoveryPacketDecodingException), like any malformed packet.
 * Before the fix, packetFactory.create ran outside the try of PacketDeserializer.decode, so the IllegalArgumentException of the
 * signature escaped to the discovery agent as an unexpected error with a stack trace, from any UDP sender. The setup is the one of
 * PacketDeserializerTest (its field is private).
 */
public class AereD620PacketDeserializerTest {
  private final Clock clock = Clock.fixed(Instant.ofEpochSecond(123), ZoneId.of("UTC"));
  private PacketDeserializer packetDeserializer;

  @BeforeEach
  public void beforeTest() {
    PingPacketDataRlpReader pingPacketDataRlpReader =
        new PingPacketDataRlpReader(
            new PingPacketDataFactory(new EndpointValidator(), new ExpiryValidator(clock), clock));
    PongPacketDataRlpReader pongPacketDataRlpReader =
        new PongPacketDataRlpReader(new PongPacketDataFactory(new ExpiryValidator(clock), clock));
    FindNeighborsPacketDataRlpReader findNeighborsPacketDataRlpReader =
        new FindNeighborsPacketDataRlpReader(
            new FindNeighborsPacketDataFactory(
                new TargetValidator(), new ExpiryValidator(clock), clock));
    NeighborsPacketDataRlpReader neighborsPacketDataRlpReader =
        new NeighborsPacketDataRlpReader(
            new NeighborsPacketDataFactory(
                new DiscoveryPeersValidator(), new ExpiryValidator(clock), clock));
    EnrRequestPacketDataRlpReader enrRequestPacketDataRlpReader =
        new EnrRequestPacketDataRlpReader(
            new EnrRequestPacketDataFactory(new ExpiryValidator(clock), clock));
    EnrResponsePacketDataRlpReader enrResponsePacketDataRlpReader =
        new EnrResponsePacketDataRlpReader(
            NodeRecordFactory.DEFAULT,
            new EnrResponsePacketDataFactory(
                new RequestHashValidator(), new NodeRecordValidator()));

    PacketFactory packetFactory =
        new PacketFactory(
            new PingPacketDataRlpWriter(),
            new PongPacketDataRlpWriter(),
            new FindNeighborsPacketDataRlpWriter(),
            new NeighborsPacketDataRlpWriter(),
            new EnrRequestPacketDataRlpWriter(),
            new EnrResponsePacketDataRlpWriter(),
            SignatureAlgorithmFactory.getInstance(),
            new PacketSignatureEncoder());
    packetDeserializer =
        new PacketDeserializer(
            pingPacketDataRlpReader,
            pongPacketDataRlpReader,
            findNeighborsPacketDataRlpReader,
            neighborsPacketDataRlpReader,
            enrRequestPacketDataRlpReader,
            enrResponsePacketDataRlpReader,
            packetFactory);
  }

  /** hash || signature(r, s, recId) || type || body, with the hash computed over the rest, as on the wire. */
  private static Buffer packet(final Bytes r, final Bytes s, final int recId) {
    final Bytes sig = Bytes.concatenate(r, s, Bytes.of(recId));
    final Bytes type = Bytes.of(0x05); // ENR_REQUEST
    final Bytes body = Bytes.of(0xc5, 0x84, 0xff, 0xff, 0xff, 0xff); // RLP [0xFFFFFFFF] expiration
    final Bytes rest = Bytes.concatenate(sig, type, body);
    final Buffer buffer = Buffer.buffer();
    Bytes.concatenate(Hash.keccak256(rest), rest).appendTo(buffer);
    return buffer;
  }

  @Test
  public void testDecodeWithOutOfBoundsSignatureThrowsDecodingException() {
    // r = 0, outside the valid SECP256k1 range [1, n)
    final Buffer buffer =
        packet(Bytes.repeat((byte) 0x00, 32), Bytes.repeat((byte) 0x01, 32), 0x00);
    Assertions.assertThrows(
        PeerDiscoveryPacketDecodingException.class, () -> packetDeserializer.decode(buffer));
  }

  @Test
  public void testDecodeWithInvalidRecIdThrowsDecodingException() {
    // recId = 0x02 is outside {0, 1}: creating the signature throws IllegalArgumentException
    final Buffer buffer =
        packet(Bytes.repeat((byte) 0x01, 32), Bytes.repeat((byte) 0x01, 32), 0x02);
    Assertions.assertThrows(
        PeerDiscoveryPacketDecodingException.class, () -> packetDeserializer.decode(buffer));
  }

  @Test
  public void testDecodeWithOutOfBoundsSThrowsDecodingException() {
    // s = 0, the same bound as r = 0 through the s field
    final Buffer buffer =
        packet(Bytes.repeat((byte) 0x01, 32), Bytes.repeat((byte) 0x00, 32), 0x00);
    Assertions.assertThrows(
        PeerDiscoveryPacketDecodingException.class, () -> packetDeserializer.decode(buffer));
  }
}
