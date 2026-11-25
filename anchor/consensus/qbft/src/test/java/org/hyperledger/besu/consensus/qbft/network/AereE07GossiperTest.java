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
package org.hyperledger.besu.consensus.qbft.network;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftMessageAdaptor;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.p2p.rlpx.connections.PeerConnection;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.DefaultMessage;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.PeerInfo;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), package E07 (written 2026-11-08; AIP-22 10.5, "QbftGossiperImpl.send"): from H_e the gossiper receives the author
 * the controller verified and decodes nothing again. The proof hands it bytes that are no QBFT message at all: the path with the
 * author relays them, excluding the sending peer and the author; the path of today (the control on the same bytes) decodes them and
 * throws. The controller's choice of the path by height is in QbftController (from H_e only).
 */
public class AereE07GossiperTest {

  @Test
  public void fromHeTheGossiperRelaysWithTheVerifiedAuthorAndDecodesNothing() {
    final ValidatorMulticaster multicaster = mock(ValidatorMulticaster.class);
    final QbftGossiperImpl gossiper = new QbftGossiperImpl(multicaster, mock(QbftBlockCodec.class));
    final Address peer = Address.fromHexString("0x00000000000000000000000000000000000000a1");
    final Address author = Address.fromHexString("0x00000000000000000000000000000000000000b2");
    final PeerConnection connection = mock(PeerConnection.class);
    final PeerInfo info = mock(PeerInfo.class);
    when(connection.getPeerInfo()).thenReturn(info);
    when(info.getAddress()).thenReturn(peer);
    final MessageData undecodable = new RawMessage(QbftV1.COMMIT, Bytes.of(1, 2, 3));
    final QbftMessageAdaptor message = new QbftMessageAdaptor(new DefaultMessage(connection, undecodable));

    gossiper.send(message, false, author);
    verify(multicaster).send(undecodable, List.of(peer, author));

    // the control on the same bytes: today's path decodes them again, and they are no message
    final ValidatorMulticaster other = mock(ValidatorMulticaster.class);
    final QbftGossiperImpl today = new QbftGossiperImpl(other, mock(QbftBlockCodec.class));
    assertThatThrownBy(() -> today.send(message, false)).isInstanceOf(RuntimeException.class);
    verify(other, never()).send(undecodable, List.of(peer, author));
  }
}
