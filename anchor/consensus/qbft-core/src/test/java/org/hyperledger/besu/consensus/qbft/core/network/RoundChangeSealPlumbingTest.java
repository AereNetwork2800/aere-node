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
package org.hyperledger.besu.consensus.qbft.core.network;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.qbft.core.messagedata.RoundChangeMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;

import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * THE PLUMBING between the local round-change and the one on the wire.
 *
 * <p>This test exists because of what F84 measured on the PROPOSAL (2026-08-30): the transmitter
 * re-created the message from scratch, so the local copy carried a seal and the wire copy did not,
 * and every unit test passed because none looked at what actually leaves the node. The round-change
 * path has the same shape - the height manager builds a local round-change AND the transmitter used
 * to build its own - so it gets the same test: the sealed overload must put the EXACT object it was
 * handed on the wire.
 */
@ExtendWith(MockitoExtension.class)
public class RoundChangeSealPlumbingTest {

  // A round-change targets a positive round.
  private static final ConsensusRoundIdentifier ROUND_ID = new ConsensusRoundIdentifier(1, 1);

  @Mock private QbftBlockCodec blockEncoder;
  @Mock private ValidatorMulticaster multicaster;

  private RoundChange sentRoundChange(final Optional<FalconSeal> seal) {
    final MessageFactory factory = new MessageFactory(NodeKeyUtils.generate(), blockEncoder);
    final QbftMessageTransmitter transmitter = new QbftMessageTransmitter(factory, multicaster);

    if (seal.isPresent()) {
      // The sealed path: the caller builds ONCE and the transmitter must not rebuild - Falcon
      // signatures are randomised, so a rebuild would put a different object on the wire.
      final RoundChange built = factory.createRoundChange(ROUND_ID, Optional.empty(), seal);
      transmitter.multicastRoundChange(built);
    } else {
      transmitter.multicastRoundChange(ROUND_ID, Optional.empty());
    }

    final ArgumentCaptor<MessageData> captor = ArgumentCaptor.forClass(MessageData.class);
    verify(multicaster).send(captor.capture());
    return RoundChangeMessageData.fromMessageData(captor.getValue()).decode(blockEncoder);
  }

  @Test
  public void theSealHandedToTheTransmitterIsTheSealOnTheWire() {
    final FalconSeal seal = new FalconSeal(4, Bytes.fromHexString("0xdeadbeef"));
    final RoundChange wire = sentRoundChange(Optional.of(seal));
    assertThat(wire.getSignedPayload().getPayload().getFalconSeal()).contains(seal);
  }

  @Test
  public void withoutASealTheWireRoundChangeCarriesNone() {
    final RoundChange wire = sentRoundChange(Optional.empty());
    assertThat(wire.getSignedPayload().getPayload().getFalconSeal()).isEmpty();
  }
}
