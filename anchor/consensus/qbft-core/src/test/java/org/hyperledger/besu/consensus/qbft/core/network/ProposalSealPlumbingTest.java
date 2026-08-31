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

import static java.util.Collections.emptyList;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.qbft.core.QbftBlockTestFixture;
import org.hyperledger.besu.consensus.qbft.core.messagedata.ProposalMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.validation.QbftBlockHeaderTestFixture;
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
 * THE PLUMBING between the local proposal and the one on the wire.
 *
 * <p>This test exists because the first network run of proposal enforcement (F84 scenario A,
 * 2026-08-30) went red on its own WITNESS: every node emitted a seal on its local proposal, and
 * the chain still stopped dead at the enforcement height, because {@code multicastProposal}
 * re-creates the proposal from scratch and the wire copy carried no seal. Every unit test we had
 * passed, since none of them looked at what actually leaves the node. This one does.
 */
@ExtendWith(MockitoExtension.class)
public class ProposalSealPlumbingTest {

  private static final ConsensusRoundIdentifier ROUND_ID = new ConsensusRoundIdentifier(1, 0);

  @Mock private QbftBlockCodec blockEncoder;
  @Mock private QbftBlock block;
  @Mock private ValidatorMulticaster multicaster;

  private Proposal sentProposal(final Optional<FalconSeal> seal) {
    lenient().when(blockEncoder.readFrom(any())).thenReturn(block);
    final MessageFactory factory = new MessageFactory(NodeKeyUtils.generate(), blockEncoder);
    final QbftMessageTransmitter transmitter = new QbftMessageTransmitter(factory, multicaster);

    if (seal.isPresent()) {
      transmitter.multicastProposal(
          ROUND_ID, block, Optional.empty(), emptyList(), emptyList(), seal);
    } else {
      transmitter.multicastProposal(ROUND_ID, block, Optional.empty(), emptyList(), emptyList());
    }

    final ArgumentCaptor<MessageData> captor = ArgumentCaptor.forClass(MessageData.class);
    verify(multicaster).send(captor.capture());
    return ProposalMessageData.fromMessageData(captor.getValue()).decode(blockEncoder);
  }

  @Test
  public void theSealHandedToTheTransmitterIsTheSealOnTheWire() {
    final FalconSeal seal = new FalconSeal(4, Bytes.fromHexString("0xdeadbeef"));
    final Proposal wire = sentProposal(Optional.of(seal));
    assertThat(wire.getSignedPayload().getPayload().getFalconSeal()).contains(seal);
  }

  @Test
  public void withoutASealTheWireProposalCarriesNone() {
    final Proposal wire = sentProposal(Optional.empty());
    assertThat(wire.getSignedPayload().getPayload().getFalconSeal()).isEmpty();
  }

  /** Kept so the fixture imports stay honest if the wrappers change shape. */
  @Test
  public void theFixturesStillBuildARealBlock() {
    final QbftBlockHeader header = new QbftBlockHeaderTestFixture().number(1).buildHeader();
    final QbftBlock real = new QbftBlockTestFixture().blockHeader(header).build();
    assertThat(real.getHeader().getNumber()).isEqualTo(1);
  }
}
