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
package org.hyperledger.besu.consensus.qbft.core.validation;

import static java.util.Collections.emptyList;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hyperledger.besu.consensus.qbft.core.validation.ValidationTestHelpers.createEmptyRoundChangePayloads;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.blockcreation.ProposerSelector;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.QbftBlockTestFixture;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockValidator;
import org.hyperledger.besu.consensus.qbft.core.types.QbftProtocolSchedule;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * AERE D-437 (2026-09-29): from AIP-22 stage 5 a proposal must extend the DECIDED head of its height. The block validator
 * is mocked to accept every block (as a stored fork parent would make it), so the only thing that can refuse is the
 * binding. Every refusal has its twin that passes: the same proposal on the decided head, the same proposal below H_hdr,
 * the same proposal through the legacy constructor.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
public class AereD437ParentBindingTest {

  private static final int VALIDATOR_COUNT = 4;
  private static final long HEIGHT = 1;
  private static final Hash DECIDED_HEAD = Hash.hash(Bytes.of(0x0d));
  private static final Hash FORGED_SIBLING = Hash.hash(Bytes.of(0x0f));

  @Mock private QbftBlockValidator blockValidator;
  @Mock private QbftProtocolSchedule protocolSchedule;
  @Mock private QbftBlockCodec blockEncoder;
  @Mock private QbftBlockInterface blockInterface;
  @Mock private ProposerSelector proposerSelector;
  private QbftNodeList validators;

  @BeforeEach
  public void setup() {
    validators = QbftNodeList.createNodes(VALIDATOR_COUNT, blockEncoder);
    when(blockValidator.validateBlock(any(), any()))
        .thenReturn(new QbftBlockValidator.ValidationResult(true, Optional.empty()));
    when(protocolSchedule.getBlockValidator(any())).thenReturn(blockValidator);
    when(proposerSelector.selectProposerForRound(any()))
        .thenReturn(validators.getNode(0).getAddress());
    // AERE D-602 (2026-11-03): from H_hdr the proposal validator also re-stamps the proposed block with the message
    // round and refuses it unless its digest is unchanged; this block interface keeps every block as it is.
    when(blockInterface.replaceRoundForCommitBlock(any(), anyInt()))
        .thenAnswer(invocation -> invocation.getArgument(0));
  }

  private QbftBlock block(final Hash parent) {
    final Address coinbase = validators.getNodeAddresses().getFirst();
    final QbftBlockHeader header =
        new QbftBlockHeader() {
          @Override
          public long getNumber() {
            return HEIGHT;
          }

          @Override
          public long getTimestamp() {
            return 0;
          }

          @Override
          public Address getCoinbase() {
            return coinbase;
          }

          @Override
          public Hash getHash() {
            return Hash.hash(Bytes.concatenate(Bytes.of(0x01), parent == null ? Bytes.EMPTY : parent.getBytes()));
          }

          @Override
          public Hash getParentHash() {
            return parent;
          }
        };
    return new QbftBlockTestFixture().blockHeader(header).build();
  }

  private ProposalValidator validator(final int round, final boolean stage5) {
    return new ProposalValidator(
        blockInterface,
        protocolSchedule,
        BftHelpers.calculateRequiredValidatorQuorum(VALIDATOR_COUNT),
        validators.getNodeAddresses(),
        new ConsensusRoundIdentifier(HEIGHT, round),
        proposerSelector,
        DECIDED_HEAD,
        h -> stage5);
  }

  private Proposal roundZero(final QbftBlock block) {
    return validators
        .getMessageFactory(0)
        .createProposal(new ConsensusRoundIdentifier(HEIGHT, 0), block, Optional.empty(), emptyList(), emptyList());
  }

  private Proposal roundOne(final QbftBlock block) {
    final ConsensusRoundIdentifier r1 = new ConsensusRoundIdentifier(HEIGHT, 1);
    final List<SignedData<RoundChangePayload>> roundChanges =
        createEmptyRoundChangePayloads(r1, validators.getNode(0), validators.getNode(1), validators.getNode(2));
    return validators.getMessageFactory(0).createProposal(r1, block, roundChanges, emptyList());
  }

  @Test
  public void aChildOfTheDecidedHeadIsAccepted() {
    assertThat(validator(0, true).validate(roundZero(block(DECIDED_HEAD)))).isTrue();
  }

  @Test
  public void aChildOfAForgedSiblingIsRefusedAtRoundZero() {
    assertThat(validator(0, true).validate(roundZero(block(FORGED_SIBLING)))).isFalse();
  }

  @Test
  public void aReproposalAtRoundOneIsBoundToo() {
    assertThat(validator(1, true).validate(roundOne(block(DECIDED_HEAD)))).isTrue();
    assertThat(validator(1, true).validate(roundOne(block(FORGED_SIBLING)))).isFalse();
  }

  @Test
  public void anUnknownParentIsRefusedFromStageFive() {
    assertThat(validator(0, true).validate(roundZero(block(null)))).isFalse();
  }

  @Test
  public void belowHdrNothingChanges() {
    assertThat(validator(0, false).validate(roundZero(block(FORGED_SIBLING)))).isTrue();
    assertThat(validator(0, false).validate(roundZero(block(null)))).isTrue();
  }

  @Test
  public void theLegacyConstructorNeverBinds() {
    final ProposalValidator legacy =
        new ProposalValidator(
            blockInterface,
            protocolSchedule,
            BftHelpers.calculateRequiredValidatorQuorum(VALIDATOR_COUNT),
            validators.getNodeAddresses(),
            new ConsensusRoundIdentifier(HEIGHT, 0),
            proposerSelector);
    assertThat(legacy.validate(roundZero(block(FORGED_SIBLING)))).isTrue();
  }

  @Test
  public void validateWithoutBlockValidationIsBoundToo() {
    assertThat(validator(0, true).validateWithoutBlockValidation(roundZero(block(FORGED_SIBLING)))).isFalse();
    assertThat(validator(0, true).validateWithoutBlockValidation(roundZero(block(DECIDED_HEAD)))).isTrue();
  }
}
