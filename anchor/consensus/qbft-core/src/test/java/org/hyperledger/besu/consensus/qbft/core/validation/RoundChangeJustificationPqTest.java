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
package org.hyperledger.besu.consensus.qbft.core.validation;

import static com.google.common.collect.Iterables.toArray;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hyperledger.besu.consensus.qbft.core.validation.ValidationTestHelpers.createEmptyRoundChangePayloads;
import static org.hyperledger.besu.consensus.qbft.core.validation.ValidationTestHelpers.createPreparePayloads;
import static org.hyperledger.besu.consensus.qbft.core.validation.ValidationTestHelpers.createPreparedCertificate;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundHelpers;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.blockcreation.ProposerSelector;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.QbftBlockTestFixture;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.statemachine.PreparedCertificate;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockValidator;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockValidator.ValidationResult;
import org.hyperledger.besu.consensus.qbft.core.types.QbftProtocolSchedule;

import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes32;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * THE COUPLING of round-change justifications to the PREPARE enforcement.
 *
 * <p>WHY THIS FILE EXISTS - it is an hour-long scar, from 2026-08-29. The step-6 design asked for a
 * SEPARATE gate for justifications, armed later than the PREPARE one, so as not to invalidate "old
 * justifications". Two things read in the code overturned that request:
 *
 * <ol>
 *   <li>a justification cannot be old: {@code validatePrepares} uses
 *       {@code new ConsensusRoundIdentifier(chainHeight, metadata.getPreparedRound())}, so every
 *       attached PREPARE is from the height being decided NOW, only from an earlier round;
 *   <li>the coupling already exists: {@code RoundChangeMessageValidator} builds a
 *       {@link PrepareValidator} with the three-argument constructor, and that one <b>wires its own
 *       enforcement</b> from the system configuration.
 * </ol>
 *
 * <p>So a gate armed later would not be a precaution, it would be a BACK DOOR: the same unsealed
 * PREPARE, refused when it arrives on its own, would be accepted when it arrives wrapped in a round
 * change. The coupling is the security property itself - but until today it followed from an
 * implicit constructor and NOTHING guarded it. Anyone "tidying up" that constructor six months from
 * now would open the back door without a single test failing. From here on, this one fails.
 *
 * <p>WHAT IT DOES NOT PROVE, written down because the gap is visible: it does not prove that a
 * justification with VALID seals passes, because the self-wired enforcement uses the live registry
 * of the process and a test one cannot be injected along that path. That case is covered by
 * {@link PqPrepareEnforcementTest} at the message level and by the network run (F81, scenario A) at
 * the chain level. What is proven here is the coupling, in both directions, and that the gate is
 * bound to HEIGHT inside the justifications too.
 */
@ExtendWith(MockitoExtension.class)
public class RoundChangeJustificationPqTest {

  @Mock private RoundChangePayloadValidator payloadValidator;
  @Mock private QbftProtocolSchedule protocolSchedule;
  @Mock private QbftBlockValidator blockValidator;
  @Mock private QbftBlockCodec blockEncoder;
  @Mock private QbftBlockInterface blockInterface;
  @Mock private ProposerSelector proposerSelector;

  private static final int VALIDATOR_COUNT = 4;
  private static final int CHAIN_HEIGHT = 3;

  private final ConsensusRoundIdentifier targetRound =
      new ConsensusRoundIdentifier(CHAIN_HEIGHT, 3);
  private final ConsensusRoundIdentifier roundIdentifier =
      ConsensusRoundHelpers.createFrom(targetRound, 0, -1);

  private QbftNodeList validators;

  @BeforeEach
  public void setup() {
    validators = QbftNodeList.createNodes(VALIDATOR_COUNT, blockEncoder);
    lenient().when(protocolSchedule.getBlockValidator(any())).thenReturn(blockValidator);
  }

  @AfterEach
  public void curata() {
    System.clearProperty(PqPrepareEnforcement.PROPERTY_FORK_BLOCK);
  }

  private RoundChangeMessageValidator validator() {
    return new RoundChangeMessageValidator(
        payloadValidator,
        BftHelpers.calculateRequiredValidatorQuorum(VALIDATOR_COUNT),
        CHAIN_HEIGHT,
        validators.getNodeAddresses(),
        protocolSchedule);
  }

  /** A round change with a prepared block and a justification made of UNSEALED PREPAREs. */
  private RoundChange roundChangeWithUnsealedJustification() {
    when(payloadValidator.validate(any())).thenReturn(true);
    when(blockValidator.validateBlock(any(), any()))
        .thenReturn(new ValidationResult(true, Optional.empty()));

    final QbftBlockHeader header =
        new QbftBlockHeaderTestFixture().number(roundIdentifier.getSequenceNumber()).buildHeader();
    final QbftBlock block = new QbftBlockTestFixture().blockHeader(header).build();
    final PreparedCertificate prepCert =
        createPreparedCertificate(
            block, roundIdentifier, toArray(validators.getNodes(), QbftNode.class));
    return validators.getMessageFactory(0).createRoundChange(targetRound, Optional.of(prepCert));
  }

  // ---------------------------------------------------------------------------------------------
  // THE PAIR. The same message, once with the enforcement disarmed and once with it armed. A
  // different result means justifications really do pass through the enforcement; the same result
  // would mean the back door.
  // ---------------------------------------------------------------------------------------------
  @Test
  public void withoutEnforcementAnUNSEALEDJustificationIsVALID() {
    System.clearProperty(PqPrepareEnforcement.PROPERTY_FORK_BLOCK);
    assertThat(validator().validate(roundChangeWithUnsealedJustification())).isTrue();
  }

  @Test
  public void withTheEnforcementARMEDTheSameJustificationISRefused() {
    System.setProperty(PqPrepareEnforcement.PROPERTY_FORK_BLOCK, "0");
    assertThat(validator().validate(roundChangeWithUnsealedJustification())).isFalse();
  }

  // ---------------------------------------------------------------------------------------------
  // The third state: the enforcement EXISTS but its height is in the future. Without this test, an
  // enforcement that refused regardless of height would pass as correct, and the binary could not
  // be rolled onto the fleet before the activation height.
  // ---------------------------------------------------------------------------------------------
  @Test
  public void withTheEnforcementBELOWItsHeightTheJustificationISVALID() {
    System.setProperty(
        PqPrepareEnforcement.PROPERTY_FORK_BLOCK, Long.toString(CHAIN_HEIGHT + 1L));
    assertThat(validator().validate(roundChangeWithUnsealedJustification())).isTrue();
  }

  // ---------------------------------------------------------------------------------------------
  // THE OTHER DIRECTION, and it is the very piece that keeps the way back open: a round change
  // WITHOUT a prepared block has no justification to validate, so it never touches the enforcement
  // at all. That explains why a chain stalled by the enforcement still advances its rounds
  // (measured, finding D-280), and it has to stay true: if it broke, the stall would no longer be
  // recoverable along that same road.
  // ---------------------------------------------------------------------------------------------
  @Test
  public void withTheEnforcementARMEDARoundChangeWITHOUTAPreparedBlockPASSES() {
    System.setProperty(PqPrepareEnforcement.PROPERTY_FORK_BLOCK, "0");
    when(payloadValidator.validate(any())).thenReturn(true);
    for (int i = 0; i < VALIDATOR_COUNT; i++) {
      final RoundChange without =
          validators.getMessageFactory(i).createRoundChange(targetRound, Optional.empty());
      assertThat(validator().validate(without)).isTrue();
    }
  }

  // =============================================================================================
  // THE SECOND PATH, found 2026-08-29 by searching for EVERY place that builds a PrepareValidator
  // in production code, not just the one I happened to be looking at. There are three:
  // MessageValidator (ordinary PREPAREs), RoundChangeMessageValidator (the justification of a round
  // change) and ProposalValidator (the justification of a PROPOSAL for a new round).
  //
  // Without that search I would have reported "the coupling is guarded" with only one of the two
  // justification paths guarded - and the second one is precisely how a prepared block gets
  // RE-PROPOSED in a new round. The same back door, a different file.
  // =============================================================================================

  private static final int INALTIME_PROPUNERE = 1;

  private final ConsensusRoundIdentifier roundZero =
      new ConsensusRoundIdentifier(INALTIME_PROPUNERE, 0);
  private final ConsensusRoundIdentifier roundOne =
      new ConsensusRoundIdentifier(INALTIME_PROPUNERE, 1);

  private QbftBlock blocPentru(final ConsensusRoundIdentifier rid, final int autor) {
    final QbftBlockHeader h =
        new QbftBlockHeaderTestFixture()
            .number(rid.getSequenceNumber())
            .coinbase(validators.getNode(autor).getAddress())
            .buildHeader();
    return new QbftBlockTestFixture().blockHeader(h).build();
  }

  private ProposalValidator validatorulPropunerii() {
    return new ProposalValidator(
        blockInterface,
        protocolSchedule,
        BftHelpers.calculateRequiredValidatorQuorum(VALIDATOR_COUNT),
        validators.getNodeAddresses(),
        roundOne,
        proposerSelector);
  }

  /**
   * A round-1 proposal that carries forward a block PREPARED in round 0, with the justification
   * made of UNSEALED PREPAREs. The scenario is the upstream one that passes; the only question from
   * here on is whether the enforcement changes it.
   */
  private Proposal proposalWithUnsealedJustification() {
    lenient()
        .when(blockValidator.validateBlock(any(), any()))
        .thenReturn(new ValidationResult(true, Optional.empty()));
    lenient()
        .when(proposerSelector.selectProposerForRound(roundZero))
        .thenReturn(validators.getNode(0).getAddress());
    lenient()
        .when(proposerSelector.selectProposerForRound(roundOne))
        .thenReturn(validators.getNode(1).getAddress());

    final QbftBlock blocRundaZero = blocPentru(roundZero, 0);
    final QbftBlock blocRundaUnu = blocPentru(roundOne, 1);

    lenient()
        .when(
            blockInterface.replaceRoundAndProposerForProposalBlock(
                blocRundaUnu, 0, validators.getNode(0).getAddress()))
        .thenReturn(blocRundaZero);

    final List<SignedData<RoundChangePayload>> schimbari =
        createEmptyRoundChangePayloads(roundOne, validators.getNode(0), validators.getNode(1));

    final RoundChangePayload cuPregatit =
        new RoundChangePayload(
            roundOne,
            Optional.of(
                new PreparedRoundMetadata(blocRundaZero.getHash(), roundZero.getRoundNumber())));
    schimbari.add(
        SignedData.create(
            cuPregatit,
            validators
                .getNode(2)
                .getNodeKey()
                .sign(Bytes32.wrap(cuPregatit.hashForSignature().getBytes()))));

    return validators
        .getMessageFactory(1)
        .createProposal(
            roundOne,
            blocRundaUnu,
            schimbari,
            createPreparePayloads(
                roundZero,
                blocRundaZero.getHash(),
                validators.getNode(0),
                validators.getNode(1),
                validators.getNode(2)));
  }

  @Test
  public void withoutEnforcementAPROPOSALWithAnUNSEALEDJustificationIsVALID() {
    System.clearProperty(PqPrepareEnforcement.PROPERTY_FORK_BLOCK);
    assertThat(validatorulPropunerii().validate(proposalWithUnsealedJustification())).isTrue();
  }

  @Test
  public void withTheEnforcementARMEDTheSamePROPOSALISRefused() {
    System.setProperty(PqPrepareEnforcement.PROPERTY_FORK_BLOCK, "0");
    assertThat(validatorulPropunerii().validate(proposalWithUnsealedJustification())).isFalse();
  }

  @Test
  public void withTheEnforcementBELOWItsHeightThePROPOSALISVALID() {
    System.setProperty(
        PqPrepareEnforcement.PROPERTY_FORK_BLOCK, Long.toString(INALTIME_PROPUNERE + 1L));
    assertThat(validatorulPropunerii().validate(proposalWithUnsealedJustification())).isTrue();
  }
}
