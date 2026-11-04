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
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.blockcreation.ProposerSelector;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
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

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

/**
 * AERE D-602 (2026-11-03): the round written in a proposal's header must be the round of its
 * message, from H_fin (AIP-22 stage 4) and from H_hdr (stage 5); below both nothing changes.
 *
 * <p>Reproduced on the 28099 rehearsal on 2026-11-02 (N = 4 Besu): one proposer that wrote round
 * r + 1 into the header of a round-r proposal stopped the height until the prepared validators
 * restarted (Prepares carry the skewed digest; from H_fin no Commit of it has an author). The rule
 * re-stamps the proposed block with the message round and refuses it unless the digest is
 * unchanged, before any Prepare. The block interface here re-stamps as the QBFT one does (the hash
 * covers the header round) and counts the re-stamps, so each test tells the D-602 refusal (a
 * re-stamp with the message round, then no block validation at all) from any later one.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
public class AereD602HeaderRoundTest {

  private static final int VALIDATOR_COUNT = 4;
  // below the fixture's H_id (10) and H_fin (20): authors are ECDSA addresses, the whole validation runs
  private static final long LOW = 5;
  private static final long H_FIN = AereD412Fixture.H_FIN;
  private static final Hash DECIDED_HEAD = Hash.hash(Bytes.of(0x0d));

  @Mock private QbftBlockValidator blockValidator;
  @Mock private QbftProtocolSchedule protocolSchedule;
  @Mock private QbftBlockCodec blockEncoder;
  @Mock private ProposerSelector proposerSelector;
  private QbftNodeList validators;
  private RoundInterface blockInterface;

  /** A block whose header carries a round; its hash covers that round, as a QBFT header hash does. */
  private static final class RoundBlock implements QbftBlock {
    private final long number;
    private final int round;
    private final Address coinbase;

    RoundBlock(final long number, final int round, final Address coinbase) {
      this.number = number;
      this.round = round;
      this.coinbase = coinbase;
    }

    @Override
    public QbftBlockHeader getHeader() {
      final RoundBlock self = this;
      return new QbftBlockHeader() {
        @Override
        public long getNumber() {
          return self.number;
        }

        @Override
        public long getTimestamp() {
          return 0;
        }

        @Override
        public Address getCoinbase() {
          return self.coinbase;
        }

        @Override
        public Hash getHash() {
          return Hash.hash(
              Bytes.concatenate(
                  Bytes.ofUnsignedLong(self.number),
                  Bytes.ofUnsignedInt(self.round),
                  DECIDED_HEAD.getBytes()));
        }

        @Override
        public Hash getParentHash() {
          return DECIDED_HEAD;
        }
      };
    }

    @Override
    public boolean isEmpty() {
      return true;
    }
  }

  /** Re-stamps the round as the QBFT block interface does, and records the commit re-stamps. */
  private static final class RoundInterface implements QbftBlockInterface {
    private final List<Integer> restamps = new ArrayList<>();
    private final int mode; // 0 honest, 1 returns null, 2 throws

    RoundInterface(final int mode) {
      this.mode = mode;
    }

    @Override
    public QbftBlock replaceRoundForCommitBlock(final QbftBlock proposalBlock, final int roundNumber) {
      restamps.add(roundNumber);
      if (mode == 1) {
        return null;
      }
      if (mode == 2) {
        throw new IllegalStateException("the extra data of this block cannot be decoded");
      }
      final RoundBlock b = (RoundBlock) proposalBlock;
      return new RoundBlock(b.number, roundNumber, b.coinbase);
    }

    @Override
    public QbftBlock replaceRoundAndProposerForProposalBlock(
        final QbftBlock proposalBlock, final int roundNumber, final Address proposer) {
      final RoundBlock b = (RoundBlock) proposalBlock;
      return new RoundBlock(b.number, roundNumber, b.coinbase);
    }
  }

  @BeforeEach
  public void setup() {
    AereD412Fixture.uninstallAll();
    validators = QbftNodeList.createNodes(VALIDATOR_COUNT, blockEncoder);
    blockInterface = new RoundInterface(0);
    when(blockValidator.validateBlock(any(), any()))
        .thenReturn(new QbftBlockValidator.ValidationResult(true, Optional.empty()));
    when(protocolSchedule.getBlockValidator(any())).thenReturn(blockValidator);
    when(proposerSelector.selectProposerForRound(any()))
        .thenReturn(validators.getNode(0).getAddress());
  }

  @AfterEach
  public void tearDown() {
    AereD412Fixture.uninstallAll();
  }

  private void armHfin() {
    new AereD412Fixture(VALIDATOR_COUNT, true).installFinality();
  }

  private QbftBlock block(final long height, final int headerRound) {
    return new RoundBlock(height, headerRound, validators.getNode(0).getAddress());
  }

  private ProposalValidator validator(final long height, final int round, final boolean hdr) {
    return new ProposalValidator(
        blockInterface,
        protocolSchedule,
        BftHelpers.calculateRequiredValidatorQuorum(VALIDATOR_COUNT),
        validators.getNodeAddresses(),
        new ConsensusRoundIdentifier(height, round),
        proposerSelector,
        DECIDED_HEAD,
        h -> hdr);
  }

  private Proposal proposal(final long height, final int messageRound, final QbftBlock block) {
    final ConsensusRoundIdentifier id = new ConsensusRoundIdentifier(height, messageRound);
    if (messageRound == 0) {
      return validators
          .getMessageFactory(0)
          .createProposal(id, block, Optional.empty(), emptyList(), emptyList());
    }
    final List<SignedData<RoundChangePayload>> roundChanges =
        createEmptyRoundChangePayloads(
            id, validators.getNode(0), validators.getNode(1), validators.getNode(2));
    return validators.getMessageFactory(0).createProposal(id, block, roundChanges, emptyList());
  }

  /** Refused by the D-602 rule: re-stamped once with the message round, never block-validated. */
  private void assertRefusedByTheRule(final boolean result, final int messageRound) {
    assertThat(result).isFalse();
    assertThat(blockInterface.restamps).containsExactly(messageRound);
    verify(protocolSchedule, never()).getBlockValidator(any());
  }

  @Test
  public void aSkewedHeaderRoundIsRefusedFromHfin() {
    armHfin();
    final boolean r = validator(H_FIN, 0, false).validate(proposal(H_FIN, 0, block(H_FIN, 1)));
    assertRefusedByTheRule(r, 0);
  }

  @Test
  public void aSkewedHeaderRoundIsRefusedFromHhdr() {
    final boolean r = validator(LOW, 0, true).validate(proposal(LOW, 0, block(LOW, 1)));
    assertRefusedByTheRule(r, 0);
  }

  @Test
  public void aRoundOneProposalCarryingRoundZeroInItsHeaderIsRefused() {
    final boolean r = validator(LOW, 1, true).validate(proposal(LOW, 1, block(LOW, 0)));
    assertRefusedByTheRule(r, 1);
  }

  @Test
  public void validateWithoutBlockValidationRefusesItToo() {
    final boolean r =
        validator(LOW, 0, true).validateWithoutBlockValidation(proposal(LOW, 0, block(LOW, 1)));
    assertRefusedByTheRule(r, 0);
  }

  @Test
  public void theLegacyConstructorIsBoundFromHfin() {
    armHfin();
    final ProposalValidator legacy =
        new ProposalValidator(
            blockInterface,
            protocolSchedule,
            BftHelpers.calculateRequiredValidatorQuorum(VALIDATOR_COUNT),
            validators.getNodeAddresses(),
            new ConsensusRoundIdentifier(H_FIN, 0),
            proposerSelector);
    assertRefusedByTheRule(legacy.validate(proposal(H_FIN, 0, block(H_FIN, 1))), 0);
  }

  @Test
  public void aBlockThatCannotBeRestampedIsRefused() {
    blockInterface = new RoundInterface(1);
    final boolean r = validator(LOW, 0, true).validate(proposal(LOW, 0, block(LOW, 0)));
    assertRefusedByTheRule(r, 0);
  }

  @Test
  public void aBlockWhoseRestampThrowsIsRefused() {
    blockInterface = new RoundInterface(2);
    final boolean r = validator(LOW, 0, true).validate(proposal(LOW, 0, block(LOW, 0)));
    assertRefusedByTheRule(r, 0);
  }

  @Test
  public void belowHfinAndHhdrTheSkewedProposalIsAdmittedAsBefore() {
    armHfin();
    assertThat(validator(LOW, 0, false).validate(proposal(LOW, 0, block(LOW, 1)))).isTrue();
    assertThat(blockInterface.restamps).isEmpty();
  }

  @Test
  public void theHonestFormIsAdmittedBelowBoth() {
    armHfin();
    assertThat(validator(LOW, 0, false).validate(proposal(LOW, 0, block(LOW, 0)))).isTrue();
    assertThat(blockInterface.restamps).isEmpty();
  }

  @Test
  public void theHonestFormIsAdmittedFromHhdr() {
    assertThat(validator(LOW, 0, true).validate(proposal(LOW, 0, block(LOW, 0)))).isTrue();
    assertThat(blockInterface.restamps).containsExactly(0);
  }

  @Test
  public void theHonestRoundOneReproposalIsAdmittedFromHhdr() {
    assertThat(validator(LOW, 1, true).validate(proposal(LOW, 1, block(LOW, 1)))).isTrue();
    assertThat(blockInterface.restamps).containsExactly(1);
  }

  @Test
  public void theHonestFormPassesTheRuleFromHfin() {
    armHfin();
    // the rule lets it through to the block validation; whether its author resolves from H_fin is the
    // finality layer's own question (AereFinalityMessageTest), not this rule's
    validator(H_FIN, 0, false).validate(proposal(H_FIN, 0, block(H_FIN, 0)));
    assertThat(blockInterface.restamps).containsExactly(0);
    verify(protocolSchedule, times(1)).getBlockValidator(any());
  }
}
