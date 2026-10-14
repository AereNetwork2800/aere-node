/*
 * Copyright contributors to the Aere Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in
 * compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is
 * distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing permissions and limitations under the
 * License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * AERE D-311, the PRODUCTION wiring. {@link CommitValidatorAnchorFormTest} proves the verifier accepts
 * the emitter's seal when it is handed the emitter's message; this proves that {@link
 * MessageValidator.SubsequentMessageValidator}, the only production caller, hands it exactly that
 * message: the anchor form over the ROUND-INDEPENDENT on-chain hash (round forced to 0) once the
 * anchor is armed, and the plain committed-seal digest before, computed through the one shared helper
 * and touching the block interface for round 0 only when the anchor form needs it.
 */
@ExtendWith(MockitoExtension.class)
public class MessageValidatorAnchorFormPlumbingTest {
  private static final long CHAIN_ID = 28001L;
  private static final long HEIGHT = 7_000L;
  private static final int ROUND = 2;
  private final ConsensusRoundIdentifier round = new ConsensusRoundIdentifier(HEIGHT, ROUND);
  private final Hash proposalHash = Hash.fromHexStringLenient("0x11");
  private final Hash commitHash = Hash.fromHexStringLenient("0x22");
  private final Hash onchainHash = Hash.fromHexStringLenient("0x33");

  private @Mock QbftBlockInterface blockInterface;
  private @Mock QbftBlock proposalBlock;
  private @Mock QbftBlock commitBlock;
  private @Mock QbftBlock roundZeroBlock;

  @BeforeEach
  public void setup() {
    when(proposalBlock.getHash()).thenReturn(proposalHash);
    when(blockInterface.replaceRoundForCommitBlock(proposalBlock, ROUND)).thenReturn(commitBlock);
    when(commitBlock.getHash()).thenReturn(commitHash);
  }

  @AfterEach
  public void forgetAnchorConfig() {
    PqAnchorProducer.useConfigForTesting(null);
  }

  private MessageValidator.SubsequentMessageValidator build() {
    return new MessageValidator.SubsequentMessageValidator(
        List.of(Address.fromHexString("0x1")), round, proposalBlock, blockInterface);
  }

  @Test
  public void anchorArmedTheVerifierIsHandedTheAnchorFormOverTheRoundZeroHash() {
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, HEIGHT, Map.of(HEIGHT, 0), OptionalInt.empty(), false));
    when(blockInterface.replaceRoundForCommitBlock(proposalBlock, 0)).thenReturn(roundZeroBlock);
    when(roundZeroBlock.getHash()).thenReturn(onchainHash);

    final Hash handed = build().commitValidatorForTesting().expectedPqSealMessageForTesting().orElseThrow();

    assertThat(handed)
        .isEqualTo(Hash.wrap(PqAnchor.commitMessage(CHAIN_ID, HEIGHT, onchainHash.getBytes())));
    assertThat(handed).isNotEqualTo(commitHash);
    verify(blockInterface).replaceRoundForCommitBlock(proposalBlock, 0);
  }

  @Test
  public void anchorNeverArmedTheVerifierIsHandedTheCommitDigestAndRoundZeroIsNeverAsked() {
    PqAnchorProducer.useConfigForTesting(PqAnchorConfig.never(CHAIN_ID));

    final Hash handed = build().commitValidatorForTesting().expectedPqSealMessageForTesting().orElseThrow();

    assertThat(handed).isEqualTo(commitHash);
    verify(blockInterface, never()).replaceRoundForCommitBlock(any(), eq(0));
  }
}
