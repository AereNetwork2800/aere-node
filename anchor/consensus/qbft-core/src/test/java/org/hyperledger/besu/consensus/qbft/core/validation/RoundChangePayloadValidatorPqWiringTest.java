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

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.Util;

import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * THE WIRING, not the class: does {@link RoundChangePayloadValidator} actually CALL the
 * enforcement?
 *
 * <p>Same reason the PREPARE and PROPOSAL twins exist: a class present in the binary, environment
 * variables visible to the process, and code that never runs is exactly the failure paid for on
 * 2026-08-28. The registry here REFUSES everything, so this does not measure cryptography (that has
 * its own test), only whether the decision passes through the hook. The pair is all it takes: the
 * same signed round-change, once with enforcement and once without.
 */
@ExtendWith(MockitoExtension.class)
public class RoundChangePayloadValidatorPqWiringTest {

  private static final long HEIGHT = 1L;

  // A round-change must target a POSITIVE round, so the identifier moves to round 1.
  private final ConsensusRoundIdentifier targetRound = new ConsensusRoundIdentifier((int) HEIGHT, 1);
  @Mock private QbftBlockCodec blockEncoder;

  private final NodeKey nodeKey = NodeKeyUtils.generate();
  private final Address author = Util.publicKeyToAddress(nodeKey.getPublicKey());
  private MessageFactory messageFactory;

  @BeforeEach
  public void setup() {
    messageFactory = new MessageFactory(nodeKey, blockEncoder);
  }

  /** A registry that binds no index and verifies nothing. */
  private static final class EmptyRegistry implements PqSignerRegistry {
    @Override
    public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
      return null;
    }

    @Override
    public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
      return null;
    }

    @Override
    public boolean verifyAtHistoric(
        final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
      return false;
    }

    @Override
    public boolean verifyAtOwnHead(
        final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
      return false;
    }
  }

  private RoundChange unsealedRoundChange() {
    return messageFactory.createRoundChange(targetRound, Optional.empty());
  }

  @Test
  public void withoutEnforcementAnUnsealedRoundChangeISValid() {
    final RoundChangePayloadValidator validator =
        new RoundChangePayloadValidator(List.of(author), HEIGHT, null);
    assertThat(validator.validate(unsealedRoundChange().getSignedPayload())).isTrue();
  }

  @Test
  public void withTheEnforcementARMEDTheSameRoundChangeISRefused() {
    // THE SAME message as above. The only difference is the hook, so a different result means it
    // really is called. If this still returned true, the enforcement would be dead code.
    final RoundChangePayloadValidator validator =
        new RoundChangePayloadValidator(
            List.of(author), HEIGHT, new PqRoundChangeEnforcement(HEIGHT, new EmptyRegistry(), 2800L));
    assertThat(validator.validate(unsealedRoundChange().getSignedPayload())).isFalse();
  }

  @Test
  public void withTheEnforcementBELOWItsHeightTheSameRoundChangeISValid() {
    // The third state, closing the last way of being wrong: a hook that refused regardless of
    // height would make the binary impossible to deploy. Here the enforcement exists but does not
    // apply yet.
    final RoundChangePayloadValidator validator =
        new RoundChangePayloadValidator(
            List.of(author),
            HEIGHT,
            new PqRoundChangeEnforcement(HEIGHT + 1, new EmptyRegistry(), 2800L));
    assertThat(validator.validate(unsealedRoundChange().getSignedPayload())).isTrue();
  }
}
