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
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mock;

/**
 * THE WIRING, not the class: does {@link PrepareValidator} actually CALL the enforcement?
 *
 * <p>Without this test we would have exactly the situation paid for on 2026-08-28 at the restore
 * step - a class present in the binary, environment variables visible to the process, and code that
 * never runs. "I checked what I added" does not mean "I checked that it is wired".
 *
 * <p>The registry here REFUSES everything, so this does not measure cryptography (that has its own
 * test), only whether the decision passes through the hook at all. The pair below is all it takes:
 * the same message, once with enforcement and once without.
 */
public class PrepareValidatorPqWiringTest {

  private static final int VALIDATOR_COUNT = 4;
  private static final long HEIGHT = 1L;

  private final ConsensusRoundIdentifier round = new ConsensusRoundIdentifier((int) HEIGHT, 0);
  private final Hash expectedHash = Hash.fromHexStringLenient("0x1");
  @Mock private QbftBlockCodec blockEncoder;
  private QbftNodeList validators;

  @BeforeEach
  public void setup() {
    validators = QbftNodeList.createNodes(VALIDATOR_COUNT, blockEncoder);
  }

  /** A registry that binds no index and verifies nothing. */
  private static final class RegistruGol implements PqSignerRegistry {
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

  @Test
  public void withoutEnforcementAnUnsealedPrepareISValid() {
    final PrepareValidator validator =
        new PrepareValidator(validators.getNodeAddresses(), round, expectedHash, null);
    final Prepare msg = validators.getMessageFactory(0).createPrepare(round, expectedHash);
    assertThat(validator.validate(msg)).isTrue();
  }

  @Test
  public void withTheEnforcementARMEDTheSamePrepareISRefused() {
    // THE SAME message as above. The only difference is the hook, so a different result means it
    // really is called. If this still returned true, the enforcement would be dead code.
    final PrepareValidator validator =
        new PrepareValidator(
            validators.getNodeAddresses(),
            round,
            expectedHash,
            new PqPrepareEnforcement(HEIGHT, new RegistruGol(), 2800L));
    final Prepare msg = validators.getMessageFactory(0).createPrepare(round, expectedHash);
    assertThat(validator.validate(msg)).isFalse();
  }

  @Test
  public void withTheEnforcementBELOWItsHeightTheSamePrepareISValid() {
    // The third state, closing the last way of being wrong: a hook that refused regardless of
    // height would make the binary impossible to deploy. Here the enforcement exists but does not
    // apply yet.
    final PrepareValidator validator =
        new PrepareValidator(
            validators.getNodeAddresses(),
            round,
            expectedHash,
            new PqPrepareEnforcement(HEIGHT + 1, new RegistruGol(), 2800L));
    final Prepare msg = validators.getMessageFactory(0).createPrepare(round, expectedHash);
    assertThat(validator.validate(msg)).isTrue();
  }
}
