/* AERE full-PQ, the PLUMBING: CommitValidator's production constructor (the 4-argument one,
 * the only one MessageValidator calls) self-installs from the system property. The
 * differential is the proof itself: same message, same constructor, the only difference is
 * the property -- disarmed passes, armed below the height passes, armed at the height
 * refuses. And the loud refusal: a broken value throws AERE-PQC-COMMIT-CONF-01 at
 * construction, because a mistyped comma must not silently boot the node disarmed. The
 * property is cleaned in finally so it cannot poison other classes in the same JVM (the
 * order-dependent-green lesson). */
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Hash;

import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
public class PqCommitPlumbingTest {

  private static final long HEIGHT = 7_777L;

  private final ConsensusRoundIdentifier round = new ConsensusRoundIdentifier(HEIGHT, 0);
  private final Hash expectedHash = Hash.fromHexStringLenient("0x1");
  private QbftNodeList validators;
  private @Mock QbftBlockCodec qbftBlockCodec;

  @BeforeEach
  public void setup() {
    validators = QbftNodeList.createNodes(3, qbftBlockCodec);
  }

  @AfterEach
  public void curataProprietatea() {
    System.clearProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK);
  }

  private CommitValidator validatorDeProductie() {
    // constructorul de 4 argumente: EXACT ce cheama MessageValidator.SubsequentMessageValidator
    return new CommitValidator(validators.getNodeAddresses(), round, expectedHash, expectedHash);
  }

  private Commit commitWithoutSeal() {
    final SECPSignature ecdsa =
        validators.getNode(0).getNodeKey().sign(Bytes32.wrap(expectedHash.getBytes()));
    return validators.getMessageFactory(0).createCommit(round, expectedHash, ecdsa);
  }

  @Test
  public void withoutThePropertyProductionConstructorIsUpstream() {
    System.clearProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK);
    assertThat(validatorDeProductie().validate(commitWithoutSeal())).isTrue();
  }

  @Test
  public void withThePropertyAtHeightUnsealedCommitStopsCounting() {
    try {
      System.setProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK, String.valueOf(HEIGHT));
      assertThat(validatorDeProductie().validate(commitWithoutSeal())).isFalse();
    } finally {
      System.clearProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK);
    }
  }

  @Test
  public void withThePropertyAboveHeightNothingChangesYet() {
    try {
      System.setProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK, String.valueOf(HEIGHT + 1));
      assertThat(validatorDeProductie().validate(commitWithoutSeal())).isTrue();
    } finally {
      System.clearProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK);
    }
  }

  @Test
  public void brokenValueRefusesLoudlyInsteadOfDisarming() {
    try {
      System.setProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK, "14,050,000");
      assertThatThrownBy(this::validatorDeProductie)
          .isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("AERE-PQC-COMMIT-CONF-01");
    } finally {
      System.clearProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK);
    }
  }

  @Test
  public void negativeValueRefusesLoudly() {
    try {
      System.setProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK, "-1");
      assertThatThrownBy(this::validatorDeProductie)
          .isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("AERE-PQC-COMMIT-CONF-01");
    } finally {
      System.clearProperty(PqCommitEnforcement.PROPERTY_FORK_BLOCK);
    }
  }
}
