/* AERE full-PQ, the WIRING step: enforcement bound into CommitValidator itself.
 *
 * What each case proves:
 *  - disarmed (the old constructor) = upstream behaviour, untouched -- the baseline control;
 *  - armed + commit WITHOUT a PQ seal = the vote does NOT count;
 *  - armed + a REAL Falcon seal over the commit digest = the vote counts;
 *  - armed + another validator's seal (index bound to another address) = refused;
 *  - armed + the same message below the arming height = passes (the gate is the height itself).
 *
 * Mesajele sunt semnate ECDSA cu uneltele de amonte (QbftNodeList/MessageFactory), sigiliile
 * sunt Falcon-512 REAL prin stratul de scheme; nimic mockuit pe drumul criptografic. */
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
public class CommitValidatorPqEnforcementTest {

  private static final int VALIDATOR_COUNT = 3;
  private static final long HEIGHT = 5_000L;

  private final ConsensusRoundIdentifier round = new ConsensusRoundIdentifier(HEIGHT, 0);
  private final Hash expectedHash = Hash.fromHexStringLenient("0x1");
  private QbftNodeList validators;
  private @Mock QbftBlockCodec qbftBlockCodec;

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private final Map<Integer, Address> bindings = new HashMap<>();
  private final Map<Integer, byte[]> cheiPublice = new HashMap<>();
  private final Map<Integer, SealScheme.PrivateHandle> cheiPrivate = new HashMap<>();

  /** Registru de test cu legaturi index->adresa si verificare prin schema REALA. */
  private final PqSignerRegistry registry =
      new PqSignerRegistry() {
        @Override
        public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
          return bindings.get(validatorIndex);
        }

        @Override
        public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
          return bindings.get(validatorIndex);
        }

        @Override
        public boolean verifyAtHistoric(
            final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
          return verifyAtOwnHead(blockNumber, validatorIndex, message, signature);
        }

        @Override
        public boolean verifyAtOwnHead(
            final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
          final byte[] pk = cheiPublice.get(validatorIndex);
          return pk != null
              && SealSchemes.FALCON_512.verifyRaw(pk, message.toArray(), signature.toArray());
        }
      };

  @BeforeEach
  public void setup() {
    validators = QbftNodeList.createNodes(VALIDATOR_COUNT, qbftBlockCodec);
    for (int i = 0; i < VALIDATOR_COUNT; i++) {
      final SealScheme.GeneratedPair pereche = SealSchemes.FALCON_512.generate(random);
      bindings.put(i, validators.getNode(i).getAddress());
      cheiPublice.put(i, pereche.publicRegistryForm());
      cheiPrivate.put(i, pereche.privateKey());
    }
  }

  private CommitValidator armat(final long armedFrom) {
    return new CommitValidator(
        validators.getNodeAddresses(),
        round,
        expectedHash,
        expectedHash,
        new PqCommitEnforcement(armedFrom, registry));
  }

  private Commit commitWithoutSeal(final int nod) {
    final SECPSignature ecdsa =
        validators.getNode(nod).getNodeKey().sign(Bytes32.wrap(expectedHash.getBytes()));
    return validators.getMessageFactory(nod).createCommit(round, expectedHash, ecdsa);
  }

  private Commit commitWithSeal(final int nodEcdsa, final int indexFalcon) {
    final SECPSignature ecdsa =
        validators.getNode(nodEcdsa).getNodeKey().sign(Bytes32.wrap(expectedHash.getBytes()));
    final byte[] sig =
        SealSchemes.FALCON_512
            .sign(cheiPrivate.get(indexFalcon), expectedHash.getBytes().toArray())
            .orElseThrow();
    return validators
        .getMessageFactory(nodEcdsa)
        .createCommit(round, expectedHash, ecdsa, Optional.of(new FalconSeal(indexFalcon, Bytes.wrap(sig))));
  }

  @Test
  public void disarmedOldConstructorIsUpstreamBehaviour() {
    final CommitValidator old =
        new CommitValidator(validators.getNodeAddresses(), round, expectedHash, expectedHash);
    assertThat(old.validate(commitWithoutSeal(0))).isTrue();
  }

  @Test
  public void armedRejectsCommitWithoutPqSeal() {
    assertThat(armat(HEIGHT).validate(commitWithoutSeal(0))).isFalse();
  }

  @Test
  public void armedAcceptsCommitWithRealPqSeal() {
    for (int i = 0; i < VALIDATOR_COUNT; i++) {
      assertThat(armat(HEIGHT).validate(commitWithSeal(i, i))).isTrue();
    }
  }

  @Test
  public void armedRejectsSealOfAnotherValidator() {
    // node 0's ECDSA message, index 1's Falcon seal: the author binding fails
    assertThat(armat(HEIGHT).validate(commitWithSeal(0, 1))).isFalse();
  }

  @Test
  public void belowArmingHeightSealIsNotRequired() {
    assertThat(armat(HEIGHT + 1).validate(commitWithoutSeal(0))).isTrue();
  }
}
