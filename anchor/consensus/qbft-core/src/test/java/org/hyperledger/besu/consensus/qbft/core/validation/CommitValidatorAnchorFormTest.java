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

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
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
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * AERE D-311 (2026-09-02). Found by the public testnet 28001 on its first day, with the options of
 * fleet 2800: at {@code aere.pq.commitPq.forkBlock} every validator refused every commit ("post-quantum
 * seal of index i does NOT verify over the commit digest") and the chain stopped. The emitter signs
 * the ANCHOR form of the commit message as soon as the anchor is armed (on 2800 since 13,014,000);
 * the verifier checked the ECDSA committed-seal digest. Two copies of one rule, and they drifted. The
 * F95 rehearsal could not see it: its kit runs without the anchor armed.
 *
 * <p>What this proves, with real Falcon-512 signatures and nothing mocked on the cryptographic path:
 *
 * <ul>
 *   <li>anchor armed: a seal made exactly as the emitter makes it (over {@code
 *       PqAnchorProducer.commitSealMessage}) COUNTS through the production message;
 *   <li>CONTROL NEGATIV: the SAME seal fed to a validator that still verifies over the commit digest
 *       (the pre-D-311 behaviour, kept by the upstream-shaped constructors) is REFUZAT. This is the
 *       bug itself, reproduced; if this test ever goes green the fix has been undone somewhere else;
 *   <li>anchor armed, an emitter that kept signing the digest is REFUZAT by the fixed verifier;
 *   <li>anchor never armed: the message IS the commit digest, so old and new verifiers agree.
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
public class CommitValidatorAnchorFormTest {
  private static final int VALIDATOR_COUNT = 3;
  private static final long CHAIN_ID = 28001L;
  private static final long HEIGHT = 5_000L;
  private final ConsensusRoundIdentifier round = new ConsensusRoundIdentifier(HEIGHT, 0);
  /** The ECDSA committed-seal digest (round-specific). */
  private final Hash commitDigest = Hash.fromHexStringLenient("0x1");
  /** The round-independent on-chain hash of the same block (round forced to 0). */
  private final Hash onchainHash = Hash.fromHexStringLenient("0x2");
  private QbftNodeList validators;
  private @Mock QbftBlockCodec qbftBlockCodec;
  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private final Map<Integer, Address> bindings = new HashMap<>();
  private final Map<Integer, byte[]> cheiPublice = new HashMap<>();
  private final Map<Integer, SealScheme.PrivateHandle> cheiPrivate = new HashMap<>();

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
            final long blockNumber,
            final int validatorIndex,
            final Bytes message,
            final Bytes signature) {
          return verifyAtOwnHead(blockNumber, validatorIndex, message, signature);
        }

        @Override
        public boolean verifyAtOwnHead(
            final long blockNumber,
            final int validatorIndex,
            final Bytes message,
            final Bytes signature) {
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

  @AfterEach
  public void forgetAnchorConfig() {
    PqAnchorProducer.useConfigForTesting(null);
  }

  private void armAnchorAt(final long anchorBlock) {
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(
            CHAIN_ID, anchorBlock, Map.of(anchorBlock, 0), OptionalInt.empty(), false));
  }

  /** Exactly what the emitter (QbftRound.pqSealMessageFor) signs at HEIGHT. */
  private Bytes32 emitterMessage() {
    return PqAnchorProducer.commitSealMessage(
            HEIGHT, onchainHash::getBytes, commitDigest, round.getRoundNumber())
        .orElseThrow();
  }

  /** The fixed production shape: the verifier is handed the same message the emitter signs. */
  private CommitValidator verificatorReparat(final Bytes32 expectedPqSealMessage) {
    return new CommitValidator(
        validators.getNodeAddresses(),
        round,
        commitDigest,
        commitDigest,
        Hash.wrap(expectedPqSealMessage),
        new PqCommitEnforcement(HEIGHT, registry));
  }

  /** The pre-D-311 shape: enforcement verifies over the commit digest, whatever the emitter signed. */
  private CommitValidator verificatorVechi() {
    return new CommitValidator(
        validators.getNodeAddresses(),
        round,
        commitDigest,
        commitDigest,
        new PqCommitEnforcement(HEIGHT, registry));
  }

  private Commit commitSealedOver(final int nod, final Bytes32 message) {
    final SECPSignature ecdsa =
        validators.getNode(nod).getNodeKey().sign(Bytes32.wrap(commitDigest.getBytes()));
    final byte[] sig =
        SealSchemes.FALCON_512.sign(cheiPrivate.get(nod), message.toArray()).orElseThrow();
    return validators
        .getMessageFactory(nod)
        .createCommit(round, commitDigest, ecdsa, Optional.of(new FalconSeal(nod, Bytes.wrap(sig))));
  }

  @Test
  public void anchorArmedTheMessageIsTheAnchorFormNotTheDigest() {
    armAnchorAt(HEIGHT);
    assertThat(PqAnchorProducer.sealMessageIsAnchorForm(HEIGHT)).isTrue();
    assertThat(emitterMessage()).isNotEqualTo(Bytes32.wrap(commitDigest.getBytes()));
  }

  @Test
  public void anchorArmedSealMadeLikeTheEmitterCountsThroughTheFixedVerifier() {
    armAnchorAt(HEIGHT);
    final Bytes32 message = emitterMessage();
    assertThat(verificatorReparat(message).validate(commitSealedOver(0, message))).isTrue();
  }

  @Test
  public void controlNegativTheOldVerifierRefusesTheVerySameSeal() {
    // This is D-311 itself: the seal the emitter really produces, judged over the commit digest.
    // On the testnet this line was the whole chain stopping at the fork height.
    armAnchorAt(HEIGHT);
    final Bytes32 message = emitterMessage();
    assertThat(verificatorVechi().validate(commitSealedOver(0, message))).isFalse();
  }

  @Test
  public void anchorArmedAnEmitterStillSigningTheDigestIsRefused() {
    armAnchorAt(HEIGHT);
    final Bytes32 sealedOverDigest = Bytes32.wrap(commitDigest.getBytes());
    assertThat(verificatorReparat(emitterMessage()).validate(commitSealedOver(1, sealedOverDigest)))
        .isFalse();
  }

  @Test
  public void anchorNeverArmedTheMessageIsTheDigestAndBothVerifiersAgree() {
    PqAnchorProducer.useConfigForTesting(PqAnchorConfig.never(CHAIN_ID));
    final Bytes32 message = emitterMessage();
    assertThat(message).isEqualTo(Bytes32.wrap(commitDigest.getBytes()));
    assertThat(verificatorReparat(message).validate(commitSealedOver(2, message))).isTrue();
    assertThat(verificatorVechi().validate(commitSealedOver(2, message))).isTrue();
  }
}
