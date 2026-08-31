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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.security.SecureRandom;
import java.util.Map;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * ROUND-CHANGE ENFORCEMENT. The structure follows PqProposalEnforcementTest deliberately - the
 * same ways of being wrong, each with the test that closes it, plus the one that is round-change
 * specific: the PREPARED METADATA is in the preimage, so a seal from a bare round-change cannot be
 * replayed onto one that claims a prepared block, in either direction.
 *
 * <ol>
 *   <li>below the arming height NOTHING changes - the condition for the binary to sit on the fleet;
 *   <li>above it, a ROUND-CHANGE without a seal is refused;
 *   <li>a seal from ANOTHER validator does not vouch for this author;
 *   <li>a seal over a DIFFERENT MESSAGE does not pass - tested against the PREPARE, COMMIT and
 *       PROPOSAL messages, because a round-change seal that passed under any of those domains
 *       would let an honest seal be replayed as a different kind of assertion;
 *   <li>a seal from a DIFFERENT TARGET ROUND does not pass;
 *   <li>a seal from a BARE round-change does not pass on one claiming a prepared block, and vice
 *       versa;
 *   <li>an index the registry binds to nobody does not pass;
 *   <li>a mistyped configuration REFUSES, it does not disarm;
 *   <li>the enforcement gate and the emission gate are two different switches.
 * </ol>
 *
 * <p>The keys are REAL Falcon keys, generated in-process, and verification goes through the real
 * scheme. A test with fake signatures would prove that we can compare strings, not that the
 * enforcement enforces.
 */
class PqRoundChangeEnforcementTest {

  private static final long ARMED_FROM = 1_000_000L;
  private static final int TARGET_ROUND = 3;
  private static final Address AUTHOR_0 = Address.fromHexString("0x" + "aa".repeat(20));
  private static final Address VALIDATOR_1 = Address.fromHexString("0x" + "bb".repeat(20));
  private static final Hash PREPARED_DIGEST = Hash.hash(Bytes.of(8, 8, 8));
  private static final long CHAIN_ID = 2800L;

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  @AfterEach
  void clearProperty() {
    System.clearProperty(PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK);
  }

  /** Test registry: programmed index-to-address bindings + verification through the REAL scheme. */
  private static final class TestRegistry implements PqSignerRegistry {
    final Map<Integer, Address> bindings;
    final Map<Integer, byte[]> keys;

    TestRegistry(final Map<Integer, Address> bindings, final Map<Integer, byte[]> keys) {
      this.bindings = bindings;
      this.keys = keys;
    }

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
      final byte[] pk = keys.get(validatorIndex);
      if (pk == null) {
        return false;
      }
      return SealSchemes.FALCON_512.verifyRaw(pk, message.toArray(), signature.toArray());
    }
  }

  private record World(
      PqRoundChangeEnforcement enforcement,
      FalconSeal validBare0,
      SealScheme.GeneratedPair k0,
      SealScheme.GeneratedPair k1) {}

  private Bytes32 bareMessage(final long h, final int targetRound) {
    return PqAnchor.roundChangeMessage(CHAIN_ID, h, targetRound);
  }

  private Bytes32 preparedMessage(final long h, final int targetRound, final int preparedRound) {
    return PqAnchor.roundChangeMessage(
        CHAIN_ID, h, targetRound, preparedRound, PREPARED_DIGEST.getBytes());
  }

  private static Optional<PreparedRoundMetadata> preparedMetadata(final int preparedRound) {
    return Optional.of(new PreparedRoundMetadata(PREPARED_DIGEST, preparedRound));
  }

  /** Two validators with real Falcon keys; validator 0's seal over the BARE round-change message. */
  private World world() {
    final SealScheme.GeneratedPair k0 = SealSchemes.FALCON_512.generate(random);
    final SealScheme.GeneratedPair k1 = SealSchemes.FALCON_512.generate(random);
    final byte[] sig0 =
        SealSchemes.FALCON_512
            .sign(k0.privateKey(), bareMessage(ARMED_FROM, TARGET_ROUND).toArray())
            .orElseThrow();
    final TestRegistry reg =
        new TestRegistry(
            Map.of(0, AUTHOR_0, 1, VALIDATOR_1),
            Map.of(0, k0.publicRegistryForm(), 1, k1.publicRegistryForm()));
    return new World(
        new PqRoundChangeEnforcement(ARMED_FROM, reg, CHAIN_ID),
        new FalconSeal(0, Bytes.wrap(sig0)),
        k0,
        k1);
  }

  // ---------------------------------------------------------------------------------------------
  // 1. BELOW the arming height NOTHING changes. The condition for the binary to sit on the fleet.
  // ---------------------------------------------------------------------------------------------
  @Test
  void belowTheArmingHeightAnUnsealedRoundChangeIsAccepted() {
    final World w = world();
    assertThat(w.enforcement().armedAt(ARMED_FROM - 1)).isFalse();
    assertThat(
            w.enforcement()
                .refusal(ARMED_FROM - 1, TARGET_ROUND, AUTHOR_0, Optional.empty(), Optional.empty()))
        .isEmpty();
  }

  // ---------------------------------------------------------------------------------------------
  // 2. ABOVE it, a ROUND-CHANGE without a seal is refused.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aboveTheHeightAnUnsealedRoundChangeIsRefused() {
    final World w = world();
    final Optional<String> refusal =
        w.enforcement()
            .refusal(ARMED_FROM, TARGET_ROUND, AUTHOR_0, Optional.empty(), Optional.empty());
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("carries NO post-quantum seal");
  }

  // ---------------------------------------------------------------------------------------------
  // 3. A GOOD seal from the author passes - bare, and with prepared metadata.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aGoodSealFromTheAuthorPasses() {
    final World w = world();
    assertThat(
            w.enforcement()
                .refusal(
                    ARMED_FROM,
                    TARGET_ROUND,
                    AUTHOR_0,
                    Optional.empty(),
                    Optional.of(w.validBare0())))
        .isEmpty();
  }

  @Test
  void aGoodSealOverPreparedMetadataPasses() {
    final World w = world();
    final byte[] sig =
        SealSchemes.FALCON_512
            .sign(w.k0().privateKey(), preparedMessage(ARMED_FROM, TARGET_ROUND, 1).toArray())
            .orElseThrow();
    assertThat(
            w.enforcement()
                .refusal(
                    ARMED_FROM,
                    TARGET_ROUND,
                    AUTHOR_0,
                    preparedMetadata(1),
                    Optional.of(new FalconSeal(0, Bytes.wrap(sig)))))
        .isEmpty();
  }

  // ---------------------------------------------------------------------------------------------
  // 4. The same seal, a different author: it does not vouch for somebody else.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aSealDoesNotVouchForAnotherAuthor() {
    final World w = world();
    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM, TARGET_ROUND, VALIDATOR_1, Optional.empty(), Optional.of(w.validBare0()));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("cannot vouch for someone else's round-change");
  }

  // ---------------------------------------------------------------------------------------------
  // 5. DOMAIN SEPARATION against all three sibling domains: a seal given HONESTLY over the
  //    PREPARE, COMMIT or PROPOSAL message must not pass as a ROUND-CHANGE seal.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aSealOverThePREPAREMessageDoesNotPassAsROUNDCHANGE() {
    final World w = world();
    final Bytes32 prepareMsg =
        PqAnchor.prepareMessage(CHAIN_ID, ARMED_FROM, TARGET_ROUND, PREPARED_DIGEST.getBytes());
    final byte[] sig =
        SealSchemes.FALCON_512.sign(w.k0().privateKey(), prepareMsg.toArray()).orElseThrow();

    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM,
                TARGET_ROUND,
                AUTHOR_0,
                Optional.empty(),
                Optional.of(new FalconSeal(0, Bytes.wrap(sig))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the round-change message");
  }

  @Test
  void aSealOverTheCOMMITMessageDoesNotPassAsROUNDCHANGE() {
    final World w = world();
    final Bytes32 commitMsg = PqAnchor.commitMessage(CHAIN_ID, ARMED_FROM, PREPARED_DIGEST.getBytes());
    final byte[] sig =
        SealSchemes.FALCON_512.sign(w.k0().privateKey(), commitMsg.toArray()).orElseThrow();

    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM,
                TARGET_ROUND,
                AUTHOR_0,
                Optional.empty(),
                Optional.of(new FalconSeal(0, Bytes.wrap(sig))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the round-change message");
  }

  @Test
  void aSealOverThePROPOSALMessageDoesNotPassAsROUNDCHANGE() {
    final World w = world();
    final Bytes32 proposalMsg =
        PqAnchor.proposalMessage(CHAIN_ID, ARMED_FROM, TARGET_ROUND, PREPARED_DIGEST.getBytes());
    final byte[] sig =
        SealSchemes.FALCON_512.sign(w.k0().privateKey(), proposalMsg.toArray()).orElseThrow();

    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM,
                TARGET_ROUND,
                AUTHOR_0,
                Optional.empty(),
                Optional.of(new FalconSeal(0, Bytes.wrap(sig))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the round-change message");
  }

  // ---------------------------------------------------------------------------------------------
  // 6. The TARGET ROUND is in the preimage: a seal towards one round does not open another.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aSealTowardsAnotherTARGETROUNDDoesNotPass() {
    final World w = world();
    final byte[] sigOtherRound =
        SealSchemes.FALCON_512
            .sign(w.k0().privateKey(), bareMessage(ARMED_FROM, TARGET_ROUND + 1).toArray())
            .orElseThrow();
    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM,
                TARGET_ROUND,
                AUTHOR_0,
                Optional.empty(),
                Optional.of(new FalconSeal(0, Bytes.wrap(sigOtherRound))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the round-change message");
  }

  // ---------------------------------------------------------------------------------------------
  // 7. THE ROUND-CHANGE-SPECIFIC CASE: the prepared metadata is in the preimage, in BOTH
  //    directions. A bare seal on a message claiming a prepared block would let an adversary take
  //    an honest "just move on" and turn it into "move on AND re-propose THIS block".
  // ---------------------------------------------------------------------------------------------
  @Test
  void aBareSealDoesNotPassOnARoundChangeClaimingAPreparedBlock() {
    final World w = world();
    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM, TARGET_ROUND, AUTHOR_0, preparedMetadata(1), Optional.of(w.validBare0()));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the round-change message");
  }

  @Test
  void aPreparedSealDoesNotPassOnABareRoundChange() {
    final World w = world();
    final byte[] sigPrepared =
        SealSchemes.FALCON_512
            .sign(w.k0().privateKey(), preparedMessage(ARMED_FROM, TARGET_ROUND, 1).toArray())
            .orElseThrow();
    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM,
                TARGET_ROUND,
                AUTHOR_0,
                Optional.empty(),
                Optional.of(new FalconSeal(0, Bytes.wrap(sigPrepared))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the round-change message");
  }

  @Test
  void aSealOverDifferentPreparedMetadataDoesNotPass() {
    final World w = world();
    final byte[] sigRound1 =
        SealSchemes.FALCON_512
            .sign(w.k0().privateKey(), preparedMessage(ARMED_FROM, TARGET_ROUND, 1).toArray())
            .orElseThrow();
    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM,
                TARGET_ROUND,
                AUTHOR_0,
                preparedMetadata(2),
                Optional.of(new FalconSeal(0, Bytes.wrap(sigRound1))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the round-change message");
  }

  // ---------------------------------------------------------------------------------------------
  // 8. An index the registry binds to nobody.
  // ---------------------------------------------------------------------------------------------
  @Test
  void anUNBOUNDIndexDoesNotPass() {
    final World w = world();
    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM,
                TARGET_ROUND,
                AUTHOR_0,
                Optional.empty(),
                Optional.of(new FalconSeal(99, w.validBare0().getSignature())));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("is bound to null");
  }

  // ---------------------------------------------------------------------------------------------
  // 9. CONFIGURATION: absent = disarmed; a mistyped value = REFUSAL, never a silent disarming.
  // ---------------------------------------------------------------------------------------------
  @Test
  void withoutThePropertyTheEnforcementIsNULL() {
    assertThat(PqRoundChangeEnforcement.fromSystemConfig()).isNull();
  }

  @Test
  void aGoodValueArms() {
    System.setProperty(PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK, "1234567");
    final PqRoundChangeEnforcement e = PqRoundChangeEnforcement.fromSystemConfig();
    assertThat(e).isNotNull();
    assertThat(e.armedAt(1_234_566L)).isFalse();
    assertThat(e.armedAt(1_234_567L)).isTrue();
  }

  @Test
  void aMISTYPEDValueRefusesLoudly() {
    for (final String bad : new String[] {"not-a-number", "1_234_567", "-1", "1e6"}) {
      System.setProperty(PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK, bad);
      assertThatThrownBy(PqRoundChangeEnforcement::fromSystemConfig)
          .as("the value '%s'", bad)
          .isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("AERE-PQC-ROUNDCHANGE-ENF-01");
    }
  }

  @Test
  void theENFORCEMENTGateIsNotTheEMISSIONGate() {
    // Two distinct properties: a fleet can EMIT for months before anything ENFORCES. If they were
    // one switch, the first node that started emitting would also start refusing - a flag day.
    assertThat(PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK)
        .isNotEqualTo("aere.pq.roundChangePq.attachBlock");
  }
}
