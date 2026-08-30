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
 * PROPOSAL ENFORCEMENT. The structure follows PqPrepareEnforcementTest deliberately - the same
 * eight ways of being wrong, each with the test that closes it.
 *
 * <ol>
 *   <li>below the arming height NOTHING changes - the condition for the binary to sit on the fleet;
 *   <li>above it, a PROPOSAL without a seal is refused;
 *   <li>a seal from ANOTHER validator does not vouch for this proposer;
 *   <li>a seal over a DIFFERENT MESSAGE does not pass - tested against BOTH the PREPARE and the
 *       COMMIT messages, because a proposal seal that passed under either domain would let an
 *       honest proposal seal be replayed as a vote, or an honest vote seal be replayed as a
 *       proposal;
 *   <li>a seal from a DIFFERENT ROUND does not pass;
 *   <li>an index the registry binds to nobody does not pass;
 *   <li>a mistyped configuration REFUSES, it does not disarm;
 *   <li>the enforcement gate and the emission gate are two different switches.
 * </ol>
 *
 * <p>The keys are REAL Falcon keys, generated in-process, and verification goes through the real
 * scheme. A test with fake signatures would prove that we can compare strings, not that the
 * enforcement enforces.
 */
class PqProposalEnforcementTest {

  private static final long ARMED_FROM = 1_000_000L;
  private static final int ROUND = 3;
  private static final Address PROPOSER_0 = Address.fromHexString("0x" + "aa".repeat(20));
  private static final Address VALIDATOR_1 = Address.fromHexString("0x" + "bb".repeat(20));
  private static final Hash DIGEST = Hash.hash(Bytes.of(8, 8, 8));
  private static final long CHAIN_ID = 2800L;

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  @AfterEach
  void clearProperty() {
    System.clearProperty(PqProposalEnforcement.PROPERTY_FORK_BLOCK);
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
      PqProposalEnforcement enforcement,
      FalconSeal valid0,
      SealScheme.GeneratedPair k0,
      SealScheme.GeneratedPair k1) {}

  private Bytes32 proposalMessage(final long h, final int round) {
    return PqAnchor.proposalMessage(CHAIN_ID, h, round, DIGEST.getBytes());
  }

  /** Two validators with real Falcon keys; validator 0's seal over the PROPOSAL message. */
  private World world() {
    final SealScheme.GeneratedPair k0 = SealSchemes.FALCON_512.generate(random);
    final SealScheme.GeneratedPair k1 = SealSchemes.FALCON_512.generate(random);
    final byte[] sig0 =
        SealSchemes.FALCON_512
            .sign(k0.privateKey(), proposalMessage(ARMED_FROM, ROUND).toArray())
            .orElseThrow();
    final TestRegistry reg =
        new TestRegistry(
            Map.of(0, PROPOSER_0, 1, VALIDATOR_1),
            Map.of(0, k0.publicRegistryForm(), 1, k1.publicRegistryForm()));
    return new World(
        new PqProposalEnforcement(ARMED_FROM, reg, CHAIN_ID),
        new FalconSeal(0, Bytes.wrap(sig0)),
        k0,
        k1);
  }

  // ---------------------------------------------------------------------------------------------
  // 1. BELOW the arming height NOTHING changes. The condition for the binary to sit on the fleet.
  // ---------------------------------------------------------------------------------------------
  @Test
  void belowTheArmingHeightAnUnsealedProposalIsAccepted() {
    final World w = world();
    assertThat(w.enforcement().armedAt(ARMED_FROM - 1)).isFalse();
    assertThat(w.enforcement().refusal(ARMED_FROM - 1, ROUND, PROPOSER_0, DIGEST, Optional.empty()))
        .isEmpty();
  }

  // ---------------------------------------------------------------------------------------------
  // 2. ABOVE it, a PROPOSAL without a seal is refused.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aboveTheHeightAnUnsealedProposalIsRefused() {
    final World w = world();
    final Optional<String> refusal =
        w.enforcement().refusal(ARMED_FROM, ROUND, PROPOSER_0, DIGEST, Optional.empty());
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("carries NO post-quantum seal");
  }

  // ---------------------------------------------------------------------------------------------
  // 3. A GOOD seal from the proposer passes.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aGoodSealFromTheProposerPasses() {
    final World w = world();
    assertThat(w.enforcement().refusal(ARMED_FROM, ROUND, PROPOSER_0, DIGEST, Optional.of(w.valid0())))
        .isEmpty();
  }

  // ---------------------------------------------------------------------------------------------
  // 4. The same seal, a different author: it does not vouch for somebody else.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aSealDoesNotVouchForAnotherProposer() {
    final World w = world();
    final Optional<String> refusal =
        w.enforcement().refusal(ARMED_FROM, ROUND, VALIDATOR_1, DIGEST, Optional.of(w.valid0()));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("cannot vouch for someone else's proposal");
  }

  // ---------------------------------------------------------------------------------------------
  // 5. DOMAIN SEPARATION, in both directions that matter here: a seal given HONESTLY over the
  //    PREPARE message, and one over the COMMIT message, must not pass as a PROPOSAL seal. Either
  //    passing would make honest seals transferable between an offer and a vote.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aSealOverThePREPAREMessageDoesNotPassAsPROPOSAL() {
    final World w = world();
    final Bytes32 prepareMsg = PqAnchor.prepareMessage(CHAIN_ID, ARMED_FROM, ROUND, DIGEST.getBytes());
    final byte[] sig =
        SealSchemes.FALCON_512.sign(w.k0().privateKey(), prepareMsg.toArray()).orElseThrow();

    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM, ROUND, PROPOSER_0, DIGEST, Optional.of(new FalconSeal(0, Bytes.wrap(sig))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the proposal message");
  }

  @Test
  void aSealOverTheCOMMITMessageDoesNotPassAsPROPOSAL() {
    final World w = world();
    final Bytes32 commitMsg = PqAnchor.commitMessage(CHAIN_ID, ARMED_FROM, DIGEST.getBytes());
    final byte[] sig =
        SealSchemes.FALCON_512.sign(w.k0().privateKey(), commitMsg.toArray()).orElseThrow();

    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM, ROUND, PROPOSER_0, DIGEST, Optional.of(new FalconSeal(0, Bytes.wrap(sig))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the proposal message");
  }

  // ---------------------------------------------------------------------------------------------
  // 6. The ROUND is in the preimage: a seal from a failed round does not open another one.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aSealFromAnotherROUNDDoesNotPass() {
    final World w = world();
    final byte[] sigOtherRound =
        SealSchemes.FALCON_512
            .sign(w.k0().privateKey(), proposalMessage(ARMED_FROM, ROUND + 1).toArray())
            .orElseThrow();
    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM,
                ROUND,
                PROPOSER_0,
                DIGEST,
                Optional.of(new FalconSeal(0, Bytes.wrap(sigOtherRound))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the proposal message");
  }

  // ---------------------------------------------------------------------------------------------
  // 7. An index the registry binds to nobody.
  // ---------------------------------------------------------------------------------------------
  @Test
  void anUNBOUNDIndexDoesNotPass() {
    final World w = world();
    final Optional<String> refusal =
        w.enforcement()
            .refusal(
                ARMED_FROM,
                ROUND,
                PROPOSER_0,
                DIGEST,
                Optional.of(new FalconSeal(99, w.valid0().getSignature())));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("is bound to null");
  }

  // ---------------------------------------------------------------------------------------------
  // 8. CONFIGURATION: absent = disarmed; a mistyped value = REFUSAL, never a silent disarming.
  // ---------------------------------------------------------------------------------------------
  @Test
  void withoutThePropertyTheEnforcementIsNULL() {
    assertThat(PqProposalEnforcement.fromSystemConfig()).isNull();
  }

  @Test
  void aGoodValueArms() {
    System.setProperty(PqProposalEnforcement.PROPERTY_FORK_BLOCK, "1234567");
    final PqProposalEnforcement e = PqProposalEnforcement.fromSystemConfig();
    assertThat(e).isNotNull();
    assertThat(e.armedAt(1_234_566L)).isFalse();
    assertThat(e.armedAt(1_234_567L)).isTrue();
  }

  @Test
  void aMISTYPEDValueRefusesLoudly() {
    for (final String bad : new String[] {"not-a-number", "1_234_567", "-1", "1e6"}) {
      System.setProperty(PqProposalEnforcement.PROPERTY_FORK_BLOCK, bad);
      assertThatThrownBy(PqProposalEnforcement::fromSystemConfig)
          .as("the value '%s'", bad)
          .isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("AERE-PQC-PROPOSAL-ENF-01");
    }
  }

  @Test
  void theENFORCEMENTGateIsNotTheEMISSIONGate() {
    // Two distinct properties: a fleet can EMIT for months before anything ENFORCES. If they were
    // one switch, the first node that started emitting would also start refusing - a flag day.
    assertThat(PqProposalEnforcement.PROPERTY_FORK_BLOCK)
        .isNotEqualTo("aere.pq.proposalPq.attachBlock");
  }
}
