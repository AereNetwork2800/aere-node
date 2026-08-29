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
 * PREPARE ENFORCEMENT, step 4. The structure follows PqCommitEnforcementTest deliberately.
 *
 * <p>What is proven here, each item closing one way of being wrong:
 *
 * <ol>
 *   <li>below the arming height NOTHING changes - the condition for the binary to sit on the fleet;
 *   <li>above it, a PREPARE without a seal does NOT count;
 *   <li>a seal from ANOTHER validator does not vouch for this author;
 *   <li>a seal over a DIFFERENT MESSAGE does not pass - in particular one over the COMMIT message,
 *       which is exactly the attack that domain separation closes;
 *   <li>a seal from a DIFFERENT ROUND does not pass;
 *   <li>a mistyped configuration REFUSES, it does not disarm.
 * </ol>
 *
 * <p>The keys are REAL Falcon keys, generated in-process, and verification goes through the real
 * scheme. A test with fake signatures would prove that we can compare strings, not that the
 * enforcement enforces.
 */
class PqPrepareEnforcementTest {

  private static final long H_ARMARE = 1_000_000L;
  private static final int ROUND = 3;
  private static final Address VALIDATOR_0 = Address.fromHexString("0x" + "aa".repeat(20));
  private static final Address VALIDATOR_1 = Address.fromHexString("0x" + "bb".repeat(20));
  private static final Hash DIGEST = Hash.hash(Bytes.of(7, 7, 7));
  private static final long CHAIN_ID = 2800L;

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  @AfterEach
  void curata() {
    System.clearProperty(PqPrepareEnforcement.PROPERTY_FORK_BLOCK);
  }

  /** Registru de test: legaturi index->adresa programate + verificare prin schema REALA. */
  private static final class RegistruDeTest implements PqSignerRegistry {
    final Map<Integer, Address> bindings;
    final Map<Integer, byte[]> keys;

    RegistruDeTest(final Map<Integer, Address> bindings, final Map<Integer, byte[]> keys) {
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
      PqPrepareEnforcement enforcement,
      FalconSeal valid0,
      SealScheme.GeneratedPair k0,
      SealScheme.GeneratedPair k1) {}

  private Bytes32 mesajPrepare(final long h, final int round) {
    return PqAnchor.prepareMessage(CHAIN_ID, h, round, DIGEST.getBytes());
  }

  /** Two validators with real Falcon keys; validator 0's seal over the PREPARE message at H_ARMARE. */
  private World world() {
    final SealScheme.GeneratedPair k0 = SealSchemes.FALCON_512.generate(random);
    final SealScheme.GeneratedPair k1 = SealSchemes.FALCON_512.generate(random);
    final byte[] sig0 =
        SealSchemes.FALCON_512
            .sign(k0.privateKey(), mesajPrepare(H_ARMARE, ROUND).toArray())
            .orElseThrow();
    final RegistruDeTest reg =
        new RegistruDeTest(
            Map.of(0, VALIDATOR_0, 1, VALIDATOR_1),
            Map.of(0, k0.publicRegistryForm(), 1, k1.publicRegistryForm()));
    return new World(
        new PqPrepareEnforcement(H_ARMARE, reg, CHAIN_ID), new FalconSeal(0, Bytes.wrap(sig0)), k0, k1);
  }

  // ---------------------------------------------------------------------------------------------
  // 1. BELOW the arming height NOTHING changes. The condition for the binary to sit on the fleet.
  // ---------------------------------------------------------------------------------------------
  @Test
  void belowTheArmingHeightAnUnsealedPrepareDOESCount() {
    final World l = world();
    assertThat(l.enforcement().armedAt(H_ARMARE - 1)).isFalse();
    assertThat(l.enforcement().refusal(H_ARMARE - 1, ROUND, VALIDATOR_0, DIGEST, Optional.empty()))
        .isEmpty();
  }

  // ---------------------------------------------------------------------------------------------
  // 2. ABOVE it, a PREPARE without a seal does not count.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aboveTheHeightAnUnsealedPrepareDoesNOTCount() {
    final World l = world();
    final Optional<String> refusal =
        l.enforcement().refusal(H_ARMARE, ROUND, VALIDATOR_0, DIGEST, Optional.empty());
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("carries NO post-quantum seal");
  }

  // ---------------------------------------------------------------------------------------------
  // 3. A GOOD seal from the author passes.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aGoodSealFromTheAuthorPasses() {
    final World l = world();
    assertThat(l.enforcement().refusal(H_ARMARE, ROUND, VALIDATOR_0, DIGEST, Optional.of(l.valid0())))
        .isEmpty();
  }

  // ---------------------------------------------------------------------------------------------
  // 4. The same seal, a different author: it does not vouch for somebody else.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aSealDoesNotVouchForAnotherAuthor() {
    final World l = world();
    final Optional<String> refusal =
        l.enforcement().refusal(H_ARMARE, ROUND, VALIDATOR_1, DIGEST, Optional.of(l.valid0()));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("cannot vouch for someone else's vote");
  }

  // ---------------------------------------------------------------------------------------------
  // 5. DOMAIN SEPARATION, and this is the security test of the whole step: a seal given HONESTLY
  //    over the COMMIT message must not pass as a PREPARE seal.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aSealOverTheCOMMITMessageDoesNotPassAsPREPARE() {
    final World l = world();
    final Bytes32 mesajCommit = PqAnchor.commitMessage(CHAIN_ID, H_ARMARE, DIGEST.getBytes());
    final byte[] sigCommit =
        SealSchemes.FALCON_512.sign(l.k0().privateKey(), mesajCommit.toArray()).orElseThrow();

    final Optional<String> refusal =
        l.enforcement()
            .refusal(
                H_ARMARE, ROUND, VALIDATOR_0, DIGEST, Optional.of(new FalconSeal(0, Bytes.wrap(sigCommit))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the prepare message");
  }

  // ---------------------------------------------------------------------------------------------
  // 6. The ROUND is in the preimage: a seal from a failed round does not justify another one.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aSealFromAnotherROUNDDoesNotPass() {
    final World l = world();
    final byte[] sigAltaRunda =
        SealSchemes.FALCON_512
            .sign(l.k0().privateKey(), mesajPrepare(H_ARMARE, ROUND + 1).toArray())
            .orElseThrow();
    final Optional<String> refusal =
        l.enforcement()
            .refusal(
                H_ARMARE, ROUND, VALIDATOR_0, DIGEST, Optional.of(new FalconSeal(0, Bytes.wrap(sigAltaRunda))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify over the prepare message");
  }

  // ---------------------------------------------------------------------------------------------
  // 7. An index the registry binds to nobody.
  // ---------------------------------------------------------------------------------------------
  @Test
  void anUNBOUNDIndexDoesNotPass() {
    final World l = world();
    final Optional<String> refusal =
        l.enforcement()
            .refusal(H_ARMARE, ROUND, VALIDATOR_0, DIGEST, Optional.of(new FalconSeal(99, l.valid0().getSignature())));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("is bound to null");
  }

  // ---------------------------------------------------------------------------------------------
  // 8. CONFIGURATION: absent = disarmed; a mistyped value = REFUSAL, never a silent disarming.
  // ---------------------------------------------------------------------------------------------
  @Test
  void withoutThePropertyTheEnforcementIsNULL() {
    assertThat(PqPrepareEnforcement.fromSystemConfig()).isNull();
  }

  @Test
  void oValoareBunaArmeaza() {
    System.setProperty(PqPrepareEnforcement.PROPERTY_FORK_BLOCK, "1234567");
    final PqPrepareEnforcement e = PqPrepareEnforcement.fromSystemConfig();
    assertThat(e).isNotNull();
    assertThat(e.armedAt(1_234_566L)).isFalse();
    assertThat(e.armedAt(1_234_567L)).isTrue();
  }

  @Test
  void aMISTYPEDValueRefusesLoudly() {
    for (final String bad : new String[] {"nu-e-numar", "1_234_567", "-1", "1e6"}) {
      System.setProperty(PqPrepareEnforcement.PROPERTY_FORK_BLOCK, bad);
      assertThatThrownBy(PqPrepareEnforcement::fromSystemConfig)
          .as("valoarea '%s'", bad)
          .isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("AERE-PQC-PREPARE-ENF-01");
    }
  }

  @Test
  void theENFORCEMENTGateIsNotTheEMISSIONGate() {
    // Doua proprietati distincte: se poate EMITE luni de zile fara sa se IMPUNA nimic. Daca ar fi
    // una singura, primul nod care incepe sa emita ar incepe si sa refuze, si aia e o zi de flag.
    assertThat(PqPrepareEnforcement.PROPERTY_FORK_BLOCK)
        .isNotEqualTo("aere.pq.preparePq.attachBlock");
  }
}
