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
import org.junit.jupiter.api.Test;

/**
 * CRYPTOGRAPHIC AGILITY of the PREPARE enforcement: the same consensus code, UNTOUCHED, accepts a
 * seal made with a DIFFERENT post-quantum scheme.
 *
 * <p>WHY THIS EXISTS - it is a question asked of my own work from the night of the 28th to the
 * 29th. The anchor has been scheme-agile since 2026-08-28 (finding D-266): the hybrid registry
 * holds keys PER SCHEME and dispatches through {@code SealSchemes.byId}. The new surface, PREPARE,
 * reads at first sight as nailed to Falcon: the production wiring goes through
 * {@code PqSignerRegistry.falconSealSupport()}, and that lands in {@code verifyWithKey}, which
 * names {@code SealSchemes.FALCON_512} literally. The question that matters is not "is the wiring
 * agile?" - plainly it is not - but <b>where exactly the nail is: in the enforcement class, or only
 * in the wiring?</b>
 *
 * <p>This test answers by measurement. {@link PqPrepareEnforcement} receives the registry through
 * its constructor and names no scheme at all; so if it is given a registry that verifies under
 * SLH-DSA, a PREPARE signed with SLH-DSA must pass <b>without touching one line of consensus
 * code</b>. If it passes, the nail is only in the wiring and comes out with a new binding rather
 * than a rewrite. If it does not pass, the enforcement itself has to be opened up - and that would
 * be a far more expensive finding.
 *
 * <p>SLH-DSA is the very second scheme the founder chose on 7 August for the hybrid certificate,
 * and it is already live as a precompile on the chain from block 9,189,161. It is not a scheme
 * invented for this test.
 *
 * <p>WHAT THIS DOES NOT PROVE: it does not say the fleet can run this way today. The production
 * wiring stays Falcon-only, and that is written as such in the findings register. What is measured
 * here is only where the limit sits.
 */
class PqPrepareAgilityTest {

  private static final long H_ARMARE = 1_000L;
  private static final int ROUND = 2;
  private static final long CHAIN_ID = 2800L;
  private static final Address VALIDATOR_0 = Address.fromHexString("0x" + "cc".repeat(20));
  private static final Hash DIGEST = Hash.hash(Bytes.of(9, 9, 9));

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  /** A registry that verifies under A GIVEN SCHEME, whichever it is. Nothing Falcon inside. */
  private static final class RegistryPerScheme implements PqSignerRegistry {
    private final SealScheme scheme;
    private final Map<Integer, Address> bindings;
    private final Map<Integer, byte[]> keys;

    RegistryPerScheme(
        final SealScheme scheme, final Map<Integer, Address> bindings, final Map<Integer, byte[]> keys) {
      this.scheme = scheme;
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
      return pk != null && scheme.verifyRaw(pk, message.toArray(), signature.toArray());
    }
  }

  private Bytes32 message() {
    return PqAnchor.prepareMessage(CHAIN_ID, H_ARMARE, ROUND, DIGEST.getBytes());
  }

  /** A PREPARE signed with the given scheme, enforced over a registry on that same scheme. */
  private boolean passesUnder(final SealScheme scheme) {
    final SealScheme.GeneratedPair k = scheme.generate(random);
    final byte[] sig = scheme.sign(k.privateKey(), message().toArray()).orElseThrow();
    final PqPrepareEnforcement enforcement =
        new PqPrepareEnforcement(
            H_ARMARE,
            new RegistryPerScheme(
                scheme, Map.of(0, VALIDATOR_0), Map.of(0, k.publicRegistryForm())),
            CHAIN_ID);
    final Optional<String> refusal =
        enforcement.refusal(
            H_ARMARE, ROUND, VALIDATOR_0, DIGEST, Optional.of(new FalconSeal(0, Bytes.wrap(sig))));
    return refusal.isEmpty();
  }

  @Test
  void aPrepareSignedWithFALCONPasses() {
    // THE WITNESS. Without it, a "passes" for SLH-DSA would not say whether the enforcement
    // verifies anything at all.
    assertThat(passesUnder(SealSchemes.FALCON_512)).isTrue();
  }

  @Test
  void aPrepareSignedWithSLHDSAPassesTHESAMEWay() {
    // The same enforcement class, the same message, THE SAME consensus code - different maths.
    assertThat(passesUnder(SealSchemes.SLH_DSA_128S)).isTrue();
  }

  @Test
  void theEnforcementNAMESNoSchemeAtAll() {
    // The control that makes the test above mean something: if the registry verifies under SLH-DSA
    // but the seal was made with Falcon, it must be REFUSED. Otherwise "passes" could just mean
    // "does not verify".
    final SealScheme.GeneratedPair falcon = SealSchemes.FALCON_512.generate(random);
    final SealScheme.GeneratedPair slh = SealSchemes.SLH_DSA_128S.generate(random);
    final byte[] sigFalcon =
        SealSchemes.FALCON_512.sign(falcon.privateKey(), message().toArray()).orElseThrow();

    final PqPrepareEnforcement enforcement =
        new PqPrepareEnforcement(
            H_ARMARE,
            new RegistryPerScheme(
                SealSchemes.SLH_DSA_128S,
                Map.of(0, VALIDATOR_0),
                Map.of(0, slh.publicRegistryForm())),
            CHAIN_ID);
    final Optional<String> refusal =
        enforcement.refusal(
            H_ARMARE,
            ROUND,
            VALIDATOR_0,
            DIGEST,
            Optional.of(new FalconSeal(0, Bytes.wrap(sigFalcon))));
    assertThat(refusal).isPresent();
  }

  @Test
  void theTwoSchemesReallyAreDIFFERENT() {
    // The second control of the method: if the two schemes happened to be the same implementation,
    // the agility test would be a tautology. Their identities and key lengths must differ.
    assertThat(SealSchemes.FALCON_512.id()).isNotEqualTo(SealSchemes.SLH_DSA_128S.id());
    assertThat(SealSchemes.FALCON_512.publicKeyLength())
        .isNotEqualTo(SealSchemes.SLH_DSA_128S.publicKeyLength());
  }
}
