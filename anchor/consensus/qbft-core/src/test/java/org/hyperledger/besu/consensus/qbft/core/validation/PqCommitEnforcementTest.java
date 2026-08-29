/* AERE full-PQ, step 1, the core's proofs. The key case is integration with REAL
 * cryptography: a true Falcon seal over the commit digest passes, one with a flipped bit
 * does not, and a seal bound to a DIFFERENT author cannot vouch for anyone else's vote.
 * The registry is a test double implementing the whole interface (the compiler is the
 * control: without a height no answer is possible -- the D2 inheritance). */
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;

import java.security.SecureRandom;
import java.util.Map;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.junit.jupiter.api.Test;

class PqCommitEnforcementTest {

  private static final long H_ARMARE = 1_000_000L;
  private static final Address VALIDATOR_0 = Address.fromHexString("0x" + "aa".repeat(20));
  private static final Address VALIDATOR_1 = Address.fromHexString("0x" + "bb".repeat(20));
  private static final Hash DIGEST = Hash.hash(Bytes.of(7, 7, 7));

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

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

  private record World(PqCommitEnforcement enforcement, FalconSeal sigiliuValid0) {}

  /** O lume cu 2 validatori cu chei Falcon reale; sigiliul validatorului 0 peste DIGEST. */
  private World world() {
    final SealScheme.GeneratedPair k0 = SealSchemes.FALCON_512.generate(random);
    final SealScheme.GeneratedPair k1 = SealSchemes.FALCON_512.generate(random);
    final byte[] sig0 = SealSchemes.FALCON_512.sign(k0.privateKey(), DIGEST.getBytes().toArray()).orElseThrow();
    final RegistruDeTest reg =
        new RegistruDeTest(
            Map.of(0, VALIDATOR_0, 1, VALIDATOR_1),
            Map.of(0, k0.publicRegistryForm(), 1, k1.publicRegistryForm()));
    return new World(new PqCommitEnforcement(H_ARMARE, reg), new FalconSeal(0, Bytes.wrap(sig0)));
  }

  // ------------------------------------------------------------------ sub si la granita

  @Test
  void belowArmingHeightEverythingCountsEvenWithoutSeal() {
    final World l = world();
    assertThat(l.enforcement().refusal(H_ARMARE - 1, VALIDATOR_0, DIGEST, Optional.empty())).isEmpty();
    assertThat(l.enforcement().armedAt(H_ARMARE - 1)).isFalse();
  }

  @Test
  void disarmedNeverEnforces() {
    final World l = world();
    final PqCommitEnforcement dezarmat =
        new PqCommitEnforcement(PqCommitEnforcement.DISARMED, new RegistruDeTest(Map.of(), Map.of()));
    assertThat(dezarmat.refusal(Long.MAX_VALUE - 1, VALIDATOR_0, DIGEST, Optional.empty())).isEmpty();
    assertThat(l).isNotNull();
  }

  @Test
  void atTheExactArmingHeightEnforcementBites() {
    final World l = world();
    final Optional<String> refusal = l.enforcement().refusal(H_ARMARE, VALIDATOR_0, DIGEST, Optional.empty());
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("NO post-quantum seal").contains(String.valueOf(H_ARMARE));
  }

  // ------------------------------------------------------------------ drumul fericit + negative

  @Test
  void validRealSealCounts() {
    final World l = world();
    assertThat(l.enforcement().refusal(H_ARMARE, VALIDATOR_0, DIGEST, Optional.of(l.sigiliuValid0())))
        .isEmpty();
  }

  @Test
  void sealBoundToAnotherAuthorCannotVouch() {
    final World l = world();
    // sigiliul indexului 0 (legat de VALIDATOR_0) pe un mesaj SEMNAT de VALIDATOR_1
    final Optional<String> refusal =
        l.enforcement().refusal(H_ARMARE, VALIDATOR_1, DIGEST, Optional.of(l.sigiliuValid0()));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("someone else");
  }

  @Test
  void corruptedSignatureIsRefusedWithTheIndexNamed() {
    final World l = world();
    final byte[] stricat = l.sigiliuValid0().getSignature().toArray().clone();
    stricat[stricat.length / 2] ^= 0x01;
    final Optional<String> refusal =
        l.enforcement()
            .refusal(H_ARMARE, VALIDATOR_0, DIGEST, Optional.of(new FalconSeal(0, Bytes.wrap(stricat))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify").contains("index 0");
  }

  @Test
  void unknownIndexIsRefusedNotTrusted() {
    final World l = world();
    final Optional<String> refusal =
        l.enforcement()
            .refusal(H_ARMARE, VALIDATOR_0, DIGEST, Optional.of(new FalconSeal(7, l.sigiliuValid0().getSignature())));
    assertThat(refusal).isPresent(); // a missing binding (null) is never "fine"
  }

  @Test
  void sealOverADifferentDigestDoesNotCount() {
    final World l = world();
    final Hash altDigest = Hash.hash(Bytes.of(9, 9, 9));
    final Optional<String> refusal =
        l.enforcement().refusal(H_ARMARE, VALIDATOR_0, altDigest, Optional.of(l.sigiliuValid0()));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify");
  }
}
