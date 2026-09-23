/* AERE HYBRID, step 2: HYBRID CERTIFICATE enforcement at the commit quorum.
 *
 * Everything measured here uses REAL cryptography (Falcon-512 + SLH-DSA-128s generated on
 * every run, TEST keys) and a REAL hybrid registry built from properties, i.e. exactly the
 * production loading path. The validators' REAL keys are not generated here and are not
 * generated at all without the founder's ceremony and signature.
 *
 * The thesis it proves: above the height where the schedule requires two families, a vote
 * carrying only one does NOT count. A half hybrid is worth the weakest family present,
 * so a missing scheme refuses, it does not degrade. */
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.HybridSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.PqSchemeSchedule;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class PqHybridEnforcementTest {

  private static final long H_ARMARE = 1_000L;
  private static final long H_HIBRID = 2_000L;
  private static final Address VALIDATOR_0 = Address.fromHexString("0x" + "aa".repeat(20));
  private static final Address VALIDATOR_1 = Address.fromHexString("0x" + "bb".repeat(20));
  private static final Hash DIGEST = Hash.hash(Bytes.of(4, 2));

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  private SealScheme.GeneratedPair falcon0;
  private SealScheme.GeneratedPair slh0;
  private HybridSignerRegistry registry;
  private PqSchemeSchedule orar;

  /** Registrul Falcon vechi: leaga indexul 0 de VALIDATOR_0 si verifica cu schema reala. */
  private PqSignerRegistry registruFalcon() {
    return new PqSignerRegistry() {
      @Override
      public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
        return addressForIndexAtOwnHead(blockNumber, validatorIndex);
      }

      @Override
      public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
        return validatorIndex == 0 ? VALIDATOR_0 : null;
      }

      @Override
      public boolean verifyAtHistoric(
          final long b, final int i, final Bytes message, final Bytes signature) {
        return verifyAtOwnHead(b, i, message, signature);
      }

      @Override
      public boolean verifyAtOwnHead(
          final long b, final int i, final Bytes message, final Bytes signature) {
        return i == 0
            && SealSchemes.FALCON_512.verifyRaw(
                falcon0.publicRegistryForm(), message.toArray(), signature.toArray());
      }
    };
  }

  @BeforeEach
  public void setup() {
    falcon0 = SealSchemes.FALCON_512.generate(random);
    slh0 = SealSchemes.SLH_DSA_128S.generate(random);

    final Properties p = new Properties();
    p.setProperty("formatVersion", HybridSignerRegistry.FORMAT_VERSION);
    p.setProperty("chainId", "2800");
    p.setProperty("count", "1");
    p.setProperty("0.addr", VALIDATOR_0.toHexString());
    p.setProperty(
        "0.key." + SealSchemes.FALCON_512.id(),
        Bytes.wrap(falcon0.publicRegistryForm()).toHexString());
    p.setProperty(
        "0.key." + SealSchemes.SLH_DSA_128S.id(),
        Bytes.wrap(slh0.publicRegistryForm()).toHexString());
    registry = HybridSignerRegistry.fromProperties(p, "proba");

    // pana la H_HIBRID doar Falcon; de acolo AMANDOUA familiile
    orar =
        PqSchemeSchedule.parse(
            H_ARMARE
                + ":"
                + SealSchemes.FALCON_512.id()
                + ","
                + H_HIBRID
                + ":"
                + SealSchemes.FALCON_512.id()
                + "+"
                + SealSchemes.SLH_DSA_128S.id());
  }

  private PqCommitEnforcement hibrid() {
    // every height counts as an anchor parent here, so the refusals below keep their meaning
    return new PqCommitEnforcement(H_ARMARE, registruFalcon(), orar, registry, h -> true);
  }

  private FalconSeal sigiliuFalcon(final int index) {
    return new FalconSeal(
        index,
        Bytes.wrap(
            SealSchemes.FALCON_512
                .sign(falcon0.privateKey(), DIGEST.getBytes().toArray())
                .orElseThrow()));
  }

  private SchemeSeal sigiliuSlh(final int index, final Hash peste) {
    return new SchemeSeal(
        SealSchemes.SLH_DSA_128S.wireId(),
        index,
        Bytes.wrap(
            SealSchemes.SLH_DSA_128S
                .sign(slh0.privateKey(), peste.getBytes().toArray())
                .orElseThrow()));
  }

  // ============================================================ configuratia

  @Test
  public void halfAHybridConfigurationRefusesAtConstruction() {
    assertThatThrownBy(
            () -> new PqCommitEnforcement(H_ARMARE, registruFalcon(), orar, null))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("AERE-PQC-COMMIT-CONF-03");
    assertThatThrownBy(
            () -> new PqCommitEnforcement(H_ARMARE, registruFalcon(), null, registry))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("AERE-PQC-COMMIT-CONF-03");
  }

  @Test
  public void falconOnlyModeIgnoresExtrasEntirely() {
    final PqCommitEnforcement doarFalcon = new PqCommitEnforcement(H_ARMARE, registruFalcon());
    assertThat(
            doarFalcon.refusal(
                H_HIBRID, VALIDATOR_0, DIGEST, Optional.of(sigiliuFalcon(0)), List.of()))
        .isEmpty();
  }

  // ============================================================ sub si peste treapta hibrida

  @Test
  public void belowTheHybridStepFalconAloneIsEnough() {
    assertThat(
            hibrid()
                .refusal(
                    H_HIBRID - 1, VALIDATOR_0, DIGEST, Optional.of(sigiliuFalcon(0)), List.of()))
        .isEmpty();
  }

  @Test
  public void atTheHybridStepFalconAloneNoLongerCounts() {
    final Optional<String> refusal =
        hibrid()
            .refusal(H_HIBRID, VALIDATOR_0, DIGEST, Optional.of(sigiliuFalcon(0)), List.of());
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("carries no").contains(SealSchemes.SLH_DSA_128S.id());
  }

  @Test
  public void aFullHybridCertificateCounts() {
    assertThat(
            hibrid()
                .refusal(
                    H_HIBRID,
                    VALIDATOR_0,
                    DIGEST,
                    Optional.of(sigiliuFalcon(0)),
                    List.of(sigiliuSlh(0, DIGEST))))
        .isEmpty();
  }

  // ============================================ intervale per schema (AIP-22 treapta 2)

  /**
   * With SLH-DSA on the 128 grid (Falcon on the 32 grid), counted from an activation height of 64,
   * a commit at the parent of a Falcon-only anchor counts with the Falcon seal alone, and a commit
   * at the parent of a hybrid anchor does not. The two heights differ in nothing but the grid; the
   * grid origin is the negative control (read against another origin, the two heights swap).
   */
  @Test
  public void withPerSchemeIntervalsTheSlhSealIsDemandedOnlyAtParentsOfAnchorsOnItsGrid() {
    final PqSchemeSchedule cuIntervale =
        PqSchemeSchedule.parse(
            H_ARMARE + ":" + SealSchemes.FALCON_512.id() + "/32+" + SealSchemes.SLH_DSA_128S.id() + "/128");
    final long origine = 64L;
    long ancoraHibrida = origine;
    while (ancoraHibrida <= H_HIBRID) {
      ancoraHibrida += 128L;
    }
    final long ancoraDoarFalcon = ancoraHibrida + 32L;
    final PqCommitEnforcement e =
        new PqCommitEnforcement(H_ARMARE, registruFalcon(), cuIntervale, registry, h -> true, () -> origine);
    assertThat(e.refusal(ancoraDoarFalcon - 1, VALIDATOR_0, DIGEST, Optional.of(sigiliuFalcon(0)), List.of()))
        .isEmpty();
    final Optional<String> refusal =
        e.refusal(ancoraHibrida - 1, VALIDATOR_0, DIGEST, Optional.of(sigiliuFalcon(0)), List.of());
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("carries no").contains(SealSchemes.SLH_DSA_128S.id());
    assertThat(
            e.refusal(
                ancoraHibrida - 1, VALIDATOR_0, DIGEST, Optional.of(sigiliuFalcon(0)), List.of(sigiliuSlh(0, DIGEST))))
        .isEmpty();
    final PqCommitEnforcement altaOrigine =
        new PqCommitEnforcement(H_ARMARE, registruFalcon(), cuIntervale, registry, h -> true, () -> origine + 32L);
    assertThat(altaOrigine.refusal(ancoraHibrida - 1, VALIDATOR_0, DIGEST, Optional.of(sigiliuFalcon(0)), List.of()))
        .isEmpty();
    assertThat(altaOrigine.refusal(ancoraDoarFalcon - 1, VALIDATOR_0, DIGEST, Optional.of(sigiliuFalcon(0)), List.of()))
        .isPresent();
  }

  // ============================================================ controalele negative

  @Test
  public void aHybridSealOverAnotherDigestDoesNotCount() {
    final Hash altul = Hash.hash(Bytes.of(9, 9));
    final Optional<String> refusal =
        hibrid()
            .refusal(
                H_HIBRID,
                VALIDATOR_0,
                DIGEST,
                Optional.of(sigiliuFalcon(0)),
                List.of(sigiliuSlh(0, altul)));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("does NOT verify");
  }

  @Test
  public void aHybridSealForAnotherIndexIsRefused() {
    final Optional<String> refusal =
        hibrid()
            .refusal(
                H_HIBRID,
                VALIDATOR_0,
                DIGEST,
                Optional.of(sigiliuFalcon(0)),
                List.of(sigiliuSlh(1, DIGEST)));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("one commit, one signer");
  }

  @Test
  public void aCorruptedHybridSealIsRefusedWithTheSchemeNamed() {
    final SchemeSeal bun = sigiliuSlh(0, DIGEST);
    final byte[] stricat = bun.getSignature().toArray().clone();
    stricat[stricat.length / 3] ^= 0x01;
    final Optional<String> refusal =
        hibrid()
            .refusal(
                H_HIBRID,
                VALIDATOR_0,
                DIGEST,
                Optional.of(sigiliuFalcon(0)),
                List.of(
                    new SchemeSeal(
                        SealSchemes.SLH_DSA_128S.wireId(), 0, Bytes.wrap(stricat))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get())
        .contains("does NOT verify")
        .contains(SealSchemes.SLH_DSA_128S.id());
  }

  @Test
  public void anIndexNotBoundToTheAuthorInTheHybridRegistryIsRefused() {
    // the Falcon registry binds index 0 to VALIDATOR_0; we ask for the verdict as if the
    // author were VALIDATOR_1: the Falcon path refuses first, so the hybrid is never touched
    final Optional<String> refusal =
        hibrid()
            .refusal(
                H_HIBRID,
                VALIDATOR_1,
                DIGEST,
                Optional.of(sigiliuFalcon(0)),
                List.of(sigiliuSlh(0, DIGEST)));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("someone else");
  }

  @Test
  public void theTwoFamiliesAreIndependentAndTheProofSaysSo() {
    // the control that gives the hybrid its meaning: a Falcon signature does not pass as
    // SLH-DSA and vice versa. If it did, "hybrid" would be the same leg twice.
    final byte[] message = DIGEST.getBytes().toArray();
    final byte[] sigF =
        SealSchemes.FALCON_512.sign(falcon0.privateKey(), message).orElseThrow();
    final byte[] sigS =
        SealSchemes.SLH_DSA_128S.sign(slh0.privateKey(), message).orElseThrow();
    assertThat(SealSchemes.SLH_DSA_128S.verifyRaw(slh0.publicRegistryForm(), message, sigF))
        .isFalse();
    assertThat(SealSchemes.FALCON_512.verifyRaw(falcon0.publicRegistryForm(), message, sigS))
        .isFalse();
    // and an SLH-DSA seal presented under the Falcon label cannot enter the hybrid slot,
    // because lookup there goes by scheme label
    final Optional<String> refusal =
        hibrid()
            .refusal(
                H_HIBRID,
                VALIDATOR_0,
                DIGEST,
                Optional.of(sigiliuFalcon(0)),
                List.of(new SchemeSeal(SealSchemes.FALCON_512.wireId(), 0, Bytes.wrap(sigS))));
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("carries no");
  }

  @Test
  public void theRegistryItselfHoldsBothFamiliesForTheSameValidator() {
    assertThat(registry.publicKey(0, SealSchemes.FALCON_512.id())).isPresent();
    assertThat(registry.publicKey(0, SealSchemes.SLH_DSA_128S.id())).isPresent();
    assertThat(registry.coverage(SealSchemes.SLH_DSA_128S.id())).isEqualTo(1);
    assertThat(registry.address(0)).isPresent();
    assertThat(Map.of()).isEmpty();
  }

  /** D-329 (2026-09-03): off the anchor parents the extra seals are neither demanded nor emitted. */
  @Test
  void offTheAnchorParentsACommitWithoutExtrasStillCounts() {
    final PqCommitEnforcement pe =
        new PqCommitEnforcement(H_ARMARE, registruFalcon(), orar, registry, h -> false);
    final FalconSeal falcon = sigiliuFalcon(0);
    assertThat(pe.refusal(H_HIBRID, VALIDATOR_0, DIGEST, java.util.Optional.of(falcon), java.util.List.of()))
        .describedAs("no extras demanded where the successor is not an anchor")
        .isEmpty();
    final PqCommitEnforcement peOn =
        new PqCommitEnforcement(H_ARMARE, registruFalcon(), orar, registry, h -> true);
    assertThat(peOn.refusal(H_HIBRID, VALIDATOR_0, DIGEST, java.util.Optional.of(falcon), java.util.List.of()))
        .describedAs("the same commit IS refused where the successor is an anchor")
        .isPresent();
  }
}
