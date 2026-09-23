/* AERE HYBRID: the PRODUCER's proofs, and its pairing with enforcement.
 *
 * The proof that ties the two halves is the last one: what the producer PRODUCES must pass
 * exactly the verification the consumer performs, with real test keys and the same message.
 * Two halves proven separately that were never put end to end are the very pattern that cost
 * us the most (D-150: every shape-level check had passed). */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.crypto.SecureRandomProvider;

import java.security.SecureRandom;
import java.util.List;
import java.util.Map;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class HybridSealProducerTest {

  private static final long H_ATASARE = 500L;
  private static final long H_HIBRID = 1_000L;
  private static final int INDEX = 4;
  private static final Bytes MESSAGE = Bytes.fromHexString("0x" + "5a".repeat(32));

  private SealScheme.GeneratedPair slh;
  private PqSchemeSchedule orar;

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  @BeforeEach
  void setup() {
    slh = SealSchemes.SLH_DSA_128S.generate(random);
    orar =
        PqSchemeSchedule.parse(
            "0:" + SealSchemes.FALCON_512.id()
                + "," + H_HIBRID + ":" + SealSchemes.FALCON_512.id()
                + "+" + SealSchemes.SLH_DSA_128S.id());
  }

  private HybridSealProducer producator() {
    return new HybridSealProducer(
        H_ATASARE, orar, INDEX, Map.of(SealSchemes.SLH_DSA_128S.id(), slh.privateKey()));
  }

  // ---------------------------------------------------------------- poarta de emisie

  @Test
  void theDefaultProducerNeverEmitsAnything() {
    assertThat(HybridSealProducer.disarmed().sealsFor(Long.MAX_VALUE - 1, MESSAGE)).isEmpty();
    assertThat(HybridSealProducer.disarmed().attachmentArmedAt(Long.MAX_VALUE - 1)).isFalse();
  }

  @Test
  void belowTheAttachmentHeightNothingIsEmitted() {
    assertThat(producator().sealsFor(H_ATASARE - 1, MESSAGE)).isEmpty();
  }

  @Test
  void betweenAttachmentAndTheHybridStepThereIsNothingToAdd() {
    // the gate is open, but the schedule requires only Falcon, which has its own slot: zero extras, correctly
    assertThat(producator().attachmentArmedAt(H_ATASARE)).isTrue();
    assertThat(producator().sealsFor(H_ATASARE, MESSAGE)).isEmpty();
  }

  /**
   * THE PROOF THAT ACTUALLY SEPARATES THE TWO CASES. The first form of the boundary proof
   * above passed for the wrong reason: below the attach height the schedule required no extra
   * scheme anyway, so an empty list said nothing about the gate. Here the schedule REQUIRES,
   * and the only remaining difference is the gate. Without this, a producer with its gate
   * removed would have stayed green.
   */
  @Test
  void theGateAloneSuppressesEmissionEvenWhenTheScheduleDemandsIt() {
    final HybridSealProducer poartaInchisa =
        new HybridSealProducer(
            H_HIBRID + 100,
            orar,
            INDEX,
            Map.of(SealSchemes.SLH_DSA_128S.id(), slh.privateKey()));
    assertThat(poartaInchisa.sealsFor(H_HIBRID, MESSAGE)).isEmpty();
    assertThat(poartaInchisa.sealsFor(H_HIBRID + 100, MESSAGE)).hasSize(1);
  }

  @Test
  void atTheHybridStepTheExtraSealIsProduced() {
    final List<SchemeSeal> seals = producator().sealsFor(H_HIBRID, MESSAGE);
    assertThat(seals).hasSize(1);
    assertThat(seals.get(0).getSchemeWireId()).isEqualTo(SealSchemes.SLH_DSA_128S.wireId());
    assertThat(seals.get(0).getValidatorIndex()).isEqualTo(INDEX);
  }

  // ------------------------------------------- intervale per schema (AIP-22 treapta 2)

  /**
   * With SLH-DSA on the 128 grid and the anchor grids counted from H0 = 64, the producer signs the
   * SLH-DSA seal only at the parent of an anchor on that grid; at the parent of a Falcon-only
   * anchor (32 grid) it emits nothing, although the key is there and the gate is open. The two
   * heights differ in nothing but the grid, which is the only thing this proof is about.
   */
  @Test
  void theSlhDsaSealIsProducedOnlyAtParentsOfAnchorsOnItsOwnGrid() {
    final long h0 = 64L;
    final PqSchemeSchedule cuIntervale =
        PqSchemeSchedule.parse(
            "0:" + SealSchemes.FALCON_512.id() + "/32+" + SealSchemes.SLH_DSA_128S.id() + "/128");
    final HybridSealProducer p =
        new HybridSealProducer(
            H_ATASARE, cuIntervale, INDEX, Map.of(SealSchemes.SLH_DSA_128S.id(), slh.privateKey()), h0);
    final long ancoraHibrida = h0 + 128L * 10; // 1344: pe grila 128
    final long ancoraDoarFalcon = ancoraHibrida + 32L; // 1376: pe grila 32, nu pe 128
    assertThat(p.sealsFor(ancoraHibrida - 1, MESSAGE)).hasSize(1);
    assertThat(p.sealsFor(ancoraDoarFalcon - 1, MESSAGE)).isEmpty();
    // the negative control of the grid origin: the same heights read against another origin flip
    final HybridSealProducer altaOrigine =
        new HybridSealProducer(
            H_ATASARE, cuIntervale, INDEX, Map.of(SealSchemes.SLH_DSA_128S.id(), slh.privateKey()), h0 + 32);
    assertThat(altaOrigine.sealsFor(ancoraHibrida - 1, MESSAGE)).isEmpty();
    assertThat(altaOrigine.sealsFor(ancoraDoarFalcon - 1, MESSAGE)).hasSize(1);
  }

  // ---------------------------------------------------------------- jumatatea de certificat

  @Test
  void aMissingKeyEmitsNothingAtAllRatherThanAStubCertificate() {
    final HybridSealProducer withoutKey =
        new HybridSealProducer(H_ATASARE, orar, INDEX, Map.of());
    assertThat(withoutKey.sealsFor(H_HIBRID, MESSAGE)).isEmpty();
  }

  @Test
  void aNullMessageIsRefusedWithoutThrowing() {
    assertThat(producator().sealsFor(H_HIBRID, null)).isEmpty();
  }

  // ---------------------------------------------------------------- dus-intorsul cheii

  @Test
  void theSlhDsaPrivateKeySurvivesSerializationAndStillSigns() {
    final byte[] encoded =
        SealSchemes.SLH_DSA_128S.serializePrivateKey(slh.privateKey()).orElseThrow();
    final SealScheme.PrivateHandle back =
        SealSchemes.SLH_DSA_128S.parsePrivateKey(encoded).orElseThrow();

    final byte[] semnat =
        SealSchemes.SLH_DSA_128S.sign(back, MESSAGE.toArray()).orElseThrow();
    assertThat(
            SealSchemes.SLH_DSA_128S.verifyRaw(
                slh.publicRegistryForm(), MESSAGE.toArray(), semnat))
        .isTrue();
  }

  @Test
  void garbageIsNotAPrivateKeyAndFalconDeliberatelyHasNoEncoding() {
    assertThat(SealSchemes.SLH_DSA_128S.parsePrivateKey(new byte[] {1, 2, 3})).isEmpty();
    assertThat(SealSchemes.SLH_DSA_128S.parsePrivateKey(null)).isEmpty();
    // Falcon NU implementeaza dus-intorsul: incarcarea lui de productie ramane pe componente,
    // neatinsa. Daca cineva o implementeaza intr-o zi, proba asta il obliga sa se uite aici.
    final SealScheme.GeneratedPair falcon = SealSchemes.FALCON_512.generate(random);
    assertThat(SealSchemes.FALCON_512.serializePrivateKey(falcon.privateKey())).isEmpty();
  }

  // ---------------------------------------------------------------- CELE DOUA JUMATATI, LEGATE

  @Test
  void whatTheProducerEmitsIsExactlyWhatTheRegistryVerifies() {
    // producatorul semneaza...
    final List<SchemeSeal> produse = producator().sealsFor(H_HIBRID, MESSAGE);
    assertThat(produse).hasSize(1);

    // ...and a REAL hybrid registry, built from properties as in production, verifies it
    // the registry REFUSES a missing entry (its guard, first caught by this very proof),
    // so it is built whole: every validator up to our index
    final java.util.Properties p = new java.util.Properties();
    p.setProperty("formatVersion", HybridSignerRegistry.FORMAT_VERSION);
    p.setProperty("chainId", "2800");
    p.setProperty("count", String.valueOf(INDEX + 1));
    for (int i = 0; i <= INDEX; i++) {
      p.setProperty(i + ".addr", "0x" + String.format("%02x", 0xc0 + i).repeat(20));
      final byte[] pub =
          i == INDEX
              ? slh.publicRegistryForm()
              : SealSchemes.SLH_DSA_128S.generate(random).publicRegistryForm();
      p.setProperty(
          i + ".key." + SealSchemes.SLH_DSA_128S.id(), Bytes.wrap(pub).toHexString());
    }
    final HybridSignerRegistry registry = HybridSignerRegistry.fromProperties(p, "proba");

    final byte[] cheiePublica =
        registry.publicKey(INDEX, SealSchemes.SLH_DSA_128S.id()).orElseThrow();
    assertThat(
            SealSchemes.SLH_DSA_128S.verifyRaw(
                cheiePublica, MESSAGE.toArray(), produse.get(0).getSignature().toArray()))
        .isTrue();

    // the binding's NEGATIVE CONTROL: the same seal over a DIFFERENT message does not pass
    assertThat(
            SealSchemes.SLH_DSA_128S.verifyRaw(
                cheiePublica,
                Bytes.fromHexString("0x" + "5b".repeat(32)).toArray(),
                produse.get(0).getSignature().toArray()))
        .isFalse();
  }
}
