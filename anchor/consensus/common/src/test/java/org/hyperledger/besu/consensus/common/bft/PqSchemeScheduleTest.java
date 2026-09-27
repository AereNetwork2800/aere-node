/* AERE crypto-agility, step 5 proofs. The D-147 control is the one that matters: the dangerous
 * step hides at the END of the schedule, and the gate must walk all of it. */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.SecureRandom;
import java.util.Properties;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.junit.jupiter.api.Test;

class PqSchemeScheduleTest {

  private static final String FALCON = "falcon-512";
  private static final String SLHDSA = "slh-dsa-128s";

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  // ------------------------------------------------------------------ parse + schemesAt

  @Test
  void schedulesParseAndAnswerByHeight() {
    final PqSchemeSchedule orar =
        PqSchemeSchedule.parse("100:falcon-512,200:falcon-512+slh-dsa-128s");
    assertThat(orar.schemesAt(99)).isEmpty(); // inainte de prima treapta: v2 nearmat
    assertThat(orar.schemesAt(100)).containsExactlyInAnyOrder(FALCON); // exact pe granita
    assertThat(orar.schemesAt(150)).containsExactlyInAnyOrder(FALCON);
    assertThat(orar.schemesAt(200)).containsExactlyInAnyOrder(FALCON, SLHDSA); // hibridul
    assertThat(orar.schemesAt(1_000_000)).containsExactlyInAnyOrder(FALCON, SLHDSA);
  }

  // ------------------------------------------------------------------ refuzuri de parse

  @Test
  void unknownSchemeAnywhereRefusesTheWholeSchedule() {
    assertThatThrownBy(() -> PqSchemeSchedule.parse("100:falcon-512,200:dilithium-notyet"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("dilithium-notyet");
  }

  @Test
  void nonIncreasingHeightsRefuse() {
    assertThatThrownBy(() -> PqSchemeSchedule.parse("200:falcon-512,100:falcon-512"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("strictly increase");
    assertThatThrownBy(() -> PqSchemeSchedule.parse("200:falcon-512,200:slh-dsa-128s"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("strictly increase");
  }

  @Test
  void emptyAndMalformedStepsRefuse() {
    assertThatThrownBy(() -> PqSchemeSchedule.parse("")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqSchemeSchedule.parse("100")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqSchemeSchedule.parse("abc:falcon-512"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqSchemeSchedule.parse("100:"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PqSchemeSchedule.parse("100:falcon-512+falcon-512"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("repeats");
    assertThatThrownBy(() -> PqSchemeSchedule.parse("-5:falcon-512"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  // ------------------------------------------------------------- poarta de armare (D-147)

  private HybridSignerRegistry registruCuAcoperire(final int falconi, final int slhuri) {
    final Properties p = new Properties();
    final int count = Math.max(falconi, Math.max(slhuri, 1));
    p.setProperty("formatVersion", "hybrid-1");
    p.setProperty("chainId", "2800");
    p.setProperty("count", String.valueOf(count));
    for (int i = 0; i < count; i++) {
      p.setProperty(i + ".addr", "0x" + String.format("%040x", 0xB0 + i));
      // every index gets at least one key; per-scheme coverage is controlled below
      if (i < falconi) {
        p.setProperty(i + ".key." + FALCON,
            Bytes.wrap(SealSchemes.FALCON_512.generate(random).publicRegistryForm()).toHexString());
      }
      if (i < slhuri) {
        p.setProperty(i + ".key." + SLHDSA,
            Bytes.wrap(SealSchemes.SLH_DSA_128S.generate(random).publicRegistryForm()).toHexString());
      }
      if (i >= falconi && i >= slhuri) {
        p.setProperty(i + ".key." + FALCON,
            Bytes.wrap(SealSchemes.FALCON_512.generate(random).publicRegistryForm()).toHexString());
      }
    }
    return HybridSignerRegistry.fromProperties(p, "test");
  }

  @Test
  void armabilityGateWalksTheWholeScheduleNotJustTheFirstStep() {
    // the registry: 3 validators with Falcon, only 1 with SLH-DSA
    final HybridSignerRegistry reg = registruCuAcoperire(3, 1);
    // the DANGEROUS step is the LAST: the hybrid requires SLH-DSA with coverage 1 < K=3
    final PqSchemeSchedule orar =
        PqSchemeSchedule.parse("100:falcon-512,999999:falcon-512+slh-dsa-128s");
    final var refusal = orar.firstUnsatisfied(reg, 3);
    assertThat(refusal).isPresent();
    assertThat(refusal.get()).contains("999999").contains(SLHDSA).contains("covers only 1");
  }

  @Test
  void armabilityPassesWhenEverySchemeHasCoverage() {
    final HybridSignerRegistry reg = registruCuAcoperire(3, 3);
    final PqSchemeSchedule orar =
        PqSchemeSchedule.parse("100:falcon-512,200:falcon-512+slh-dsa-128s");
    assertThat(orar.firstUnsatisfied(reg, 3)).isEmpty();
    // and the same gate's negative control: an impossible threshold must refuse
    assertThat(orar.firstUnsatisfied(reg, 4)).isPresent();
  }

  // ------------------------------------------------- intervale per schema (AIP-22 treapta 2)

  private static final String SLHDSA_CANONIC = "slh-dsa-sha2-128s";

  @Test
  void perSchemeIntervalsParseAndOnlyBiteOnTheirOwnGrid() {
    // Falcon every 32nd block, SLH-DSA only every 128th, grids counted from H0=64
    final PqSchemeSchedule orar =
        PqSchemeSchedule.parse("1000:" + FALCON + "/32+" + SLHDSA_CANONIC + "/128");
    assertThat(orar.hasIntervals()).isTrue();
    // schemesAt ramane setul intreg: cheile si armabilitatea privesc toate schemele
    assertThat(orar.schemesAt(1000)).containsExactlyInAnyOrder(FALCON, SLHDSA_CANONIC);
    // 64 + 32k but not 64 + 128k: Falcon only
    assertThat(orar.schemesRequiredForAnchor(1056, 64)).containsExactly(FALCON); // 1056-64 = 992 = 31*32
    assertThat(orar.schemesRequiredForAnchor(1120, 64)).containsExactly(FALCON); // 1056 = 33*32, not a multiple of 128
    // 64 + 128k: amandoua
    assertThat(orar.schemesRequiredForAnchor(1216, 64)).containsExactlyInAnyOrder(FALCON, SLHDSA_CANONIC); // 1152 = 9*128
    // sub prima treapta (parintele 999 e sub 1000): nimic
    assertThat(orar.schemesRequiredForAnchor(1000, 64)).isEmpty();
    // at the boundary: the step is read at the PARENT (1000), the anchor is 1001... which is not on the 32 grid from 64
    assertThat(orar.schemesRequiredForAnchor(1001, 64)).isEmpty();
  }

  @Test
  void withoutIntervalsEveryNamedSchemeIsRequiredAtEveryAnchorExactlyAsBefore() {
    final PqSchemeSchedule orar = PqSchemeSchedule.parse("100:" + FALCON + "+" + SLHDSA);
    assertThat(orar.hasIntervals()).isFalse();
    for (final long h : new long[] {101, 133, 200, 999_999}) {
      assertThat(orar.schemesRequiredForAnchor(h, 64)).isEqualTo(orar.schemesAt(h - 1));
    }
    // and a scheme WITHOUT an interval next to one WITH: the first at every anchor, the second on its grid
    final PqSchemeSchedule mixt = PqSchemeSchedule.parse("100:" + FALCON + "+" + SLHDSA_CANONIC + "/128");
    assertThat(mixt.schemesRequiredForAnchor(96 + 32, 96)).containsExactly(FALCON);
    assertThat(mixt.schemesRequiredForAnchor(96 + 128, 96)).containsExactlyInAnyOrder(FALCON, SLHDSA_CANONIC);
  }

  @Test
  void intervalsThatCannotLandOnAnchorsRefuseTheWholeSchedule() {
    assertThatThrownBy(() -> PqSchemeSchedule.parse("100:" + FALCON + "/0"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("positive multiple");
    assertThatThrownBy(() -> PqSchemeSchedule.parse("100:" + FALCON + "/48"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("48");
    assertThatThrownBy(() -> PqSchemeSchedule.parse("100:" + FALCON + "/abc"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("not a number");
    assertThatThrownBy(() -> PqSchemeSchedule.parse("100:" + FALCON + "/32+" + FALCON + "/64"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("repeats");
  }

  @Test
  void beforeTheFirstStepMeansLegacyNotSomeDefaultScheme() {
    final PqSchemeSchedule orar = PqSchemeSchedule.parse("500:falcon-512");
    assertThat(orar.schemesAt(0)).isEmpty();
    assertThat(orar.schemesAt(499)).isEmpty();
    assertThat(orar.steps()).hasSize(1);
    assertThat(orar.steps().get(0).schemeIds()).isEqualTo(Set.of(FALCON));
  }
}
