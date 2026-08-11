/*
 * AERE, 2026-08-08. The interval and the cap on the path BEFORE the anchor is activated.
 *
 * WHY THIS EXISTS, and the cost that demanded it. On 8 August Falcon seal attachment was switched
 * on across all seven validators of chain 2800. The header went from 525 to 3844 bytes, that is
 * FIVE seals on EVERY block: more than seven times the previous header, every ~523 ms. On a chain
 * with no transactions the headers are close to everything that gets written to disk, so that
 * multiplier is exactly the multiplier of database growth, and it exceeds any reasonable
 * provisioning.
 *
 * AND NOW THE PART THAT IS THE ACTUAL FINDING. The anchor producer already had both an interval and
 * a cap, built and proven on 7 August. But the assembler that runs when the anchor is NOT armed had
 * neither, and that is precisely the assembler that runs up to the activation height. The cost
 * control existed and was out of reach exactly in the window where it was needed. `anchorInterval`
 * on its own does not help: without `aere.pq.anchorBlock` it is completely inert, so there is no
 * middle road.
 *
 * WHY IT IS SAFE, and this is the argument that has to hold, not the disk saving. The preimage of a
 * Falcon seal contains `parentHash`, which covers the parent header, which covers the grandparent,
 * and so on down to genesis. So ONE seal over block H transitively covers ALL the history below H.
 * You do not need a signature on every block in order to defend every block. What you give up with
 * interval N is exactly and only this: an adversary holding every ECDSA key and no Falcon key can
 * rewrite up to N blocks back from the last anchor, instead of 1. The property is
 *
 *     fork depth <= interval
 *
 * and it is a dial, not an accident. Algorand ships the same shape at 1 in 256 or rarer.
 *
 * Same property as in `PqAnchorIntervalTest`, a different code path. Two paths need two proofs:
 * precisely because we had a proof on one of them only, we paid the full cost on the other.
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.OptionalInt;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class FalconAttachIntervalTest {

  private static final long ATTACH = 12_900_000L;
  private static final String P_INTERVAL = "aere.falcon.attachInterval";
  private static final String P_CAP = "aere.falcon.attachMaxSeals";

  @AfterEach
  void curata() {
    System.clearProperty(P_INTERVAL);
    System.clearProperty(P_CAP);
  }

  // ---------------------------------------------------------------------------------------------
  // 1. THE COMPATIBILITY BOUNDARY. Unset means EVERY block, that is exactly today's behaviour. A
  //    cap or an interval shipped as a default would be a behaviour change on the live chain
  //    smuggled in through a version bump, and such a change is asked for, not shipped.
  // ---------------------------------------------------------------------------------------------
  @Test
  void withNoIntervalEveryHeightCarriesACertificate() {
    for (final long n : new long[] {ATTACH, ATTACH + 1, ATTACH + 2, ATTACH + 99, ATTACH + 100_000}) {
      assertThat(FalconSealSupport.isAttachHeight(n, ATTACH, OptionalInt.empty()))
          .as("height %d", n)
          .isTrue();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // 2. Below the attach height nothing is written, with or without an interval.
  // ---------------------------------------------------------------------------------------------
  @Test
  void belowTheAttachHeightNothingIsWritten() {
    for (final OptionalInt every :
        new OptionalInt[] {OptionalInt.empty(), OptionalInt.of(1), OptionalInt.of(100)}) {
      assertThat(FalconSealSupport.isAttachHeight(ATTACH - 1, ATTACH, every)).isFalse();
      assertThat(FalconSealSupport.isAttachHeight(0, ATTACH, every)).isFalse();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // 3. An interval of 1 is the same thing written out explicitly, and must behave like "unset".
  // ---------------------------------------------------------------------------------------------
  @Test
  void anIntervalOfOneIsTheSameAsNoInterval() {
    for (final long n : new long[] {ATTACH, ATTACH + 1, ATTACH + 7, ATTACH + 1000}) {
      assertThat(FalconSealSupport.isAttachHeight(n, ATTACH, OptionalInt.of(1)))
          .as("height %d", n)
          .isEqualTo(FalconSealSupport.isAttachHeight(n, ATTACH, OptionalInt.empty()));
    }
  }

  // ---------------------------------------------------------------------------------------------
  // 4. THE NEGATIVE CONTROL OF THE PROOF. At interval 100 exactly one height in a hundred carries a
  //    certificate. We count, we do not sample: a proof that checked three heights I picked myself
  //    would pass even if the arithmetic were wrong between them.
  // ---------------------------------------------------------------------------------------------
  @Test
  void anIntervalOfOneHundredCarriesExactlyOneHeightInOneHundred() {
    int cu = 0;
    for (long n = ATTACH; n < ATTACH + 10_000; n++) {
      if (FalconSealSupport.isAttachHeight(n, ATTACH, OptionalInt.of(100))) {
        cu++;
        assertThat((n - ATTACH) % 100).as("height %d is not a multiple", n).isZero();
      }
    }
    assertThat(cu).isEqualTo(100);

    // and the same span of heights WITH NO interval, so the difference we are buying is visible
    int fara = 0;
    for (long n = ATTACH; n < ATTACH + 10_000; n++) {
      if (FalconSealSupport.isAttachHeight(n, ATTACH, OptionalInt.empty())) {
        fara++;
      }
    }
    assertThat(fara).isEqualTo(10_000);
  }

  // ---------------------------------------------------------------------------------------------
  // 5. The first attach height always carries a certificate, whatever the interval. If it were
  //    skipped, the arming evidence a restarted node looks for could be missing at the start.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theAttachHeightItselfAlwaysCarriesACertificate() {
    for (final int every : new int[] {1, 2, 32, 100, 128}) {
      assertThat(FalconSealSupport.isAttachHeight(ATTACH, ATTACH, OptionalInt.of(every)))
          .as("interval %d", every)
          .isTrue();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // 6. THE UPPER LIMIT ON THE INTERVAL IS NOT A MATTER OF TASTE. It is the 128 block window in
  //    which a restarted validator looks for its evidence that the fleet is already armed. With a
  //    wider interval that window can contain no sealed header at all, and the node then refuses to
  //    start days later, on some other restart, on the host whose disk has just failed. The only
  //    place where the operator can still see that connection is right here, at configuration time.
  // ---------------------------------------------------------------------------------------------
  @Test
  void anIntervalWiderThanTheRestartEvidenceWindowIsRefused() {
    System.setProperty(P_INTERVAL, "129");
    assertThatThrownBy(() -> FalconSealSupport.instance().attachInterval())
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-UNSAFE-09")
        .hasMessageContaining("128");

    // positive control on the SAME path: exactly 128 has to pass, otherwise the message above could
    // be coming from anything else and the proof would not be measuring the boundary
    System.setProperty(P_INTERVAL, "128");
    assertThat(FalconSealSupport.instance().attachInterval()).hasValue(128);
  }

  @Test
  void anIntervalBelowOneIsRefused() {
    System.setProperty(P_INTERVAL, "0");
    assertThatThrownBy(() -> FalconSealSupport.instance().attachInterval())
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-UNSAFE-09");
  }

  // ---------------------------------------------------------------------------------------------
  // 7. A malformed interval STOPS startup. It does not fall back silently to "every block": that
  //    would leave the operator sure a disk control is in force while the disk fills at the old
  //    rate. It is exactly the shape of failure that has cost us the most, a green earned by not
  //    asking.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aMalformedIntervalRefusesToStartRatherThanSilentlyReverting() {
    System.setProperty(P_INTERVAL, "one hundred");
    assertThatThrownBy(() -> FalconSealSupport.instance().attachInterval())
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-SYNTAX-09");
  }

  @Test
  void anUnsetIntervalMeansEveryBlock() {
    assertThat(System.getProperty(P_INTERVAL)).isNull();
    assertThat(FalconSealSupport.instance().attachInterval()).isEmpty();
  }

  // ---------------------------------------------------------------------------------------------
  // 8. THE SEAL CAP. Unset means no cap. Zero is refused, because a certificate of zero seals is
  //    not a cheaper one, it is an absent one, and the road for that is to not attach at all.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theSealCapDefaultsToNoCapAndRefusesZero() {
    assertThat(FalconSealSupport.instance().attachMaxSeals()).isEmpty();

    System.setProperty(P_CAP, "3");
    assertThat(FalconSealSupport.instance().attachMaxSeals()).hasValue(3);

    System.setProperty(P_CAP, "0");
    assertThatThrownBy(() -> FalconSealSupport.instance().attachMaxSeals())
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-UNSAFE-10");

    System.setProperty(P_CAP, "three");
    assertThatThrownBy(() -> FalconSealSupport.instance().attachMaxSeals())
        .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
        .hasMessageContaining("AERE-PQC-CFG-SYNTAX-10");
  }

  // ---------------------------------------------------------------------------------------------
  // 9. THE COST, computed from the very arithmetic above and from the measurement on the live
  //    chain. This proof exists so that it breaks if someone changes the arithmetic and believes
  //    they only changed a detail. The figures: 525 bytes for the base header, ~662 per seal
  //    measured in extraData, 60,300,000 blocks per year.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theMeasuredCostOfEachSettingIsWhatWeToldTheFounder() {
    final long blocuriPeAn = 60_300_000L;
    final long octetiPeSigiliu = 662L;

    assertThat(gbPeAn(5, 1, octetiPeSigiliu, blocuriPeAn)).isBetween(180L, 210L); // today
    assertThat(gbPeAn(3, 1, octetiPeSigiliu, blocuriPeAn)).isBetween(105L, 125L); // cap only
    assertThat(gbPeAn(3, 32, octetiPeSigiliu, blocuriPeAn)).isBetween(3L, 5L); // cap + 32
    assertThat(gbPeAn(3, 100, octetiPeSigiliu, blocuriPeAn)).isBetween(1L, 2L); // cap + 100

    // and the boundary that matters for any provisioning decision: starting from a fixed space
    // budget, how many days each setting lasts. The budget below is a parameter of the proof, kept
    // deliberately small so that the order of magnitude between the settings is visible.
    assertThat(zile(12L, gbPeAn(5, 1, octetiPeSigiliu, blocuriPeAn))).isLessThan(30L);
    assertThat(zile(12L, gbPeAn(3, 32, octetiPeSigiliu, blocuriPeAn))).isGreaterThan(700L);
  }

  private static long gbPeAn(
      final int sigilii, final int interval, final long octetiPeSigiliu, final long blocuriPeAn) {
    return (long) sigilii * octetiPeSigiliu * blocuriPeAn / interval / (1024L * 1024L * 1024L);
  }

  private static long zile(final long gbLiberi, final long gbPeAn) {
    return gbPeAn == 0 ? Long.MAX_VALUE : gbLiberi * 365L / gbPeAn;
  }
}
