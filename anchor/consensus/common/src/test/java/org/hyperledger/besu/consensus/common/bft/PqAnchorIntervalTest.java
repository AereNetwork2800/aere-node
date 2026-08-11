/*
 * AERE, 2026-08-07. The anchor interval: a certificate on every Nth block instead of every block.
 *
 * WHY THIS EXISTS. At ~523 ms per block we produce 165,248 blocks per day, 23 times more than
 * Ethereum. A certificate in EVERY block multiplies the header by almost five even with the cap at
 * K=3, and on a chain with empty blocks the headers are close to everything that gets written to
 * disk. So that multiplier is the multiplier of database growth, and the design does not fit on a
 * reasonably provisioned node. The interval divides it by N.
 *
 * WHY IT IS SAFE, and this is the argument that has to hold, not the saving. Block hashes chain:
 * block N+1 commits to the hash of N. So an anchor at height A, whose vanityData binds a Falcon
 * certificate over A-1, protects EVERYTHING below A: rewriting any block below A changes the hash
 * of A's parent, which requires A to be reproduced, which requires a Falcon quorum the adversary
 * does not have. The only thing that stays rewritable is the TAIL since the last anchor. The
 * property is therefore
 *
 *     fork depth <= interval
 *
 * and it is a dial, not an accident. At 100 it means ~52 seconds of tail instead of ~0.5 seconds,
 * and it costs one hundredth as much. Algorand ships the same shape at 1 in 256.
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;
import java.util.OptionalInt;
import org.junit.jupiter.api.Test;

class PqAnchorIntervalTest {

  private static final long H = 1000L;

  private static PqAnchorConfig armed() {
    return new PqAnchorConfig(2800L, H, Map.of(H, 3), OptionalInt.empty(), false);
  }

  // ---------------------------------------------------------------------------------------------
  // 1. THE COMPATIBILITY BOUNDARY. Unset means every block, that is the design as it stood until
  //    today. If this ever breaks, a node built from the new code no longer agrees with an old one.
  // ---------------------------------------------------------------------------------------------
  @Test
  void withNoIntervalEveryHeightIsAnAnchorHeight() {
    final PqAnchorConfig cfg = armed();
    assertThat(cfg.anchorInterval()).isEmpty();
    for (final long n : new long[] {H, H + 1, H + 2, H + 99, H + 100, H + 12345}) {
      assertThat(cfg.isAnchorHeight(n)).as("height %d", n).isTrue();
      assertThat(cfg.anchorAppliesAt(n)).as("height %d", n).isTrue();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // 2. An interval of 1 is the same thing written out explicitly, and must behave identically.
  // ---------------------------------------------------------------------------------------------
  @Test
  void anIntervalOfOneIsTheSameAsNoInterval() {
    final PqAnchorConfig cfg = armed().withAnchorInterval(OptionalInt.of(1));
    for (final long n : new long[] {H, H + 1, H + 7, H + 1000}) {
      assertThat(cfg.isAnchorHeight(n)).as("height %d", n).isTrue();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // 3. THE HEART. Counting starts at H, not at zero. H is the only height the fleet coordinates on,
  //    and a scheme whose first anchor falls somewhere else is a scheme nobody checks by hand on
  //    activation day.
  // ---------------------------------------------------------------------------------------------
  @Test
  void anchorHeightsAreCountedFromHAndHItselfIsAlwaysOne() {
    final PqAnchorConfig cfg = armed().withAnchorInterval(OptionalInt.of(100));

    assertThat(cfg.isAnchorHeight(H)).as("H itself").isTrue();
    assertThat(cfg.isAnchorHeight(H + 100)).isTrue();
    assertThat(cfg.isAnchorHeight(H + 200)).isTrue();
    assertThat(cfg.isAnchorHeight(H + 100000)).isTrue();

    for (final long off : new long[] {1, 2, 50, 99, 101, 199}) {
      assertThat(cfg.isAnchorHeight(H + off)).as("H+%d is not an anchor", off).isFalse();
      assertThat(cfg.anchorAppliesAt(H + off)).as("H+%d is not judged", off).isFalse();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // 4. Below H there is no anchor, however neatly the arithmetic falls. Without this, a height
  //    below H that happens to be a multiple would be judged, and a new binary would no longer
  //    behave like an old one on the history from before activation.
  // ---------------------------------------------------------------------------------------------
  @Test
  void belowHNothingIsAnAnchorHeightHoweverTheArithmeticFalls() {
    final PqAnchorConfig cfg = armed().withAnchorInterval(OptionalInt.of(100));
    for (final long n : new long[] {0L, 1L, H - 200, H - 100, H - 1}) {
      assertThat(cfg.isAnchorHeight(n)).as("height %d", n).isFalse();
      assertThat(cfg.anchorAppliesAt(n)).as("height %d", n).isFalse();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // 5. NEGATIVE CONTROL. Zero and negative are refused. An interval of 0 would give a division by
  //    zero, and a negative one would make the modulo arithmetic answer nonsense.
  // ---------------------------------------------------------------------------------------------
  @Test
  void zeroAndNegativeIntervalsAreRefused() {
    for (final int bad : new int[] {0, -1, -100}) {
      assertThatThrownBy(() -> armed().withAnchorInterval(OptionalInt.of(bad)))
          .as("interval %d", bad)
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining(PqAnchorConfig.PROPERTY_ANCHOR_INTERVAL)
          .hasMessageContaining("at least 1");
    }
  }

  // ---------------------------------------------------------------------------------------------
  // 6. anchorAppliesAt is the AND of the two conditions, and the emergency disarm beats all of it.
  //    A disarm that let the anchor judge at the interval heights would not be a disarm.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theEmergencyDisarmBeatsTheIntervalEverywhere() {
    final PqAnchorConfig dezarmat =
        new PqAnchorConfig(2800L, H, Map.of(H, 3), OptionalInt.empty(), true)
            .withAnchorInterval(OptionalInt.of(100));
    assertThat(dezarmat.isAnchorHeight(H)).isTrue(); // the arithmetic says yes
    assertThat(dezarmat.activeAt(H)).isFalse(); // but the scheme is switched off
    assertThat(dezarmat.anchorAppliesAt(H)).isFalse(); // so nothing is judged
    assertThat(dezarmat.anchorAppliesAt(H + 100)).isFalse();
  }

  // ---------------------------------------------------------------------------------------------
  // 7. A node with no anchor at all has no anchor heights either. Without this, a configuration
  //    with no H but with an interval would answer "yes" to anything and would judge headers on a
  //    chain that was never activated.
  // ---------------------------------------------------------------------------------------------
  @Test
  void aNodeWithNoAnchorAtAllHasNoAnchorHeights() {
    final PqAnchorConfig niciodata = PqAnchorConfig.never(2800L).withAnchorInterval(OptionalInt.of(100));
    for (final long n : new long[] {0L, 1L, H, H + 100, Long.MAX_VALUE - 1}) {
      assertThat(niciodata.isAnchorHeight(n)).as("height %d", n).isFalse();
      assertThat(niciodata.anchorAppliesAt(n)).as("height %d", n).isFalse();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // 8. THE TWO COST CONTROLS DO NOT LOSE EACH OTHER. This is the mistake I made a point of
  //    catching: a copy method that forgets a field is how the cap or the interval would silently
  //    disappear when the other one is set, and nobody would notice until the disk bill.
  // ---------------------------------------------------------------------------------------------
  @Test
  void theTwoCostControlsDoNotLoseEachOther() {
    final PqAnchorConfig amandoua =
        armed().withMaxSealsCarried(OptionalInt.of(3)).withAnchorInterval(OptionalInt.of(100));
    assertThat(amandoua.maxSealsCarried()).hasValue(3);
    assertThat(amandoua.anchorInterval()).hasValue(100);

    // and in the reverse order
    final PqAnchorConfig invers =
        armed().withAnchorInterval(OptionalInt.of(100)).withMaxSealsCarried(OptionalInt.of(3));
    assertThat(invers.maxSealsCarried()).hasValue(3);
    assertThat(invers.anchorInterval()).hasValue(100);

    // and the rest of the configuration survives both of them
    assertThat(invers.chainId()).isEqualTo(2800L);
    assertThat(invers.anchorBlock()).isEqualTo(H);
    assertThat(invers.minSealsAt(H)).isEqualTo(3);
  }

  // ---------------------------------------------------------------------------------------------
  // 9. THE PROPERTY, written as a proof and not merely as a sentence in a comment: between two
  //    consecutive anchors there are exactly <interval> heights, of which exactly one is judged.
  //    That IS the maximum fork depth, and we count it instead of asserting it.
  // ---------------------------------------------------------------------------------------------
  @Test
  void betweenTwoAnchorsExactlyOneHeightIsJudged() {
    final int interval = 100;
    final PqAnchorConfig cfg = armed().withAnchorInterval(OptionalInt.of(interval));
    int judecate = 0;
    for (long n = H; n < H + interval; n++) {
      if (cfg.anchorAppliesAt(n)) {
        judecate++;
      }
    }
    assertThat(judecate)
        .as("exactly one height judged every %d, so the rewritable tail is %d blocks",
            interval, interval)
        .isEqualTo(1);
  }
}
