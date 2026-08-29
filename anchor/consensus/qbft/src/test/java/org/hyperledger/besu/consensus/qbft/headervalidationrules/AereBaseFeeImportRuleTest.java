/* AERE D-AMONTE-02, the base-fee import rule's proofs.
 *
 * The key case REPRODUCES divergence 1bis measured on mixed network 91777: an EMPTY parent at
 * the 1 Gwei floor, an EMPTY child claiming floor plus ONE WEI. Nethermind rejected it, Besu
 * swallowed it; with the rule armed, Besu rejects it too. The fee market is the REAL
 * production one (LondonFeeMarket), with the floor armed through the VERY production path:
 * system properties read at fee-market construction, set and cleaned in try/finally (the
 * order-dependent-green lesson). */
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.mainnet.feemarket.BaseFeeMarket;
import org.hyperledger.besu.ethereum.mainnet.feemarket.FeeMarket;

import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

public class AereBaseFeeImportRuleTest {

  private static final long H_ARMING = 10_000L;
  private static final long FLOOR = 1_000_000_000L; // 1 Gwei, chiar valoarea de pe 2800
  private static final long GAZ_LIMITA = 30_000_000L;

  @AfterEach
  public void curata() {
    System.clearProperty("aere.basefee.floor.forkBlock");
    System.clearProperty("aere.basefee.floor.value");
    System.clearProperty(AereBaseFeeImportRule.PROPERTY_FORK_BLOCK);
  }

  /** The REAL fee market, with the AERE floor armed from block 0 through the production path. */
  private BaseFeeMarket feeMarketWithFloor() {
    try {
      System.setProperty("aere.basefee.floor.forkBlock", "0");
      System.setProperty("aere.basefee.floor.value", String.valueOf(FLOOR));
      return FeeMarket.london(0);
    } finally {
      System.clearProperty("aere.basefee.floor.forkBlock");
      System.clearProperty("aere.basefee.floor.value");
    }
  }

  private BlockHeader header(final long numar, final long taxa, final long gazFolosit) {
    return new BlockHeaderTestFixture()
        .number(numar)
        .baseFeePerGas(Wei.of(taxa))
        .gasLimit(GAZ_LIMITA)
        .gasUsed(gazFolosit)
        .buildHeader();
  }

  // ------------------------------------------------------------------- dezarmat = amonte

  @Test
  public void disarmedAcceptsAnyBaseFeeAnywhere() {
    final AereBaseFeeImportRule rule =
        new AereBaseFeeImportRule(AereBaseFeeImportRule.DISARMED, Optional.of(feeMarketWithFloor()));
    // empty block with a bogus fee: today it passes (the very defect), and disarmed it must pass the same
    assertThat(rule.validate(header(H_ARMING, FLOOR + 1, 0), header(H_ARMING - 1, FLOOR, 0)))
        .isTrue();
  }

  @Test
  public void disarmedNeedsNoFeeMarket() {
    // pe un lant pre-London, dezarmat, constructia nu are voie sa cada
    assertThat(new AereBaseFeeImportRule(AereBaseFeeImportRule.DISARMED, Optional.empty()))
        .isNotNull();
  }

  // ------------------------------------------------------------------- armat, sub si peste H

  @Test
  public void belowArmingHeightHistoryIsUntouched() {
    final AereBaseFeeImportRule rule =
        new AereBaseFeeImportRule(H_ARMING, Optional.of(feeMarketWithFloor()));
    // the same header wrong by 1 wei, but BELOW H: history (the floorless days, the
    // lost-threshold window) must pass untouched
    assertThat(rule.validate(header(H_ARMING - 1, FLOOR + 1, 0), header(H_ARMING - 2, FLOOR, 0)))
        .isTrue();
  }

  @Test
  public void armedAcceptsTheFlooredEmptyBlock() {
    final AereBaseFeeImportRule rule =
        new AereBaseFeeImportRule(H_ARMING, Optional.of(feeMarketWithFloor()));
    // empty parent at the floor -> EIP-1559 would decrease, the floor holds the fee at 1 Gwei: the live chain itself
    assertThat(rule.validate(header(H_ARMING, FLOOR, 0), header(H_ARMING - 1, FLOOR, 0))).isTrue();
  }

  @Test
  public void armedRejectsTheOneWeiEmptyBlockDivergence() {
    final AereBaseFeeImportRule rule =
        new AereBaseFeeImportRule(H_ARMING, Optional.of(feeMarketWithFloor()));
    // REPRODUCEREA 1bis: bloc GOL, taxa podea+1. Nethermind o respingea, Besu o inghitea.
    assertThat(rule.validate(header(H_ARMING, FLOOR + 1, 0), header(H_ARMING - 1, FLOOR, 0)))
        .isFalse();
  }

  @Test
  public void armedRejectsABelowFloorEmptyBlock() {
    final AereBaseFeeImportRule rule =
        new AereBaseFeeImportRule(H_ARMING, Optional.of(feeMarketWithFloor()));
    // 875000000 = the very value the unpatched node wrote in the 17 July proof
    assertThat(rule.validate(header(H_ARMING, 875_000_000L, 0), header(H_ARMING - 1, FLOOR, 0)))
        .isFalse();
  }

  // ------------------------------------------------------------------- refuzurile zgomotoase

  @Test
  public void armedWithoutFeeMarketRefusesAtConstruction() {
    assertThatThrownBy(() -> new AereBaseFeeImportRule(H_ARMING, Optional.empty()))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("AERE-BASEFEE-VALIDATE-CONF-02");
  }

  @Test
  public void brokenPropertyRefusesLoudly() {
    try {
      System.setProperty(AereBaseFeeImportRule.PROPERTY_FORK_BLOCK, "10,141,734");
      assertThatThrownBy(AereBaseFeeImportRule::armedFromSystemConfig)
          .isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("AERE-BASEFEE-VALIDATE-CONF-01");
    } finally {
      System.clearProperty(AereBaseFeeImportRule.PROPERTY_FORK_BLOCK);
    }
  }

  @Test
  public void absentPropertyMeansDisarmed() {
    System.clearProperty(AereBaseFeeImportRule.PROPERTY_FORK_BLOCK);
    assertThat(AereBaseFeeImportRule.armedFromSystemConfig())
        .isEqualTo(AereBaseFeeImportRule.DISARMED);
  }
}
