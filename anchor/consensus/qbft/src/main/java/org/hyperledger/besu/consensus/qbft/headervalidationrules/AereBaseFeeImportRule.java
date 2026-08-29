/*
 * AERE D-AMONTE-02 (found 2026-07-17, built 2026-08-25): base-fee enforcement at QBFT block
 * IMPORT, armed by height.
 *
 * WHY IT EXISTS. The upstream QBFT factory does not contain
 * BaseFeeMarketBlockHeaderGasPriceValidationRule, which the clique, merge and mainnet
 * factories in the SAME jar all name. Besu catches a wrong fee only indirectly, by
 * re-executing the body (a different state root); an EMPTY block has no body for that defence
 * to bite into, and 98.3% of chain 2800's blocks are empty. Measured on mixed network 91777
 * (STARE-PRODUCATOR-2026-08-02.md, 1bis): a single validator proposing an empty header with
 * the fee wrong by ONE WEI permanently detaches client 2 (which validates correctly, as a
 * pure function of the parent), while the Besu quorum makes it canonical and nothing shouts.
 * Our own 1 Gwei floor is itself unenforced at import for empty blocks.
 *
 * WHY BY HEIGHT, AND NEVER OVER HISTORY. Chain 2800's history CONTAINS blocks that fail this
 * validation: for two days (2026-08-09..11) the fleet ran with the floor fork LOST and wrote
 * fees below the floor; and inside the lost-threshold window (around 12,978,617) the fee is
 * NOT a function of the parent but of the validator that won the round. A rule not armed by
 * height would reject those blocks on every resync and break the chain. That is why below
 * the arming height the rule returns true as its FIRST statement, before any computation.
 *
 * WHY IT DELEGATES TO THE FEE MARKET INSTEAD OF RECOMPUTING. LondonFeeMarket in this tree
 * applies the AERE floor in computeBaseFee on ALL paths, so the upstream rule, fed with the
 * node's fee market, validates exactly the FLOORED fee producers write. One source of truth,
 * not two: if the floor ever changes, validation follows it by itself.
 *
 * CONFIG. -Daere.basefee.validate.forkBlock=<H> (env AERE_BASEFEE_VALIDATE_FORKBLOCK).
 * Absent = DISARMED (today's behaviour, byte for byte). A broken value = loud refusal
 * AERE-BASEFEE-VALIDATE-CONF-01 at factory construction, i.e. at node startup, never a
 * silent disarm. There is no consensus binding on the value: the fleet coordinates on it
 * exactly as on the anchor heights. REGISTRY ORDER: first walk the history on the archive
 * node (~1.77M unmeasured blocks), only then choose H; activation is the founder's.
 */
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.DetachedBlockHeaderValidationRule;
import org.hyperledger.besu.ethereum.mainnet.feemarket.BaseFeeMarket;
import org.hyperledger.besu.ethereum.mainnet.headervalidationrules.BaseFeeMarketBlockHeaderGasPriceValidationRule;

import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Height-gated base-fee validation at QBFT import: the missing rule, armed only above H. */
public class AereBaseFeeImportRule implements DetachedBlockHeaderValidationRule {

  private static final Logger LOG = LoggerFactory.getLogger(AereBaseFeeImportRule.class);

  /** The disarmed height: no block ever reaches it, upstream behaviour everywhere. */
  public static final long DISARMED = Long.MAX_VALUE;

  /** System property naming the first height at which the rule bites. Absent = disarmed. */
  public static final String PROPERTY_FORK_BLOCK = "aere.basefee.validate.forkBlock";

  /** Environment fallback for {@link #PROPERTY_FORK_BLOCK}. */
  public static final String ENV_FORK_BLOCK = "AERE_BASEFEE_VALIDATE_FORKBLOCK";

  private final long armedFromBlock;
  private final BaseFeeMarketBlockHeaderGasPriceValidationRule delegate;

  /**
   * @param armedFromBlock first height (inclusive) at which the rule bites; {@link #DISARMED}
   *     for today's behaviour
   * @param baseFeeMarket the fee market THIS NODE runs (carries the AERE floor fork), empty on
   *     a pre-London chain
   * @throws IllegalStateException AERE-BASEFEE-VALIDATE-CONF-02 when armed without a fee market:
   *     an armed rule with nothing to compute against must refuse at startup, not skip silently
   */
  public AereBaseFeeImportRule(
      final long armedFromBlock, final Optional<BaseFeeMarket> baseFeeMarket) {
    this.armedFromBlock = armedFromBlock;
    if (armedFromBlock != DISARMED && baseFeeMarket.isEmpty()) {
      throw new IllegalStateException(
          "AERE-BASEFEE-VALIDATE-CONF-02: " + PROPERTY_FORK_BLOCK + " is armed at "
              + armedFromBlock + " but this chain has no base-fee market to validate against."
              + " An armed rule must refuse at startup, never skip silently.");
    }
    this.delegate =
        baseFeeMarket.map(BaseFeeMarketBlockHeaderGasPriceValidationRule::new).orElse(null);
  }

  /**
   * The arming height the production factory wires in, read from system configuration.
   *
   * @return the height, or {@link #DISARMED} when the property is not set anywhere
   * @throws IllegalStateException AERE-BASEFEE-VALIDATE-CONF-01 on a present but unparseable
   *     value; the factory runs at node startup, so the refusal lands at config time
   */
  public static long armedFromSystemConfig() {
    String raw = System.getProperty(PROPERTY_FORK_BLOCK);
    if (raw == null) {
      raw = System.getenv(ENV_FORK_BLOCK);
    }
    if (raw == null) {
      return DISARMED;
    }
    try {
      final long h = Long.parseLong(raw.trim());
      if (h < 0) {
        throw new NumberFormatException("negative");
      }
      return h;
    } catch (final NumberFormatException e) {
      throw new IllegalStateException(
          "AERE-BASEFEE-VALIDATE-CONF-01: " + PROPERTY_FORK_BLOCK
              + " is set but not a non-negative block height: '" + raw
              + "'. A mistyped value must refuse, never silently disarm.");
    }
  }

  @Override
  public boolean validate(final BlockHeader header, final BlockHeader parent) {
    // History stays untouched: below H this rule does not exist, first statement, no compute.
    if (header.getNumber() < armedFromBlock) {
      return true;
    }
    final boolean ok = delegate.validate(header, parent);
    if (!ok) {
      LOG.info(
          "AERE BASEFEE-VALIDATE: header {} carries a base fee the fee market of this node"
              + " (floor included) does not reproduce from its parent - rejected at import",
          header.getNumber());
    }
    return ok;
  }

  @Override
  public boolean includeInLightValidation() {
    // Same stance as the anchor digest rule: cheap, stateless, and exactly the check a
    // header-syncing node can and should make.
    return true;
  }
}
