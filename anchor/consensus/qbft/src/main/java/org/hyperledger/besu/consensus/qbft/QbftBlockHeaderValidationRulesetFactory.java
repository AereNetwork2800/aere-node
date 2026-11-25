/*
 * Copyright ConsenSys AG.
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
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0003-aere-pq-anchor.patch.
 */
package org.hyperledger.besu.consensus.qbft;

import static org.hyperledger.besu.ethereum.mainnet.AbstractGasLimitSpecification.DEFAULT_MAX_GAS_LIMIT;
import static org.hyperledger.besu.ethereum.mainnet.AbstractGasLimitSpecification.DEFAULT_MIN_GAS_LIMIT;

import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.headervalidationrules.BftBaseFeeFitsLongValidationRule;
import org.hyperledger.besu.consensus.common.bft.headervalidationrules.BftCoinbaseValidationRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.AereBaseFeeImportRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.FalconSealValidationRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorDigestAttachedRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorDigestRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorSealsRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqCheckpointRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqHeaderSealRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqEmergencyShoutRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqRegistryBindingRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.QbftValidatorsValidationRule;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.BlockHeaderValidator;
import org.hyperledger.besu.ethereum.mainnet.feemarket.BaseFeeMarket;
import org.hyperledger.besu.ethereum.mainnet.headervalidationrules.AncestryValidationRule;
import org.hyperledger.besu.ethereum.mainnet.headervalidationrules.ConstantFieldValidationRule;
import org.hyperledger.besu.ethereum.mainnet.headervalidationrules.GasLimitRangeAndDeltaValidationRule;
import org.hyperledger.besu.ethereum.mainnet.headervalidationrules.GasUsageValidationRule;
import org.hyperledger.besu.ethereum.mainnet.headervalidationrules.TimestampBoundedByFutureParameter;
import org.hyperledger.besu.ethereum.mainnet.headervalidationrules.TimestampMoreRecentThanParent;

import java.time.Duration;
import java.util.Optional;

import org.apache.tuweni.units.bigints.UInt256;

/** The Qbft block header validation ruleset factory. */
public class QbftBlockHeaderValidationRulesetFactory {
  /** Default constructor */
  private QbftBlockHeaderValidationRulesetFactory() {}

  /**
   * Produces a BlockHeaderValidator configured for assessing bft block headers which are to form
   * part of the BlockChain (i.e. not proposed blocks, which do not contain commit seals)
   *
   * @param minimumTimeBetweenBlocks the minimum amount of time that must elapse between blocks.
   * @param useValidatorContract whether validator selection is using a validator contract
   * @param baseFeeMarket an {@link Optional} wrapping {@link BaseFeeMarket} class if appropriate.
   * @return BlockHeaderValidator configured for assessing bft block headers
   */
  public static BlockHeaderValidator.Builder blockHeaderValidator(
      final Duration minimumTimeBetweenBlocks,
      final boolean useValidatorContract,
      final Optional<BaseFeeMarket> baseFeeMarket) {
    return blockHeaderValidator(
        minimumTimeBetweenBlocks,
        useValidatorContract,
        baseFeeMarket,
        PqAnchorConfig.fromSystemConfiguration());
  }

  /**
   * Produces a BlockHeaderValidator configured for assessing bft block headers, with an explicit V2
   * certificate-anchor configuration.
   *
   * <p>AERE ANCORA-V2 (2026-08-01). Two rules are added and one is retired, all indexed on the BLOCK
   * NUMBER:
   *
   * <ul>
   *   <li>{@link PqAnchorDigestRule} (R1), DETACHED and part of LIGHT validation: recomputes the
   *       anchor digest D from the header's own parent hash, its own height minus one, the chain id
   *       and the certificate the header itself carries, and requires it to equal vanityData. One
   *       keccak, no state. This is what makes a stripped or swapped certificate detectable, and
   *       detectable on a node that is fast-syncing headers.
   *   <li>{@link PqAnchorSealsRule} (R2), ATTACHED and full validation only: threshold, strictly
   *       increasing indices, eligibility in the PARENT's validator set, and k Falcon verifications
   *       over M(parent).
   *   <li>{@link FalconSealValidationRule} retires at the same height. It is replaced, not promoted:
   *       it is excluded from light validation, it returns true on every path including its
   *       exception path, and it reads historical world state over a window that does not exist on a
   *       syncing node.
   * </ul>
   *
   * <p>Below the activation height H the two new rules return true as their FIRST statement, before
   * any decode, and the legacy rule behaves exactly as before. A binary built from this code is
   * therefore bit-for-bit equivalent to today's on the whole existing chain, which is the condition
   * for warming it on a live node.
   *
   * <p>The rule COUNT goes from 11 to 16 (A8 adds the registry-binding rule, was 13; SINCRONIZARE
   * adds the attached copy of the digest rule, was 14; OPTIUNI-URGENTA adds the emergency
   * announcement rule, which can never reject, was 15) (14 unconditional plus the conditional timestamp rule). The
   * design note said 12 because it assumed the legacy Falcon rule would be deleted; retiring it by
   * height instead is what keeps behaviour below H identical, so it stays in the list.
   *
   * @param minimumTimeBetweenBlocks the minimum amount of time that must elapse between blocks.
   * @param useValidatorContract whether validator selection is using a validator contract
   * @param baseFeeMarket an {@link Optional} wrapping {@link BaseFeeMarket} class if appropriate.
   * @param pqAnchorConfig the height-indexed V2 certificate-anchor configuration
   * @return BlockHeaderValidator configured for assessing bft block headers
   */
  public static BlockHeaderValidator.Builder blockHeaderValidator(
      final Duration minimumTimeBetweenBlocks,
      final boolean useValidatorContract,
      final Optional<BaseFeeMarket> baseFeeMarket,
      final PqAnchorConfig pqAnchorConfig) {
    // AERE FIX-OPRIRE-CONSENS (b): force EAGER initialisation of FalconSealSupport here, while the
    // protocol schedule is being built at node startup and before the network is up. The class runs
    // its fail-closed configuration guards in its constructor; leaving it lazily initialised meant a
    // node with an unsafe Falcon activation config started normally and only discovered the problem
    // the first time a QBFT round touched the singleton, i.e. ON the consensus path. Touching it
    // here moves every refusal back to config time, which is the only safe place for it.
    FalconSealSupport.instance();

    BlockHeaderValidator.Builder ruleBuilder =
        new BlockHeaderValidator.Builder()
            // AERE OPTIUNI-URGENTA (2026-08-02): FIRST, and it can never reject. Its whole job is
            // to make an emergency override impossible to run on without noticing, by writing one
            // complete ERROR line at every height for as long as one is in force. First in the list
            // because a rule that always returns true cannot change the verdict of a conjunction,
            // and because the moment an operator most needs to know a control was overridden is
            // when a LATER rule is rejecting headers.
            .addRule(new PqEmergencyShoutRule(pqAnchorConfig))
            .addRule(new AncestryValidationRule())
            .addRule(new GasUsageValidationRule())
            .addRule(
                new GasLimitRangeAndDeltaValidationRule(
                    DEFAULT_MIN_GAS_LIMIT, DEFAULT_MAX_GAS_LIMIT, baseFeeMarket))
            // AERE D-620 6pcq (2026-11-12, GHSA-6pcq-hcgg-5q76): a header base fee above 2^63-1 is
            // refused at every height. AereBaseFeeImportRule below is height-gated and DISARMED on
            // the fleet, so without this no rule of this ruleset bounds the base fee; client 2
            // already refuses such a header (it recomputes the fee from the parent).
            .addRule(new BftBaseFeeFitsLongValidationRule())
            .addRule(new TimestampBoundedByFutureParameter(1))
            // AERE D-AMONTE-02: the base-fee rule every non-BFT factory in this jar wires and the
            // QBFT one upstream forgot. Height-gated (disarmed = today's behaviour, byte for byte):
            // the chain's HISTORY contains blocks this validation would reject (the two floor-less
            // days, the lost-threshold window where the fee was not a function of the parent), so
            // it must never look below its arming height. Delegates to THIS node's fee market, so
            // the AERE 1 Gwei floor is validated too - the check that closes the empty-block
            // one-wei divergence measured on the mixed network (STARE-PRODUCATOR 1bis).
            .addRule(
                new AereBaseFeeImportRule(
                    AereBaseFeeImportRule.armedFromSystemConfig(), baseFeeMarket))
            .addRule(
                new ConstantFieldValidationRule<>(
                    "MixHash", BlockHeader::getMixHash, BftHelpers.EXPECTED_MIX_HASH))
            .addRule(
                new ConstantFieldValidationRule<>(
                    "Difficulty", BlockHeader::getDifficulty, UInt256.ONE))
            .addRule(new QbftValidatorsValidationRule(useValidatorContract))
            .addRule(new BftCoinbaseValidationRule())
            // AERE AIP-22 stage 5: upstream's committed seals rule below H_hdr, unchanged; from H_hdr the proposer's
            // post-quantum seal (element 6) and an EMPTY committed-seal element (PqHeaderSealRule)
            .addRule(PqHeaderSealRule.forFleet(pqAnchorConfig.chainId()))
            // AERE ANCORA-V2: the legacy log-only Falcon rule now stands down at H. With an
            // unconfigured anchor this is Long.MAX_VALUE, i.e. it never stands down and behaviour is
            // unchanged.
            .addRule(
                new FalconSealValidationRule(pqAnchorConfig.legacyFalconRuleRetirementBlock()))
            // AERE ANCORA-V2 R1: cheap, detached, IN LIGHT VALIDATION. Ordered before R2 so the one
            // keccak that binds the certificate to the block hash runs before k Falcon
            // verifications are spent on it.
            .addRule(new PqAnchorDigestRule(pqAnchorConfig))
            // AERE SINCRONIZARE R1A (2026-08-02): the SAME digest verdict, on the ATTACHED side.
            // Measured cause it repairs: SKIP_DETACHED, the mode FullImportBlockStep passes to
            // importBlock for every block acquired by sync, keeps exactly the rules that are NOT
            // detached, so R1 does not run at import; and DETACHED_ONLY, the mode under which R1
            // does run, is only applied by DownloadHeaderSequenceTask, i.e. only on ranges with a
            // closed end. The open-ended range at the tip of a recovery, 199 blocks by default, was
            // therefore checked by neither. Ordered immediately before R2 so the one keccak still
            // runs before k Falcon verifications are spent. Delegates to R1, so there is one
            // definition of the digest and the two paths cannot drift.
            .addRule(new PqAnchorDigestAttachedRule(pqAnchorConfig))
            // AERE ANCORA-V2 R2: attached, full validation only.
            .addRule(new PqAnchorSealsRule(pqAnchorConfig))
            // AERE A8 per-block half: the registry this node runs must be the registry
            // config.pqRegistryHash requires AT THIS HEIGHT. The startup guard answers
            // that once, against the head that existed at startup; a rotation entry in
            // the schedule can pass underneath a running node and never be noticed.
            // Inert when no schedule is configured, which is chain 2800 today.
            .addRule(new PqRegistryBindingRule())
            // AERE AIP-22 stage 4: the checkpoint (aere.pq.checkpoint=<height>:<hash>); a header at a
            // checkpoint height with another hash is refused. Attached, so it runs at import. Inert
            // when unset, which is every chain today; a malformed value refuses at load.
            .addRule(PqCheckpointRule.fromSystemConfiguration());

    // Currently the minimum acceptable time between blocks is 1 second. The timestamp of an
    // Ethereum header is stored as seconds since Unix epoch so blocks being produced more
    // frequently than once a second cannot pass this validator. For non-production scenarios
    // (e.g. for testing block production much more frequently than once a second) Besu has
    // an experimental 'xblockperiodmilliseconds' option for BFT chains. If this is enabled
    // we cannot apply the TimestampMoreRecentThanParent validation rule so we do not add it
    if (minimumTimeBetweenBlocks.compareTo(Duration.ofSeconds(1)) >= 0) {
      ruleBuilder.addRule(new TimestampMoreRecentThanParent(minimumTimeBetweenBlocks.toSeconds()));
    }
    return ruleBuilder;
  }
}
