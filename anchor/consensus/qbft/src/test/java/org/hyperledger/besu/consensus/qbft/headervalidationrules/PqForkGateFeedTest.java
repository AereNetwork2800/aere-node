/*
 * Copyright contributors to Besu / AERE Network.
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
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.CHAIN_ID;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.H;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.VALIDATORS;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.parentHeader;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.lang.reflect.Field;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;

/**
 * D-078, THE OTHER HALF: who feeds the seal-attachment gate above the anchor height.
 *
 * <p>The gate's registry-coverage report reads a validator set recorded by {@code
 * FalconSealSupport.observeValidators}. Until 2026-08-02 the ONLY caller of that method was {@link
 * FalconSealValidationRule}, and {@link PqAnchorConfig#legacyFalconRuleRetirementBlock()} stands
 * that rule down at exactly the anchor height H. So from H upward nothing fed it: the recorded set
 * was either frozen at a height below H, or - on any node whose process started above H - never
 * recorded at all. The old gate answered "never recorded" by switching seal attachment off, which
 * is one restart away from a chain that cannot propose.
 *
 * <p>This class measures the WIRING, in both directions, and it is the only thing that separates the
 * repair from a claim about it:
 *
 * <ul>
 *   <li>the legacy rule really does stand down at H, so it really cannot be the feed above H;
 *   <li>{@link PqAnchorSealsRule}, which runs at every height from H, really does feed it.
 * </ul>
 */
// The D-078 label is our internal finding id. It names a fact about this
// code, not anything outside it.
public class PqForkGateFeedTest {

  private static final PqAnchorConfig ARMED =
      new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0), OptionalInt.empty(), false);

  @BeforeEach
  public void resetSingleton() throws Exception {
    forgetFalconSingleton();
  }

  @AfterEach
  public void resetSingletonAfter() throws Exception {
    forgetFalconSingleton();
  }

  @Test
  public void theLegacyRuleStandsDownAtTheAnchorHeightSoItCannotBeTheFeed() {
    assertThat(ARMED.legacyFalconRuleRetirementBlock())
        .describedAs("the legacy Falcon rule retires at exactly the anchor height")
        .isEqualTo(H);

    final FalconSealValidationRule legacy =
        new FalconSealValidationRule(ARMED.legacyFalconRuleRetirementBlock());
    final BlockHeader parent = parentHeader(H - 1L);
    final BlockHeader atH = parentHeader(H);

    assertThat(legacy.validate(atH, parent, contextWith(VALIDATORS)))
        .describedAs("retired, so it accepts without doing anything")
        .isTrue();
    assertThat(FalconSealSupport.instance().observedValidatorsHeight())
        .describedAs(
            "at and above the anchor height the legacy rule records NOTHING. That is correct for the "
                + "rule and fatal for anything that depended on it as its only source.")
        .isEqualTo(-1L);
  }

  @Test
  public void theAnchorSealsRuleFeedsTheGateAtEveryHeightFromH() {
    final PqAnchorSealsRule rule = new PqAnchorSealsRule(ARMED, new NoRegistry());
    final BlockHeader parent = parentHeader(H + 40L);
    final BlockHeader block = PqAnchorTestSupport.honestHeader(H + 41L, parent.getHash(), List.of());

    assertThat(FalconSealSupport.instance().observedValidatorsHeight()).isEqualTo(-1L);
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS)))
        .describedAs("K is 0 at this height, so an empty certificate is legitimate")
        .isTrue();
    assertThat(FalconSealSupport.instance().observedValidatorsHeight())
        .describedAs(
            "the rule that takes over at H must also take over feeding the coverage report, or the "
                + "report is about a height the chain left behind")
        .isEqualTo(parent.getNumber());
  }

  @Test
  public void belowTheAnchorHeightTheSealsRuleRecordsNothing() {
    // The negative control for the test above: a rule that recorded unconditionally would pass it
    // while breaking the height gate that keeps the whole scheme inert below H.
    final PqAnchorSealsRule rule = new PqAnchorSealsRule(ARMED, new NoRegistry());
    final BlockHeader parent = parentHeader(H - 3L);
    final BlockHeader block = PqAnchorTestSupport.honestHeader(H - 2L, parent.getHash(), List.of());

    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isTrue();
    assertThat(FalconSealSupport.instance().observedValidatorsHeight())
        .describedAs("below H this rule does nothing at all, recording included")
        .isEqualTo(-1L);
  }

  private static ProtocolContext contextWith(final Collection<Address> validators) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(validators);
    when(validatorProvider.getValidatorsAfterBlock(any())).thenReturn(validators);
    final BftContext bftContext =
        mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bftContext.getValidatorProvider()).thenReturn(validatorProvider);
    when(bftContext.as(any())).thenReturn(bftContext);
    return new ProtocolContext.Builder().withConsensusContext(bftContext).build();
  }

  private static void forgetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }

  /** A registry that binds nothing: this file measures the feed, never the verification. */
  private static final class NoRegistry
      implements org.hyperledger.besu.consensus.common.bft.PqSignerRegistry {

    // D2 (2026-08-06): the height-less pair was deleted from PqSignerRegistry, so this double now
    // has to answer "at which height" like everything else. It still binds nothing.
    @Override
    public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
      return addressForIndexAtHistoric(blockNumber, validatorIndex);
    }

    @Override
    public boolean verifyAtOwnHead(
        final long blockNumber,
        final int validatorIndex,
        final org.apache.tuweni.bytes.Bytes message,
        final org.apache.tuweni.bytes.Bytes signature) {
      return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
    }

    @Override
    public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
      return null;
    }

    @Override
    public boolean verifyAtHistoric(
        final long blockNumber,
        final int validatorIndex,
        final org.apache.tuweni.bytes.Bytes message,
        final org.apache.tuweni.bytes.Bytes signature) {
      return false;
    }

    @Override
    public String toString() {
      return "NoRegistry";
    }
  }
}
