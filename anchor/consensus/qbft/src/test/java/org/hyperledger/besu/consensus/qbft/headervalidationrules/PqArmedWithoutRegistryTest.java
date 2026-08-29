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
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.VALIDATORS;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.parentHeader;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqV2Fixture;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.quality.Strictness;

/**
 * D-079, THE RESIDUAL: the accident the configuration guard cannot refuse.
 *
 * <p>{@code FalconSealSupport.validateAnchorObservationHeightOrAbort} refuses to start a node whose
 * blocking height is armed at or before the height at which its registry can become active. That
 * closes the misconfiguration. It cannot close the ACCIDENT: an operator declares the observation
 * height correctly, the anchor-deploy transaction does not land, and the blocking height arrives
 * over an empty registry anyway.
 *
 * <p>{@link FalconSealValidationRule} answers that by staying LOG-ONLY, and that answer is right -
 * blocking over an empty registry buys no safety and costs the chain. It is also exactly how the
 * condition used to disappear: the node was configured to enforce a post-quantum quorum, enforced
 * nothing, and said so in a warning that nothing reads and no command can exit on.
 *
 * <p>These three tests measure the mark it now leaves, in both directions.
 */
// The D-079 label is our internal finding id. It names a fact about this
// code, not anything outside it.
public class PqArmedWithoutRegistryTest {

  private static final int N = 9;

  private static final long OBSERVE = 5_000L;

  private static final long ATTACH = 6_000L;

  private static final long FORK = 7_000L;

  private static final String ANCHOR_ADDRESS = "0x0000000000000000000000000000000000000fa1";

  /** AERE D-146: the chain this fixture's registry is BOUND to. Inside every proof, so stated. */
  private static final long CHAIN_ID = 2_800L;

  @TempDir private Path tmp;

  @BeforeEach
  public void setUp() throws Exception {
    // AERE D-146 (2026-08-06): v2, proof-bound, bound at FORK. This manifest used to spell its
    // addresses 0xC00+i; no secp256k1 key produces those, so once AERE-PQC-REG-ARM-02 was wired
    // this armed fixture could not start at all. PqV2Fixture lives in consensus:common's test
    // source set and reaches here through the testArtifacts dependency this module already had.
    final StringBuilder m = new StringBuilder("{");
    m.append(PqV2Fixture.manifestHeader(N, CHAIN_ID, FORK));
    for (int i = 0; i < N; i++) {
      m.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, FORK));
    }
    m.append("}");
    final Path manifest = tmp.resolve("falcon-late-manifest.json");
    Files.writeString(manifest, m.toString());

    System.setProperty("aere.falcon.manifest", manifest.toAbsolutePath().toString());
    System.setProperty("aere.falcon.anchor.address", ANCHOR_ADDRESS);
    System.setProperty("aere.falcon.anchor.block", Long.toString(OBSERVE));
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));
    System.setProperty("aere.falcon.forkBlock", Long.toString(FORK));
    System.setProperty("aere.falcon.validatorCount", Integer.toString(N));
    forgetFalconSingleton();
  }

  @AfterEach
  public void tearDown() throws Exception {
    for (final String p :
        new String[] {
          "aere.falcon.manifest",
          "aere.falcon.anchor.address",
          "aere.falcon.anchor.block",
          "aere.falcon.attachBlock",
          "aere.falcon.forkBlock",
          "aere.falcon.validatorCount"
        }) {
      System.clearProperty(p);
    }
    forgetFalconSingleton();
  }

  @Test
  public void belowTheBlockingHeightNothingIsRecorded() {
    // The negative control. A counter that were set unconditionally would pass the test below and
    // mean nothing at all.
    final FalconSealValidationRule rule = new FalconSealValidationRule(Long.MAX_VALUE);
    final BlockHeader parent = parentHeader(FORK - 2L);
    final BlockHeader block = parentHeader(FORK - 1L);

    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isTrue();
    assertThat(FalconSealSupport.instance().blockingArmedWithoutRegistrySince())
        .describedAs("below the blocking height there is nothing inert about being log-only")
        .isEqualTo(-1L);
  }

  @Test
  public void atTheBlockingHeightWithNoActiveRegistryTheHeightIsRecorded() {
    final FalconSealValidationRule rule = new FalconSealValidationRule(Long.MAX_VALUE);
    final BlockHeader parent = parentHeader(FORK - 1L);
    final BlockHeader block = parentHeader(FORK);

    assertThat(FalconSealSupport.instance().blockingArmedWithoutRegistrySince()).isEqualTo(-1L);
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS)))
        .describedAs(
            "the rule must still ACCEPT: blocking over an empty registry is a halt, not a safeguard")
        .isTrue();
    assertThat(FalconSealSupport.instance().blockingArmedWithoutRegistrySince())
        .describedAs(
            "the node is configured to enforce a Falcon quorum at %d and is enforcing nothing. That "
                + "must be a value something can read, not a line in a file.",
            FORK)
        .isEqualTo(FORK);
    assertThat(FalconSealSupport.instance().anchorObserveBlock())
        .describedAs("and the declared height it was measured against must be readable too")
        .isEqualTo(OBSERVE);
  }

  @Test
  public void theRecordedHeightIsTheFirstOneAndDoesNotMoveWithTheChain() {
    final FalconSealValidationRule rule = new FalconSealValidationRule(Long.MAX_VALUE);
    rule.validate(parentHeader(FORK), parentHeader(FORK - 1L), contextWith(VALIDATORS));
    rule.validate(parentHeader(FORK + 40L), parentHeader(FORK + 39L), contextWith(VALIDATORS));

    assertThat(FalconSealSupport.instance().blockingArmedWithoutRegistrySince())
        .describedAs(
            "the value answers 'since when', so a later block must not overwrite it; if it tracked "
                + "the head it would report a fresh problem forever and never a duration")
        .isEqualTo(FORK);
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
}
