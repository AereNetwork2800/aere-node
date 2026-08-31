/*
 * Copyright contributors to Aere Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied. See the License for the specific language governing permissions and limitations under
 * the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;

import java.lang.reflect.Field;
import java.nio.file.Path;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * DATED 2026-08-20. The reproduction that keeps the per-JVM anchor-config cache honest.
 *
 * <p>THE LEAK, paid for twice. {@code PqAnchorProducer.config()} memoizes the first configuration
 * it builds, and that memo outlives every {@code System.clearProperty} a test class runs in its
 * teardown. A class that arms the anchor through system properties and then builds {@code
 * FalconSealSupport} caches an ARMED config for whichever class runs next in the same JVM. Measured
 * 2026-08-11: {@code PqForkThresholdReachabilityTest} left exactly this behind and four
 * PqStartupHistoryTest tests failed on a guard firing correctly; that class got the cleanup line.
 * Measured 2026-08-20 on the production tree: its fork, {@code D078ThresholdReachabilityTest},
 * never received the same line, and all five {@code PqFleetRestartArmingTest} fixtures turned into
 * AERE-PQC-REG-ARM-02 refusals -- green alone, red in the full suite, identical sources.
 *
 * <p>WHY THIS TEST IS SHAPED LIKE THIS. Class-order contamination is nondeterministic under
 * gradle's fork assignment, so the reproduction does not rely on ordering at all: it runs the
 * guilty class's OWN lifecycle (setUp, the arming test, tearDown) inside one test method, and then
 * asserts the JVM is clean. If the cleanup line is ever removed from that teardown again, this
 * test goes red deterministically -- that removal is exactly the planted failure it was proven
 * against on the day it was written.
 *
 * <p>DATED 2026-08-31: the fork pair was consolidated -- the twin classes were one copy too many,
 * and the divergence above is precisely what duplication costs. The reproduction now runs the
 * lifecycle of the surviving class, {@code PqForkThresholdReachabilityTest}, which has carried the
 * cleanup line since 2026-08-11; the assertion is unchanged.
 */
public class PqAnchorProducerCacheHygieneTest {

  @TempDir private Path tmp;

  @BeforeEach
  public void curatInainte() throws Exception {
    curata();
  }

  @AfterEach
  public void curatDupa() throws Exception {
    curata();
  }

  private static void curata() throws Exception {
    for (final String p : System.getProperties().stringPropertyNames()) {
      if (p.startsWith("aere.")) {
        System.clearProperty(p);
      }
    }
    PqAnchorProducer.useConfigForTesting(null);
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }

  @Test
  public void theReachabilitySequenceLeavesNoArmedAnchorBehind() throws Exception {
    final PqForkThresholdReachabilityTest vinovat = new PqForkThresholdReachabilityTest();
    final Field tmpField = PqForkThresholdReachabilityTest.class.getDeclaredField("tmp");
    tmpField.setAccessible(true);
    tmpField.set(vinovat, tmp);

    vinovat.setUp();
    try {
      // The exact sequence that poisons: anchor armed from properties, FalconSealSupport built.
      vinovat.aReachableThresholdMustStillStart();
    } finally {
      // The guilty class's OWN teardown. The assertion below is about what IT leaves behind.
      vinovat.tearDown();
    }

    assertThat(PqAnchorProducer.config().everActive())
        .describedAs(
            "after PqForkThresholdReachabilityTest's own teardown, a config built in this JVM must "
                + "not claim an armed anchor; if it does, the per-JVM cache survived the cleanup "
                + "and every proof-less fixture in the next class dies with AERE-PQC-REG-ARM-02")
        .isFalse();
  }
}
