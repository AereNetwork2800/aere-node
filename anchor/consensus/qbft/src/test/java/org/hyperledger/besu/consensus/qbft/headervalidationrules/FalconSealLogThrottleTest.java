/*
 * Copyright contributors to Besu / Aere Network.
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

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

/**
 * AERE: the LOG-ONLY summary must not write one INFO line per block.
 *
 * <p>MEASURED ON A LIVE NODE, and that is why this test exists. The rule wrote the summary at INFO
 * on every imported block: <b>2295 lines in twenty minutes</b>, every one of them identical, {@code
 * 0 of 0 seals, |eligible|=0, no-eligible-signers}. On the previous binary the same twenty minutes
 * had ZERO such lines, so the spam was entirely introduced by this change.
 *
 * <p>An ERROR or INFO line that repeats forever anaesthetises a log: operators learn to scroll past
 * it, and the one line that matters arrives inside the noise. So a binary that replaces a running
 * one must add zero new log lines compared with the one it replaces. This test is that requirement,
 * for the part a unit test can hold.
 */
class FalconSealLogThrottleTest {

  private static final String STARE_A = "no-eligible-signers|0|0|0|7";
  private static final String STARE_B = "PQC-quorum-not-yet|3|5|7|7";

  private static int numaraInfo(
      final FalconSealValidationRule regula, final String stare, final long dePeLa, final int cate) {
    int n = 0;
    for (int i = 0; i < cate; i++) {
      if (regula.shouldLogAtInfo(stare, dePeLa + i)) {
        n++;
      }
    }
    return n;
  }

  @Test
  void primaOaraSeScrieIntotdeauna() {
    // Without this, an operator starting the node would NEVER see that the rule is alive.
    final FalconSealValidationRule r = new FalconSealValidationRule();
    assertThat(r.shouldLogAtInfo(STARE_A, 12_742_475L)).isTrue();
  }

  @Test
  void oMieDeBlocuriCuACEEASIStareScriuOSinguraLinie() {
    final FalconSealValidationRule r = new FalconSealValidationRule();
    // 1000 blocks, well below the heartbeat, so only the first one may come out at INFO
    assertThat(numaraInfo(r, STARE_A, 1_000L, 1_000)).isEqualTo(1);
  }

  @Test
  void schimbareaStariiSeVEDEPeBloculInCareSeIntampla() {
    final FalconSealValidationRule r = new FalconSealValidationRule();
    numaraInfo(r, STARE_A, 1_000L, 500);
    // exactly the block on which it changes, not the next one and not a heartbeat later
    assertThat(r.shouldLogAtInfo(STARE_B, 1_500L)).isTrue();
    // and after the change it goes quiet again
    assertThat(numaraInfo(r, STARE_B, 1_501L, 500)).isEqualTo(0);
  }

  @Test
  void siInapoiLaStareaVecheSeVEDE() {
    // A regression, that is falling OUT of quorum, matters at least as much as reaching it.
    final FalconSealValidationRule r = new FalconSealValidationRule();
    r.shouldLogAtInfo(STARE_A, 1_000L);
    r.shouldLogAtInfo(STARE_B, 1_001L);
    assertThat(r.shouldLogAtInfo(STARE_A, 1_002L)).isTrue();
  }

  @Test
  void bataiaDeInimaScrieOLinieLaFiecareFereastra() {
    final FalconSealValidationRule r = new FalconSealValidationRule();
    final long H = FalconSealValidationRule.LOG_HEARTBEAT_BLOCKS;
    // 5 whole windows, one single state. Expected: the first line plus one per window.
    int info = 0;
    for (long b = 0; b < 5 * H; b++) {
      if (r.shouldLogAtInfo(STARE_A, b)) {
        info++;
      }
    }
    assertThat(info).isEqualTo(5);
  }

  @Test
  void reducereaEDeCelPutinODieMieDeOri() {
    // The number that matters for a node, as a proof rather than a claim in a comment.
    final FalconSealValidationRule r = new FalconSealValidationRule();
    final int blocuriPeZi = 165_000; // 86400 / 0.523
    final int info = numaraInfo(r, STARE_A, 1_000L, blocuriPeZi);
    assertThat(info).isLessThanOrEqualTo(20);
    assertThat(blocuriPeZi / Math.max(info, 1)).isGreaterThanOrEqualTo(1_000);
  }

  @Test
  void nuSeSufocaCandStareaOscileazaLaFiecareBloc() {
    // The bad case: if the state really does change on every block, the line MUST come out on every
    // block. A throttle that smothered that too would hide exactly the moment we care about.
    final FalconSealValidationRule r = new FalconSealValidationRule();
    int info = 0;
    for (int i = 0; i < 100; i++) {
      if (r.shouldLogAtInfo(i % 2 == 0 ? STARE_A : STARE_B, 1_000L + i)) {
        info++;
      }
    }
    assertThat(info).isEqualTo(100);
  }

  @Test
  void inaltimiCareVinInNEORDINE_nuAprindBataiaDeInima() {
    // Import runs on several threads, so heights do not always arrive in increasing order. A step
    // backwards makes the difference negative; that must NOT pass the threshold and write an extra
    // line.
    final FalconSealValidationRule r = new FalconSealValidationRule();
    r.shouldLogAtInfo(STARE_A, 1_000_000L);
    int info = 0;
    for (long b = 999_999L; b > 999_899L; b--) {
      if (r.shouldLogAtInfo(STARE_A, b)) {
        info++;
      }
    }
    assertThat(info).isZero();
  }

  @Test
  void subMaiMulteFireNuIeseUnPotopSiNiciZero() throws Exception {
    // The rule is called from EthScheduler-Workers-N, so concurrently. I do not ask for perfect
    // accuracy under races, but I do ask for the two things that matter: no flood, and no SILENCE.
    final FalconSealValidationRule r = new FalconSealValidationRule();
    final int fire = 8;
    final int perFir = 2_000;
    final AtomicInteger info = new AtomicInteger();
    final ExecutorService ex = Executors.newFixedThreadPool(fire);
    final CountDownLatch start = new CountDownLatch(1);
    final List<Runnable> sarcini = new ArrayList<>();
    for (int f = 0; f < fire; f++) {
      final long baza = 1_000L + (long) f * perFir;
      sarcini.add(
          () -> {
            try {
              start.await();
            } catch (final InterruptedException e) {
              Thread.currentThread().interrupt();
              return;
            }
            for (int i = 0; i < perFir; i++) {
              if (r.shouldLogAtInfo(STARE_A, baza + i)) {
                info.incrementAndGet();
              }
            }
          });
    }
    sarcini.forEach(ex::submit);
    start.countDown();
    ex.shutdown();
    assertThat(ex.awaitTermination(30, TimeUnit.SECONDS)).isTrue();
    assertThat(info.get()).isGreaterThanOrEqualTo(1);
    // 16,000 calls; with no throttle that would be 16,000 lines. We require under 1% even under
    // races.
    assertThat(info.get()).isLessThan(160);
  }
}
