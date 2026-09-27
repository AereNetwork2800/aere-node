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
 *
 * Written by AERE Network (not derived from Bouncy Castle); emitted into this package by
 * consensus-pqc/slhdsa-fork/genereaza-motorul.py from ParallelSigning.java.sablon. DO NOT EDIT BY HAND.
 */
package org.hyperledger.besu.consensus.common.bft.slhdsa;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import org.bouncycastle.util.Arrays;

/**
 * SLH-DSA signing with the message-independent work spread over the cores; the SAME bytes as the
 * sequential signer, which remains the fallback.
 *
 * <p>D-337, measured 2026-09-26 on chain 2800: the parent of every anchor took 1.69 s against 0.60 s
 * for an ordinary block (import times on two validators, fifteen anchors each), because each
 * validator signs its Commit with SLH-DSA-SHA2-128s there, on the QBFT thread, on one core. One
 * signature on a validator's CPU (EPYC-Rome, one core): 0.47 s warm, 0.88-1.02 s cold, and a
 * validator signs once every ~77 s. Almost all of it is message-independent: the authentication
 * path of each of the D hypertree layers (2^H' - 1 WOTS+ leaves each) and the k FORS trees. Only
 * the WOTS+ signature of each layer depends on the root of the layer below, and that chain is cheap.
 * So the auth paths and FORS run as separate tasks on a small daemon pool, each with its own engine
 * (the engines hold digest state and are not thread-safe), and the chain is then walked in order.
 *
 * <p>Also dropped: the HT constructor used by the sequential signer computes the top layer's public
 * key (a full 2^H'-leaf treehash) on every signature, and signing never reads it.
 *
 * <p>Taken only with more than one core and unless {@code -Daere.pq.slhdsa.parallel=false}; any
 * failure returns null and the caller runs the original Bouncy Castle code unchanged.
 */
@SuppressWarnings("all")
final class ParallelSigning {

  static final String SWITCH_PROPERTY = "aere.pq.slhdsa.parallel";

  private static final int THREADS =
      Math.max(1, Math.min(8, Runtime.getRuntime().availableProcessors()));

  // counts tasks executed on the pool; the proof reads it to show the parallel path was the one taken
  private static final AtomicInteger TASKS_RUN = new AtomicInteger();

  private static volatile ExecutorService pool;

  private ParallelSigning() {}

  static boolean enabled() {
    return THREADS > 1
        && !"false".equalsIgnoreCase(System.getProperty(SWITCH_PROPERTY, "true").trim());
  }

  static int tasksRun() {
    return TASKS_RUN.get();
  }

  static int tasksPerSignature(final SLHDSAParameters params) {
    return 1 + 2 * params.getEngine().D;
  }

  private static ExecutorService pool() {
    ExecutorService p = pool;
    if (p == null) {
      synchronized (ParallelSigning.class) {
        p = pool;
        if (p == null) {
          final AtomicInteger n = new AtomicInteger();
          p =
              Executors.newFixedThreadPool(
                  THREADS,
                  r -> {
                    final Thread t = new Thread(r, "aere-slhdsa-sign-" + n.incrementAndGet());
                    t.setDaemon(true);
                    return t;
                  });
          pool = p;
        }
      }
    }
    return p;
  }

  /** The signature, or null when this path is not taken; the caller then runs the original code. */
  static byte[] trySign(
      final SLHDSAPrivateKeyParameters privKey,
      final byte[] msgPrefix,
      final byte[] msg,
      final byte[] optRand) {
    if (!enabled()) {
      return null;
    }
    try {
      return sign(privKey, msgPrefix, msg, optRand);
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      return null;
    } catch (final ExecutionException | RuntimeException e) {
      return null;
    }
  }

  static byte[] sign(
      final SLHDSAPrivateKeyParameters privKey,
      final byte[] msgPrefix,
      final byte[] msg,
      final byte[] optRand)
      throws InterruptedException, ExecutionException {
    final SLHDSAParameters params = privKey.getParameters();
    final byte[] skSeed = privKey.sk.seed;
    final byte[] pkSeed = privKey.pk.seed;
    final SLHDSAEngine engine = params.getEngine();
    engine.init(pkSeed);

    // the randomiser and the message digest, exactly as SLHDSASigner.internalGenerateSignature
    final byte[] r = engine.PRF_msg(privKey.sk.prf, optRand, msgPrefix, msg);
    final IndexedDigest idxDigest = engine.H_msg(r, pkSeed, privKey.pk.root, msgPrefix, msg);
    final byte[] mHash = idxDigest.digest;
    final long idxTree = idxDigest.idx_tree;
    final int idxLeaf = idxDigest.idx_leaf;
    final int d = engine.D;
    final int hPrime = engine.H_PRIME;

    // the (tree, leaf) each layer signs with: the walk HT.sign does, layer 0 first
    final long[] tree = new long[d];
    final int[] leaf = new int[d];
    long t = idxTree;
    int l = idxLeaf;
    for (int j = 0; j < d; j++) {
      if (j > 0) {
        l = (int) (t & ((1 << hPrime) - 1));
        t >>>= hPrime;
      }
      tree[j] = t;
      leaf[j] = l;
    }

    final List<Callable<Object>> tasks = new ArrayList<Callable<Object>>();
    tasks.add(forsTask(params, skSeed, pkSeed, mHash, idxTree, idxLeaf));
    final byte[][][] auth = new byte[d][hPrime][];
    for (int j = 0; j < d; j++) {
      // two halves per layer: the top auth node alone is half of the tree's leaves, the rest the other half
      tasks.add(authTask(params, skSeed, pkSeed, j, tree[j], leaf[j], hPrime - 1, hPrime, auth));
      tasks.add(authTask(params, skSeed, pkSeed, j, tree[j], leaf[j], 0, hPrime - 1, auth));
    }
    final List<Future<Object>> done = pool().invokeAll(tasks);
    final Object[] fors = (Object[]) done.get(0).get();
    for (int i = 1; i < done.size(); i++) {
      done.get(i).get(); // surfaces a failed task, which sends the caller to the original code
    }
    for (int j = 0; j < d; j++) {
      for (int h = 0; h < hPrime; h++) {
        if (auth[j][h] == null) {
          throw new IllegalStateException("auth path of layer " + j + " height " + h + " missing");
        }
      }
    }
    final SIG_FORS[] sigFors = (SIG_FORS[]) fors[0];
    final byte[] pkFors = (byte[]) fors[1];

    // the hypertree chain, in order: each layer's WOTS+ signs the root of the layer below (FORS for layer 0)
    final HT ht = new HT(engine, skSeed, pkSeed, true);
    byte[] m = pkFors;
    final byte[][] htParts = new byte[d][];
    for (int j = 0; j < d; j++) {
      final ADRS adrs = new ADRS();
      adrs.setLayerAddress(j);
      adrs.setTreeAddress(tree[j]);
      final ADRS wotsAdrs = new ADRS(adrs);
      wotsAdrs.setTypeAndClear(ADRS.WOTS_HASH);
      wotsAdrs.setKeyPairAddress(leaf[j]);
      final SIG_XMSS xmss = new SIG_XMSS(ht.wots.sign(m, skSeed, pkSeed, wotsAdrs), auth[j]);
      htParts[j] = Arrays.concatenate(xmss.sig, Arrays.concatenate(xmss.auth));
      if (j < d - 1) {
        m = ht.xmss_pkFromSig(leaf[j], xmss, m, pkSeed, adrs);
      }
    }

    final byte[][] parts = new byte[sigFors.length + 2][];
    parts[0] = r;
    for (int i = 0; i != sigFors.length; i++) {
      parts[1 + i] = Arrays.concatenate(sigFors[i].sk, Arrays.concatenate(sigFors[i].authPath));
    }
    parts[parts.length - 1] = Arrays.concatenate(htParts);
    return Arrays.concatenate(parts);
  }

  private static Callable<Object> forsTask(
      final SLHDSAParameters params,
      final byte[] skSeed,
      final byte[] pkSeed,
      final byte[] mHash,
      final long idxTree,
      final int idxLeaf) {
    return () -> {
      TASKS_RUN.incrementAndGet();
      final SLHDSAEngine e = params.getEngine();
      e.init(pkSeed);
      final Fors fors = new Fors(e);
      ADRS adrs = new ADRS();
      adrs.setTypeAndClear(ADRS.FORS_TREE);
      adrs.setTreeAddress(idxTree);
      adrs.setKeyPairAddress(idxLeaf);
      final SIG_FORS[] sigFors = fors.sign(mHash, skSeed, pkSeed, adrs);
      adrs = new ADRS();
      adrs.setTypeAndClear(ADRS.FORS_TREE);
      adrs.setTreeAddress(idxTree);
      adrs.setKeyPairAddress(idxLeaf);
      return new Object[] {sigFors, fors.pkFromSig(sigFors, mHash, pkSeed, adrs)};
    };
  }

  // the auth-path loop of HT.xmss_sign, for heights [fromHeight, toHeight) of one layer's tree
  private static Callable<Object> authTask(
      final SLHDSAParameters params,
      final byte[] skSeed,
      final byte[] pkSeed,
      final int layer,
      final long treeAddress,
      final int idx,
      final int fromHeight,
      final int toHeight,
      final byte[][][] auth) {
    return () -> {
      TASKS_RUN.incrementAndGet();
      final SLHDSAEngine e = params.getEngine();
      e.init(pkSeed);
      final HT ht = new HT(e, skSeed, pkSeed, true);
      final ADRS a = new ADRS();
      a.setTypeAndClear(ADRS.TREE);
      a.setLayerAddress(layer);
      a.setTreeAddress(treeAddress);
      for (int j = fromHeight; j < toHeight; j++) {
        final int k = (idx >>> j) ^ 1;
        auth[layer][j] = ht.treehash(skSeed, k << j, j, pkSeed, a);
      }
      return null;
    };
  }
}
