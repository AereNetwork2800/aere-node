/*
 * Copyright contributors to the Aere Network.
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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Random;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE E04, the repairs of the adversarial review of 2026-11-04 on the rule-D raw store and the QBFT future buffer:
 *
 * <ul>
 *   <li>R2-1: the counts of a keepRaw decision kept incrementally equal the full walk after every operation of random deterministic
 *       sequences, and a new frame on a store of thousands of entries walks none (the walk's cost measured and written to
 *       build/aere-e04-cost.txt, the reviewer's C2: 258 us at 8,080 entries, 1,381 us at 32,656 on the form before the repair);
 *   <li>R2-4: a duplicate claim costs no envelope class (no ECDSA recovery), and the buffer's per-author counts walk only the
 *       author's entries, with the outcomes and the replay order of the form before the repair (a reference model of it here);
 *   <li>R2-2: a SELF copy takes the place of a FOREIGN copy of the same claim (the reviewer's proof G).
 * </ul>
 */
public class AereE04ReviewStoreTest {

  private static final long D = 99L;
  private static final long N = D + 1;
  private static final int ROUND = 1;
  private static final Hash P = Hash.hash(Bytes.of(9));

  @BeforeEach
  @AfterEach
  public void clean() {
    AereD412Fixture.uninstallAll();
    AerePqEcdsaFree.uninstall();
    AereDecidedHook.reset();
  }

  private static AereDecidedConsensus store(final AereD412Fixture fx, final int window) {
    final AereDecidedConsensus.Chain chain = mock(AereDecidedConsensus.Chain.class);
    when(chain.active(anyLong())).thenReturn(true);
    when(chain.provable(anyLong())).thenReturn(true);
    when(chain.decided()).thenReturn(new AereDecidedHead.Decided(D, P));
    when(chain.canonicalHeadNumber()).thenReturn(D);
    when(chain.validatorsAtHead()).thenReturn(fx.addresses(0, 1, 2, 3));
    when(chain.validatorsAfter(any())).thenReturn(Optional.of(fx.addresses(0, 1, 2, 3)));
    return new AereDecidedConsensus(chain, fx.blockInterface, fx.armed(), fx::generation, fx::sizeOf, r -> {}, window);
  }

  private static AereD412Fixture finality() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    return fx;
  }

  /** A frame of the given size whose bytes carry the salt (the store keys it on its bytes when it cannot read it). */
  private static QbftMessage raw(final int code, final int salt, final int size) {
    final byte[] b = new byte[size];
    b[0] = (byte) 0xff;
    b[1] = (byte) salt;
    b[2] = (byte) (salt >>> 8);
    b[3] = (byte) (salt >>> 16);
    final RawMessage m = new RawMessage(code, Bytes.wrap(b));
    return () -> m;
  }

  private static QbftMessage wire(final int code, final Bytes data) {
    final RawMessage m = new RawMessage(code, data);
    return () -> m;
  }

  private static RoundChange roundChange(final AereD412Fixture fx, final int a, final long n) {
    return fx.nodes
        .getMessageFactory(a)
        .createRoundChange(
            new ConsensusRoundIdentifier(n, ROUND),
            Optional.empty(),
            Optional.of(fx.falconSeal(a, a, PqAnchor.roundChangeMessage(AereD412Fixture.CHAIN, n, ROUND))));
  }

  private static String text(final AereDecidedConsensus.RawCounts c) {
    return c.toString();
  }

  // ------------------------------------------------------------------------------------------ R2-1

  /**
   * R2-1: on three random deterministic sequences (commits SELF and FOREIGN, RoundChanges and their variants, frames of 300 B to
   * 700 KiB so every count and byte bound is reached, replays that remove heights, both sides of H_e), after EVERY operation the
   * counts read incrementally equal the full walk on every probe the store holds and on random probes.
   */
  @Test
  public void theTalliesEqualTheFullWalkAfterEveryOperation() {
    final AereD412Fixture fx = finality();
    AerePqEcdsaFree.install(N + 5);
    final int heights = 8;
    final List<BftMessage<?>> pool = new ArrayList<>();
    final List<Hash> signed = new ArrayList<>();
    for (int a = 0; a < 4; a++) {
      for (int h = 0; h < heights; h++) {
        // E07 (2026-11-08): from H_e (N + 5 here) a commit has an author only once its wire seal verified at decoding (AIP-22
        // 10.4 (b)); today's form has none there, so above H_e the commits the store sees are the ones the decoder admits
        // (AereD412Fixture.stageE). A copy by another key is refused at entry from H_e, so above H_e the place of the FOREIGN copy
        // in the pool is taken by a second claim of the same author (another block), which keeps every bound reachable there.
        final boolean aboveHe = AerePqEcdsaFree.active(N + h);
        final TBlock blockAt = new TBlock(N + h, P, Bytes.of(a, h), 0);
        final Commit own = aboveHe ? fx.stageE(a, blockAt, ROUND) : fx.honest(a, blockAt, ROUND);
        pool.add(own);
        pool.add(
            aboveHe
                ? fx.stageE(a, new TBlock(N + h, P, Bytes.of(a, h, 1), 0), ROUND)
                : fx.copyOf(own, (a + 1) % 4, ROUND, own.getFalconSeal()));
        final RoundChange rc = roundChange(fx, a, N + h);
        pool.add(rc);
        signed.add(Hash.hash(rc.getSignedPayload().encode()));
      }
    }
    final int[] sizes = {300, 70_000, 700_000, 1_400_000};
    long probes = 0;
    long kept = 0;
    long refused = 0;
    for (final long seed : new long[] {20261104L, 7L, 1234567L}) {
      final AereDecidedConsensus st = store(fx, 256);
      final Random rnd = new Random(seed);
      for (int op = 0; op < 400; op++) {
        final double r = rnd.nextDouble();
        if (op % 25 == 24) {
          // R2-2 inside the sequence: a FOREIGN copy of A's commit, then A's own copy on the same frame (the same store key), below H_e
          final int base = (rnd.nextInt(4) * heights + rnd.nextInt(5)) * 3;
          final QbftMessage frame = raw(QbftV1.COMMIT, 1000 + op, 300);
          st.observe(pool.get(base + 1), frame);
          st.observe(pool.get(base), frame);
        } else if (r < 0.88) {
          final BftMessage<?> m = pool.get(rnd.nextInt(pool.size()));
          final int salt = rnd.nextInt(160);
          final int code = m instanceof RoundChange ? QbftV1.ROUND_CHANGE : QbftV1.COMMIT;
          st.observe(m, raw(code, salt, sizes[salt % sizes.length]));
        } else {
          st.replay(N + rnd.nextInt(heights), List.of());
        }
        final List<Object[]> all = new ArrayList<>(st.rawProbes());
        kept = Math.max(kept, all.size());
        for (int k = 0; k < 4; k++) {
          final long n = N + rnd.nextInt(heights);
          all.add(
              new Object[] {
                n,
                fx.address(rnd.nextInt(4)),
                rnd.nextInt(2),
                rnd.nextBoolean() ? signed.get(rnd.nextInt(signed.size())) : null,
                AerePqEcdsaFree.active(n)
              });
        }
        for (final Object[] p : all) {
          final List<AereDecidedConsensus.RawCounts> two =
              st.countsBothWays((Long) p[0], (Address) p[1], (Integer) p[2], (Hash) p[3], (Boolean) p[4]);
          probes++;
          assertThat(text(two.get(0)))
              .as("seed %s, operation %s, probe height %s author %s class %s", seed, op, p[0], p[1], p[2])
              .isEqualTo(text(two.get(1)));
        }
      }
      refused += st.rawRefused();
    }
    assertThat(refused).as("precondition: bounds were reached").isGreaterThan(20L);
    assertThat(probes).as("probes compared").isGreaterThan(10_000L);
    assertThat(kept).as("precondition: the store held entries").isGreaterThan(20L);
  }

  private static double usPerFrame(final AereDecidedConsensus st, final Commit probe, final List<QbftMessage> frames) {
    final long t0 = System.nanoTime();
    for (final QbftMessage f : frames) {
      st.observe(probe, f);
    }
    return (System.nanoTime() - t0) / 1000.0 / frames.size();
  }

  /**
   * R2-1, the cost: a store filled like the reviewer's C2 (four authors, 32 entries per height and author, 64 then 256 heights:
   * 8,192 then 32,768 entries); a new frame refused by the count walks NO entry (the form before the repair walked all of them on
   * every frame). The time per new frame at both sizes is measured and written to build/aere-e04-cost.txt (not asserted: the
   * machine is shared).
   */
  @Test
  public void aNewFrameOnAFullStoreWalksNoEntry() {
    final AereD412Fixture fx = finality();
    final AereDecidedConsensus st = store(fx, 256);
    final Commit probe = fx.honest(0, new TBlock(N, P, Bytes.of(0x77), 0), ROUND);
    int salt = 1;
    for (int i = 0; i < 16; i++) {
      st.observe(probe, raw(QbftV1.COMMIT, salt++, 1000));
    }
    final StringBuilder report = new StringBuilder();
    int done = 1;
    for (final int target : new int[] {64, 256}) {
      for (int h = done; h < target; h++) {
        final long n = N + h;
        for (int a = 0; a < 4; a++) {
          final Commit own = fx.honest(a, new TBlock(n, P, Bytes.of(a, h & 0xff, h >>> 8), 0), ROUND);
          for (int i = 0; i < 16; i++) {
            st.observe(own, raw(QbftV1.COMMIT, salt++, 1000));
          }
          final Commit copy = fx.copyOf(own, (a + 1) % 4, ROUND, own.getFalconSeal());
          for (int i = 0; i < 16; i++) {
            st.observe(copy, raw(QbftV1.COMMIT, salt++, 1000));
          }
        }
      }
      done = target;
      final List<QbftMessage> fresh = new ArrayList<>();
      for (int i = 0; i < 200; i++) {
        fresh.add(raw(QbftV1.COMMIT, salt++, 1000));
      }
      final long walked0 = st.rawEntriesWalked();
      final long refused0 = st.rawRefused();
      final double us = usPerFrame(st, probe, fresh);
      final long walked = st.rawEntriesWalked() - walked0;
      report.append(
          String.format(
              Locale.ROOT,
              "R2-1 raw store: %d entries held, a new frame refused by the count %.1f us, entries walked per frame %.1f%n",
              st.rawBytesHeld() / 1000,
              us,
              walked / 200.0));
      assertThat(st.rawRefused() - refused0).as("precondition: the new frames were refused by the count").isEqualTo(200L);
      assertThat(walked).as("entries walked by 200 new frames on %s entries", st.rawBytesHeld() / 1000).isZero();
    }
    System.out.print(report);
    try {
      Files.writeString(Path.of("build", "aere-e04-cost.txt"), report.toString(), StandardCharsets.UTF_8);
    } catch (final IOException e) {
      // the measure is in the XML's standard output too
    }
  }

  // ------------------------------------------------------------------------------------------ R2-4 (raw store), R2-2

  /** R2-4: the same SELF claim observed twice costs ONE envelope class (the duplicate is dropped before the ECDSA recovery). */
  @Test
  public void aDuplicateClaimCostsNoClass() {
    final AereD412Fixture fx = finality();
    final AereDecidedConsensus st = store(fx, 4);
    final Commit ofA = fx.honest(0, new TBlock(N, P, Bytes.of(0x0c), 0), ROUND);
    st.observe(ofA, wire(QbftV1.COMMIT, ofA.encode()));
    st.observe(ofA, wire(QbftV1.COMMIT, ofA.encode()));
    assertThat(st.rawHeld(N, fx.address(0), AereEnvelopeClass.SELF)).isEqualTo(1);
    assertThat(st.rawClassComputations()).as("classes computed for one claim heard twice").isEqualTo(1L);
  }

  /**
   * R2-2 (the reviewer's proof G): from H_fin a re-wrap of A's commit (anyone's envelope) is authored by A and has the store key of
   * A's own copy. Heard FIRST, it held the key and A's own SELF copy was never kept; now A's copy takes its place and is replayed.
   * Control: A's own copy heard first is kept and replayed.
   */
  @Test
  public void aSelfCopyTakesThePlaceOfAForeignCopyOfTheSameClaim() {
    final AereD412Fixture fx = finality();
    final Commit ofA = fx.honest(0, new TBlock(N, P, Bytes.of(0x0c), 0), ROUND);
    final CommitPayload payload = ofA.getSignedPayload().getPayload();
    final NodeKey k = NodeKeyUtils.generate();
    final Commit rewrap =
        new Commit(SignedData.create(payload, k.sign(Bytes32.wrap(payload.hashForSignature().getBytes()))));
    assertThat(rewrap.getAuthor()).as("precondition: the re-wrap is authored by A").isEqualTo(ofA.getAuthor());
    final AereDecidedConsensus control = store(fx, 4);
    control.observe(ofA, wire(QbftV1.COMMIT, ofA.encode()));
    control.observe(rewrap, wire(QbftV1.COMMIT, rewrap.encode()));
    assertThat(control.replay(N, List.of()).stream().anyMatch(m -> m.getData().getData().equals(ofA.encode())))
        .as("control: A's own copy heard first is replayed")
        .isTrue();
    final AereDecidedConsensus st = store(fx, 4);
    st.observe(rewrap, wire(QbftV1.COMMIT, rewrap.encode()));
    st.observe(ofA, wire(QbftV1.COMMIT, ofA.encode()));
    assertThat(st.rawHeld(N, fx.address(0), AereEnvelopeClass.SELF)).as("A's own copy held").isEqualTo(1);
    assertThat(st.rawHeld(N, fx.address(0), AereEnvelopeClass.FOREIGN)).as("the re-wrap gave its place").isZero();
    assertThat(st.replay(N, List.of()).stream().anyMatch(m -> m.getData().getData().equals(ofA.encode())))
        .as("A's own SELF copy is replayed though a re-wrap of its payload was heard first")
        .isTrue();
  }

  // ------------------------------------------------------------------------------------------ R2-4 (buffer)

  private static Address author(final int i) {
    return Address.fromHexString(String.format(Locale.ROOT, "0x%040x", 0xa000 + i));
  }

  /** R2-4: with 900 messages of B held, placing A's walks none of B's entries (the form before the repair walked all of them). */
  @Test
  public void theBufferCountsWalkOnlyTheAuthorsEntries() {
    final AereFutureMessageBuffer buf = new AereFutureMessageBuffer(10, 1000, N, (h, m) -> {});
    for (int i = 0; i < 900; i++) {
      final Address b = author(1 + i / 60);
      assertThat(buf.place(N + 1 + (i % 9), raw(QbftV1.COMMIT, i, 300), b, AereEnvelopeClass.SELF, null))
          .isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    }
    final long v0 = buf.visited();
    assertThat(buf.place(N + 1, raw(QbftV1.COMMIT, 5000, 300), author(0), AereEnvelopeClass.SELF, null))
        .isEqualTo(AereFutureMessageBuffer.Outcome.HELD);
    assertThat(buf.visited() - v0).as("entries walked to count A's places").isZero();
  }

  /** The form of the buffer before R2-4 (linear scans over lists), the reference of the equivalence proof. */
  private static final class Reference {
    record E(long h, QbftMessage raw, Address a, int env, long size, Hash sk, Hash fp, long arrival) {}

    final int limit;
    final long chain;
    final List<E> held = new ArrayList<>();
    final List<E> variants = new ArrayList<>();
    long arrival;
    long height;

    Reference(final int limit, final long height) {
      this.limit = limit;
      this.height = height;
      this.chain = 10;
    }

    String place(final long h, final QbftMessage raw, final Address a, final int env, final Hash sk) {
      if (h <= height || h > height + chain) {
        return "REFUSED_DISTANCE";
      }
      final long size = raw.getData().getSize();
      final Hash fp = AereFutureMessageBuffer.fingerprint(raw);
      for (final E e : held) {
        if (e.fp().equals(fp)) {
          return "DUPLICATE";
        }
      }
      for (final E e : variants) {
        if (e.fp().equals(fp)) {
          return "DUPLICATE";
        }
      }
      if (sk != null) {
        for (final E e : held) {
          if (e.a().equals(a) && sk.equals(e.sk())) {
            int ofPayload = 0;
            int ofAuthor = 0;
            long bytesOfAuthor = 0;
            long bytesAll = 0;
            for (final E v : variants) {
              bytesAll += v.size();
              if (v.a().equals(a)) {
                ofAuthor++;
                bytesOfAuthor += v.size();
                if (sk.equals(v.sk())) {
                  ofPayload++;
                }
              }
            }
            if (ofPayload >= AereFutureMessageBuffer.VARIANTS_PER_PAYLOAD
                || ofAuthor >= AereFutureMessageBuffer.VARIANTS_PER_AUTHOR
                || bytesOfAuthor + size > AereFutureMessageBuffer.VARIANT_BYTES_PER_AUTHOR
                || variants.size() >= AereFutureMessageBuffer.VARIANTS_TOTAL
                || bytesAll + size > AereFutureMessageBuffer.VARIANT_BYTES_TOTAL) {
              return "REFUSED_QUOTA";
            }
            variants.add(new E(h, raw, a, AereEnvelopeClass.SELF, size, sk, fp, ++arrival));
            return "VARIANT_HELD";
          }
        }
      }
      int ofAuthor = 0;
      long bytesOfAuthor = 0;
      for (final E e : held) {
        if (e.a().equals(a) && e.env() == env) {
          ofAuthor++;
          bytesOfAuthor += e.size();
        }
      }
      if (ofAuthor >= AereFutureMessageBuffer.PER_AUTHOR || bytesOfAuthor + size > AereFutureMessageBuffer.BYTES_PER_AUTHOR) {
        return "REFUSED_QUOTA";
      }
      final int poolLimit = env == AereEnvelopeClass.FOREIGN ? limit / 2 : limit;
      final long poolBytes =
          env == AereEnvelopeClass.FOREIGN ? AereFutureMessageBuffer.BYTES_TOTAL / 2 : AereFutureMessageBuffer.BYTES_TOTAL;
      if (held.stream().filter(e -> e.env() == env).count() >= poolLimit) {
        final long top = held.stream().filter(e -> e.env() == env).mapToLong(E::h).max().orElse(Long.MIN_VALUE);
        if (h >= top) {
          return "REFUSED_QUOTA";
        }
        held.removeIf(e -> e.env() == env && e.h() == top);
      }
      while (held.stream().filter(e -> e.env() == env).mapToLong(E::size).sum() + size > poolBytes) {
        final long top = held.stream().filter(e -> e.env() == env).mapToLong(E::h).max().orElse(Long.MIN_VALUE);
        if (top == Long.MIN_VALUE || h >= top) {
          return "REFUSED_QUOTA";
        }
        held.removeIf(e -> e.env() == env && e.h() == top);
      }
      held.add(new E(h, raw, a, env, size, sk, fp, ++arrival));
      return "HELD";
    }

    List<Bytes> retrieve(final long h) {
      height = h;
      final List<Bytes> out = new ArrayList<>();
      held.stream().filter(e -> e.h() == h).forEach(e -> out.add(e.raw().getData().getData()));
      variants.stream().filter(e -> e.h() == h).forEach(e -> out.add(e.raw().getData().getData()));
      held.removeIf(e -> e.h() <= h);
      variants.removeIf(e -> e.h() <= h);
      return out;
    }
  }

  /**
   * R2-4: on random deterministic sequences (five authors, both classes, variants of three signed parts, frames of 300 B to 5 MB so
   * the places, the pools by count and by bytes and the variants place are all reached;, heights retrieved as the chain moves), the
   * indexed buffer gives the outcome of the form before the repair on every placement, and replays the same frames in the same
   * order.
   */
  @Test
  public void theIndexedBufferKeepsTheOutcomesAndTheOrder() {
    final int[] sizes = {300, 1_000_000, 3_000_000, 5_000_000};
    final Hash[] keys = {Hash.hash(Bytes.of(1)), Hash.hash(Bytes.of(2)), Hash.hash(Bytes.of(3))};
    long placements = 0;
    long evictedOrRefused = 0;
    for (final long seed : new long[] {20261104L, 99L}) {
      final Random rnd = new Random(seed);
      long height = N;
      final AereFutureMessageBuffer buf = new AereFutureMessageBuffer(10, 40, height, (h, m) -> {});
      final Reference ref = new Reference(40, height);
      for (int op = 0; op < 1000; op++) {
        if (rnd.nextDouble() < 0.95) {
          final long h = height + 1 + rnd.nextInt(11);
          final int salt = rnd.nextInt(3000);
          final QbftMessage m = raw(QbftV1.COMMIT, salt, sizes[salt % sizes.length]);
          final Address a = author(rnd.nextInt(5));
          final int env = rnd.nextInt(4) == 0 ? AereEnvelopeClass.FOREIGN : AereEnvelopeClass.SELF;
          final Hash sk = env == AereEnvelopeClass.SELF && rnd.nextInt(3) == 0 ? keys[rnd.nextInt(3)] : null;
          final String want = ref.place(h, m, a, env, sk);
          final String got = buf.place(h, m, a, env, sk).name();
          placements++;
          if (!want.equals("HELD") && !want.equals("VARIANT_HELD")) {
            evictedOrRefused++;
          }
          assertThat(got).as("seed %s, operation %s", seed, op).isEqualTo(want);
        } else {
          height++;
          final List<Bytes> got = new ArrayList<>();
          buf.retrieveMessagesForHeight(height).forEach(m -> got.add(m.getData().getData()));
          assertThat(got).as("seed %s, operation %s: the replay of %s", seed, op, height).isEqualTo(ref.retrieve(height));
        }
      }
    }
    assertThat(placements).isGreaterThan(1700L);
    assertThat(evictedOrRefused).as("precondition: refusals and duplicates were exercised").isGreaterThan(100L);
  }
}
