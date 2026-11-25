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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.payload.ProposalPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftNewChainHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), package E11 (written 2026-11-11; AIP-22 draft 33, 10.8 "Today, above H_fin" and proof 10.11 (10)): the
 * Falcon-512 verifications per received message, COUNTED on the receive path of the Besu-derived controller (decoder, consumers,
 * the future buffer and its replay), per type and per path, with the real Falcon-512 keys and the real v3 identity of {@link
 * AereD412Fixture} (N = 4, H_fin = 20), H_e = 40, chain head 40, height in progress 41. Every verification goes through the one
 * verifier the controller's decoder uses ({@link AerePqFinality#install}), here wrapped by a counter, so the figure is the number of
 * Falcon-512 verifications, not of calls of any wrapper.
 *
 * <p>Each scenario writes its count to {@code build/aere-e11-count.tsv} BEFORE it asserts, so the same class run on the binary of
 * today (main, before E11) gives today's figures (10.8 "The exact figure per path is NEMASURAT until proof (10)") and run with E11
 * gives the new ones; the assertions are the budget of E11 (memo off: at most one verification per seal and carrier, the outer
 * seals once across arrival, holding and replay, nested seals only by the engine at the height in progress, nothing for a message
 * outside every window or refused by a cheap check of steps 1-4).
 */
public class AereE11CountTest {

  private static final long H_E = 40L;
  private static final long HEAD = 40L;
  private static final long H = 41L;
  private static final ECodec CODEC = new ECodec();
  private static final Path OUT = Path.of("build", "aere-e11-count.tsv");

  private AereD412Fixture fx;
  private final AtomicLong verifications = new AtomicLong();
  private final AtomicLong headNumber = new AtomicLong(HEAD);
  private BaseQbftBlockHeightManager hm41;
  private BaseQbftBlockHeightManager hm42;

  @BeforeEach
  public void setUp() {
    AereDecidedHook.reset();
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    AerePqEcdsaFree.install(H_E);
    AerePqFinality.install(AereD412Fixture.H_FIN, AereD412Fixture.CHAIN, this::counted);
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> false);
    verifications.set(0L);
    headNumber.set(HEAD);
  }

  @AfterEach
  public void tearDown() {
    AerePqEcdsaFree.uninstall();
    PqCommitEnforcement.useGrammarExtrasForTesting(null);
    AereD412Fixture.uninstallAll();
    AereDecidedHook.reset();
  }

  // ------------------------------------------------------------------------------------- the carrier of the height in progress

  @Test
  public void aPrepareOfTheHeightInProgress() {
    final QbftController c = controller();
    final long n = arrive(c, QbftV1.PREPARE, prepare(2, H, 1, block(H, 1).getHash()));
    record("prepare", "current", n);
    assertThat(n).isEqualTo(1L);
  }

  @Test
  public void aCommitOfTheHeightInProgress() {
    final QbftController c = controller();
    final long n = arrive(c, QbftV1.COMMIT, commit(1, H, 1, block(H, 1).getHash()));
    record("commit", "current", n);
    assertThat(n).isEqualTo(1L);
  }

  @Test
  public void aBareRoundChangeOfTheHeightInProgress() {
    final QbftController c = controller();
    final long n = arrive(c, QbftV1.ROUND_CHANGE, roundChange(3, H, 1, Optional.empty(), List.of()));
    record("roundchange-bare", "current", n);
    assertThat(n).isEqualTo(2L);
  }

  @Test
  public void aPreparedRoundChangeOfTheHeightInProgress() {
    final QbftController c = controller();
    final EBlock b = block(H, 7);
    final long n = arrive(c, QbftV1.ROUND_CHANGE, roundChange(3, H, 2, Optional.of(b), prepares(H, 1, b.getHash(), 0, 1, 2)));
    record("roundchange-prepared-3", "current", n);
    // the wire seal, ROUNDCHANGE-1, and each nested PREPARE-1 once (the engine of the height in progress)
    assertThat(n).isEqualTo(5L);
  }

  @Test
  public void aRoundZeroProposalOfTheHeightInProgress() {
    final QbftController c = controller();
    final long n = arrive(c, QbftV1.PROPOSAL, proposal(0, H, 0, block(H, 3), List.of(), List.of()));
    record("proposal-r0", "current", n);
    assertThat(n).isEqualTo(2L);
  }

  @Test
  public void aRoundTwoProposalWithItsCertificateOfTheHeightInProgress() {
    final QbftController c = controller();
    final long n = arrive(c, QbftV1.PROPOSAL, roundTwoProposal(H, 0));
    record("proposal-r2-3rc-3prep", "current", n);
    assertThat(n).isEqualTo(8L);
  }

  // ------------------------------------------------------------------------------------- held and replayed (the future buffer)

  @Test
  public void aRoundZeroProposalOfTheNextHeightIsVerifiedOnceAcrossArrivalAndReplay() {
    final QbftController c = controller();
    final long arrival = arrive(c, QbftV1.PROPOSAL, proposal(1, H + 1, 0, block(H + 1, 3), List.of(), List.of()));
    final long replay = startNextHeight(c);
    record("proposal-r0", "future-arrival", arrival);
    record("proposal-r0", "future-replay", replay);
    record("proposal-r0", "future-total", arrival + replay);
    assertThat(arrival + replay).isEqualTo(2L);
  }

  @Test
  public void aPreparedRoundChangeOfTheNextHeightVerifiesItsNestedSealsOnlyWhenTheHeightStarts() {
    final QbftController c = controller();
    final EBlock b = block(H + 1, 7);
    final long arrival =
        arrive(c, QbftV1.ROUND_CHANGE, roundChange(3, H + 1, 2, Optional.of(b), prepares(H + 1, 1, b.getHash(), 0, 1, 2)));
    final long replay = startNextHeight(c);
    record("roundchange-prepared-3", "future-arrival", arrival);
    record("roundchange-prepared-3", "future-replay", replay);
    record("roundchange-prepared-3", "future-total", arrival + replay);
    assertThat(arrival).isEqualTo(2L);
    assertThat(arrival + replay).isEqualTo(5L);
  }

  @Test
  public void aRoundTwoProposalOfTheNextHeightIsVerifiedOncePerSeal() {
    final QbftController c = controller();
    final long arrival = arrive(c, QbftV1.PROPOSAL, roundTwoProposal(H + 1, 1));
    final long replay = startNextHeight(c);
    record("proposal-r2-3rc-3prep", "future-arrival", arrival);
    record("proposal-r2-3rc-3prep", "future-replay", replay);
    record("proposal-r2-3rc-3prep", "future-total", arrival + replay);
    assertThat(arrival).isEqualTo(2L);
    assertThat(arrival + replay).isEqualTo(8L);
  }

  // ------------------------------------------------------------------------------------- refused cheaply, or not at all

  @Test
  public void aForgedWireSealCostsOneVerification() {
    final QbftController c = controller();
    final Bytes forged = AereWireSeal.withSlot(QbftV1.COMMIT, commitOuter(1, H, 1, block(H, 1).getHash()), Bytes.repeat((byte) 5, 600));
    final long n = arrive(c, QbftV1.COMMIT, forged);
    record("commit-forged-wire", "current", n);
    assertThat(n).isEqualTo(1L);
  }

  @Test
  public void aCarrierOutsideEveryWindowCostsNoVerification() {
    final QbftController c = controller();
    final long n = arrive(c, QbftV1.PROPOSAL, proposal(0, H + 20, 0, block(H + 20, 3), List.of(), List.of()));
    record("proposal-r0", "outside-every-window", n);
    assertThat(n).isZero();
  }

  @Test
  public void aRepeatedIndexAmongTheRoundChangesOfAProposalCostsNoVerification() {
    final QbftController c = controller();
    final EBlock b = block(H, 7);
    final List<Bytes> rcs =
        List.of(
            nestedRoundChange(1, H, 2, Optional.of(new PreparedRoundMetadata(b.getHash(), 1))),
            nestedRoundChange(1, H, 2, Optional.empty()),
            nestedRoundChange(2, H, 2, Optional.empty()));
    final long n = arrive(c, QbftV1.PROPOSAL, proposal(0, H, 2, b, rcs, prepares(H, 1, b.getHash(), 0, 1, 2)));
    record("proposal-r2-repeated-index", "current", n);
    assertThat(n).isZero();
  }

  @Test
  public void aNestedRoundChangeOfAnotherRoundCostsNoVerification() {
    final QbftController c = controller();
    final EBlock b = block(H, 7);
    final List<Bytes> rcs =
        List.of(
            nestedRoundChange(1, H, 2, Optional.of(new PreparedRoundMetadata(b.getHash(), 1))),
            nestedRoundChange(2, H, 3, Optional.empty()),
            nestedRoundChange(3, H, 2, Optional.empty()));
    final long n = arrive(c, QbftV1.PROPOSAL, proposal(0, H, 2, b, rcs, prepares(H, 1, b.getHash(), 0, 1, 2)));
    record("proposal-r2-nested-other-round", "current", n);
    assertThat(n).isZero();
  }

  // ------------------------------------------------------------------------------------- the controller and its height start

  private QbftController controller() {
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
    hm41 = mock(BaseQbftBlockHeightManager.class);
    hm42 = mock(BaseQbftBlockHeightManager.class);
    final QbftBlockHeader head = header(HEAD, Hash.ZERO);
    final QbftBlockHeightManagerFactory factoryOfManagers = mock(QbftBlockHeightManagerFactory.class);
    when(blockchain.getChainHeadHeader()).thenReturn(head);
    when(blockchain.getChainHeadBlockNumber()).thenAnswer(inv -> headNumber.get());
    when(factoryOfManagers.create(any())).thenReturn(hm41, hm42);
    when(hm41.getChainHeight()).thenReturn(H);
    when(hm41.getParentBlockHeader()).thenReturn(head);
    when(hm42.getChainHeight()).thenReturn(H + 1);
    when(finalState.getValidators()).thenReturn(fx.addresses(0, 1, 2, 3));
    when(finalState.isLocalNodeValidator()).thenReturn(true);
    final QbftController c =
        new QbftController(
            blockchain,
            finalState,
            factoryOfManagers,
            mock(QbftGossiper.class),
            new MessageTracker(100),
            new AereFutureMessageBuffer(10, 1000, HEAD, (h, msg) -> {}),
            CODEC);
    c.start();
    return c;
  }

  /** The verifications the controller spends on one frame, whatever it does with it (a refusal thrown to the loop included). */
  private long arrive(final QbftController c, final int code, final Bytes data) {
    final long before = verifications.get();
    final RawMessage m = new RawMessage(code, data);
    final QbftMessage msg = () -> m;
    final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
    when(e.getMessage()).thenReturn(msg);
    try {
      c.handleMessageEvent(e);
    } catch (final RuntimeException refused) {
      // a refusal thrown to the processor's loop, as today's decoder does: counted all the same
    }
    return verifications.get() - before;
  }

  /** Height 42 starts (block 41 is the new head): the verifications the replay of the held messages spends. */
  private long startNextHeight(final QbftController c) {
    final long before = verifications.get();
    headNumber.set(H);
    try {
      c.handleNewBlockEvent(new QbftNewChainHead(header(H, Hash.hash(Bytes.of(4, 1)))));
    } catch (final RuntimeException refused) {
      // counted all the same
    }
    return verifications.get() - before;
  }

  private boolean counted(final long h, final int i, final Bytes msg, final Bytes sig) {
    verifications.incrementAndGet();
    return AerePqIdentity.v3KeyAt(h, i, "falcon-512")
        .map(k -> SealSchemes.FALCON_512.verifyRaw(k, msg.toArrayUnsafe(), sig.toArrayUnsafe()))
        .orElse(false);
  }

  private static void record(final String type, final String path, final long n) {
    try {
      Files.createDirectories(OUT.getParent());
      Files.writeString(
          OUT,
          type + "\t" + path + "\t" + n + "\n",
          StandardCharsets.UTF_8,
          StandardOpenOption.CREATE,
          StandardOpenOption.APPEND);
    } catch (final IOException e) {
      throw new IllegalStateException("the count could not be written", e);
    }
  }

  private static QbftBlockHeader header(final long n, final Hash hash) {
    final QbftBlockHeader h = mock(QbftBlockHeader.class);
    when(h.getNumber()).thenReturn(n);
    when(h.getHash()).thenReturn(hash);
    return h;
  }

  // ------------------------------------------------------------------------------------- messages, as the emitter of 10.7 builds them

  private static EBlock block(final long n, final int salt) {
    return new EBlock(n, Bytes.of(salt, salt));
  }

  /** A round-2 proposal of row {@code proposer} re-proposing the value prepared at round 1, with three round changes and three prepares. */
  private Bytes roundTwoProposal(final long h, final int proposer) {
    final EBlock b = block(h, 7);
    final List<Bytes> rcs =
        List.of(
            nestedRoundChange(1, h, 2, Optional.of(new PreparedRoundMetadata(b.getHash(), 1))),
            nestedRoundChange(2, h, 2, Optional.empty()),
            nestedRoundChange(3, h, 2, Optional.empty()));
    return proposal(proposer, h, 2, b, rcs, prepares(h, 1, b.getHash(), 0, 1, 2));
  }

  private Bytes prepare(final int signer, final long h, final int round, final Hash digest) {
    return signedData(preparePayload(signer, h, round, digest), AereWireSeal.ZERO_SLOT);
  }

  private List<Bytes> prepares(final long h, final int round, final Hash digest, final int... signers) {
    final List<Bytes> out = new ArrayList<>();
    for (final int s : signers) {
      out.add(prepare(s, h, round, digest));
    }
    return out;
  }

  private Bytes preparePayload(final int signer, final long h, final int round, final Hash digest) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 msg = new PreparePayload(r, digest, Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return new PreparePayload(r, digest, Optional.of(fx.falconSeal(signer, signer, msg))).encoded();
  }

  private Bytes commit(final int signer, final long h, final int round, final Hash digest) {
    return wireSealed(QbftV1.COMMIT, commitOuter(signer, h, round, digest), signer);
  }

  /** The commit of 10.7 with its slot still empty: the zero commit seal field, the Falcon-512 seal naming the row. */
  private Bytes commitOuter(final int signer, final long h, final int round, final Hash digest) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 msg = new PreparePayload(r, digest, Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    final Bytes payload =
        new CommitPayload(r, digest, CommitPayload.ZERO_COMMIT_SEAL, Optional.of(fx.falconSeal(signer, signer, msg)), List.of())
            .encoded();
    return signedData(payload, Bytes.EMPTY);
  }

  private Bytes roundChangePayload(final int signer, final long h, final int round, final Optional<PreparedRoundMetadata> meta) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 msg = new RoundChangePayload(r, meta, Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return new RoundChangePayload(r, meta, Optional.of(fx.falconSeal(signer, signer, msg))).encoded();
  }

  private Bytes nestedRoundChange(final int signer, final long h, final int round, final Optional<PreparedRoundMetadata> meta) {
    return signedData(roundChangePayload(signer, h, round, meta), AereWireSeal.ZERO_SLOT);
  }

  private Bytes roundChange(
      final int signer, final long h, final int round, final Optional<EBlock> prepared, final List<Bytes> nestedPrepares) {
    final Optional<PreparedRoundMetadata> meta =
        prepared.map(b -> new PreparedRoundMetadata(b.getHash(), round - 1));
    final Bytes payload = roundChangePayload(signer, h, round, meta);
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(signedData(payload, Bytes.EMPTY));
    if (prepared.isPresent()) {
      CODEC.writeTo(prepared.get(), o);
    } else {
      o.writeEmptyList();
    }
    o.writeBytes(Bytes.EMPTY);
    o.startList();
    for (final Bytes p : nestedPrepares) {
      o.writeRaw(p);
    }
    o.endList();
    o.endList();
    return wireSealed(QbftV1.ROUND_CHANGE, o.encoded(), signer);
  }

  private Bytes proposal(
      final int signer,
      final long h,
      final int round,
      final EBlock b,
      final List<Bytes> roundChanges,
      final List<Bytes> nestedPrepares) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 msg =
        new ProposalPayload(r, b, CODEC, Optional.empty(), Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    final Bytes payload =
        new ProposalPayload(r, b, CODEC, Optional.empty(), Optional.of(fx.falconSeal(signer, signer, msg))).encoded();
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(signedData(payload, Bytes.EMPTY));
    o.startList();
    o.startList();
    for (final Bytes rc : roundChanges) {
      o.writeRaw(rc);
    }
    o.endList();
    o.startList();
    for (final Bytes p : nestedPrepares) {
      o.writeRaw(p);
    }
    o.endList();
    o.endList();
    o.endList();
    return wireSealed(QbftV1.PROPOSAL, o.encoded(), signer);
  }

  /** The emitter's two steps (10.7): E of the message with an empty slot, WIRE-1, the Falcon-512 seal of {@code signer} in the slot. */
  private Bytes wireSealed(final int code, final Bytes outerEmptySlot, final int signer) {
    final Bytes e = AereWireSeal.e(code, outerEmptySlot);
    final Bytes32 w = AereWireSeal.wire1(AereD412Fixture.CHAIN, code, e);
    return AereWireSeal.withSlot(code, outerEmptySlot, fx.falconSeal(signer, signer, w).getSignature());
  }

  private static Bytes signedData(final Bytes payload, final Bytes slot) {
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(payload);
    o.writeBytes(slot);
    o.endList();
    return o.encoded();
  }

  /** A block of a height and a content, hashed on both. */
  private static final class EBlock implements QbftBlock {
    private final long number;
    private final Bytes content;
    private final Hash hash;

    EBlock(final long number, final Bytes content) {
      this.number = number;
      this.content = content;
      this.hash = Hash.hash(Bytes.concatenate(Bytes.ofUnsignedLong(number), content));
    }

    @Override
    public QbftBlockHeader getHeader() {
      final EBlock self = this;
      return new QbftBlockHeader() {
        @Override
        public long getNumber() {
          return self.number;
        }

        @Override
        public long getTimestamp() {
          return 0L;
        }

        @Override
        public Address getCoinbase() {
          return Address.ZERO;
        }

        @Override
        public Hash getHash() {
          return self.hash;
        }

        @SuppressWarnings("MissingOverride")
        public Hash getParentHash() {
          return Hash.ZERO;
        }
      };
    }

    @Override
    public boolean isEmpty() {
      return true;
    }

    @Override
    public Hash getHash() {
      return hash;
    }
  }

  /** The codec of {@link EBlock}: [number, content]. */
  private static final class ECodec implements QbftBlockCodec {
    @Override
    public QbftBlock readFrom(final RLPInput in) {
      in.enterList();
      final long n = in.readLongScalar();
      final Bytes c = in.readBytes();
      in.leaveList();
      return new EBlock(n, c);
    }

    @Override
    public void writeTo(final QbftBlock block, final RLPOutput out) {
      final EBlock e = (EBlock) block;
      out.startList();
      out.writeLongScalar(e.number);
      out.writeBytes(e.content);
      out.endList();
    }
  }
}
