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
package org.hyperledger.besu.consensus.qbft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedBlockChoiceRule;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqFinalityTags;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockCodecAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockInterfaceAdaptor;
import org.hyperledger.besu.consensus.qbft.core.messagedata.CommitMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedConsensus;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedHook;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorDigestRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorSealsRule;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;
import org.hyperledger.besu.ethereum.core.Util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.quality.Strictness;

/**
 * AERE teza Q3, proba RF1 (marcaj AERE-Q3-RF1; PROIECT-PASUL3-BLOCANTE-2026-10-01.md, sectiunile 2.2
 * si 3.2): Teorema 1 made executable. The post-quantum commit seal signs M(b) =
 * keccak(RLP["AERE-PQ-COMMIT-1", chainId, n, hash(b)]), which carries no round, and an honest QBFT
 * validator may commit the same block in two rounds and another block later. So a certificate of K
 * seals over b does not show that b was decided, for any K.
 *
 * <p>The execution, at N = 10 (Q = 7, f = 3), validators 0..8 honest, X = 9 the single bad key, height
 * 3, written as the commits it leaves behind: round 0, validators 0, 1, 2 (and X) commit p; round 1,
 * p' is proposed fresh and validator 3 locks it; round 2, p is re-proposed (the highest lock in the
 * round-change quorum) and validators 4, 5, 6 (and X) commit it; round 3, p' is re-proposed (the lock of
 * round 1 is now the highest) and validators 0..6 commit it: p' is DECIDED, p never had Q commits in one
 * round. X takes the seven seals over M(p) from those commits, adds its own, and builds the anchor A at
 * height 4 over p.
 *
 * <ul>
 *   <li>(1) control: R1 and R2 accept A over p (the fixture can express the attack; if not, the run is
 *       STRICAT, never green);
 *   <li>(2) control: a node that heard round 3 decides p' and A raises no conflict on it;
 *   <li>(3) RF1-3: a laggard that heard rounds 0 and 2 (not 3) and received p and A does not take p as
 *       its decided head;
 *   <li>(5) RF1-5: on a reader, the finalized tag (B1) never names p.
 * </ul>
 *
 * <p>(4) and (4b), the restart, need the builder's functions and live in the app module
 * (AereRoundFreeRestartTest). On the code of 2026-10-01 morning (Q3 and B1 on the anchor's PARENT, with
 * Keff >= f + 1) (3) and (5) came out RED, each with its marker (RAPORT-RF1.md). Since project 1(a)
 * (teza Q3, D-470, AERE-Q3-BUNIC) the wiring and the tags are handed the production
 * AereCertifiedDecision over this chain, the regime from H_hdr injected (the anchor at 4 is above it):
 * it answers the GRANDPARENT, block 2, on the seven seals re-verified with the real Falcon keys, so (3)
 * and (5) are expected GREEN, each followed by a control that the decision did move (D and the tag on
 * block 2), so an answer that proved nothing could not pass them.
 */
public class AereRoundFreeCertificateTest {

  private static final long CHAIN = 220_879L;
  private static final long H_EV = 3L;
  private static final long ANCHOR_HEIGHT = 4L;
  private static final int VALIDATORS = 10;
  private static final int X = 9;
  private static final int K = 7;

  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();
  private final QbftBlockInterface blockInterface =
      new QbftBlockInterfaceAdaptor(new BftBlockInterface(codec));
  private final QbftBlockCodec blockCodec = new QbftBlockCodecAdaptor(codec);
  private final PqAnchorConfig config =
      new PqAnchorConfig(
          CHAIN,
          ANCHOR_HEIGHT,
          Map.of(ANCHOR_HEIGHT, K),
          OptionalInt.empty(),
          false,
          OptionalInt.empty(),
          OptionalInt.of(4));
  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private final List<NodeKey> keys = new ArrayList<>();
  private final List<Address> validators = new ArrayList<>();
  private final List<byte[]> falconPublic = new ArrayList<>();
  private final List<SealScheme.PrivateHandle> falconPrivate = new ArrayList<>();
  private long tag;

  private Block genesis;
  private Block b1;
  private Block b2;
  private Block p;
  private Block pPrime;
  private Block anchor;
  private final List<Commit> commitsOnB2 = new ArrayList<>();
  private final List<Commit> commitsOnPRoundZero = new ArrayList<>();
  private final List<Commit> commitsOnPRoundTwo = new ArrayList<>();
  private final List<Commit> commitsOnPPrimeRoundThree = new ArrayList<>();

  /** H_hdr of this fixture: the anchor at 4 is in the regime where the header carries no ECDSA quorum. */
  private static boolean aboveHhdr(final long height) {
    return height >= ANCHOR_HEIGHT;
  }

  /** The production answer of what a stored anchor's certificate decides, over {@code chain}. */
  private Function<BlockHeader, Optional<AereDecidedHead.Decided>> decision(
      final MutableBlockchain chain) {
    return new AereCertifiedDecision(
            config, codec, registry(), h -> validators, AereRoundFreeCertificateTest::aboveHhdr, H_EV)
        .over(chain);
  }

  @TempDir Path tmp;

  @BeforeEach
  public void setUp() {
    AereDecidedHook.reset();
    PqAnchorProducer.useConfigForTesting(config);
    for (int i = 0; i < VALIDATORS; i++) {
      final NodeKey k = NodeKeyUtils.generate();
      keys.add(k);
      validators.add(Util.publicKeyToAddress(k.getPublicKey()));
      final SealScheme.GeneratedPair pair = SealSchemes.FALCON_512.generate(random);
      falconPublic.add(pair.publicRegistryForm());
      falconPrivate.add(pair.privateKey());
    }
    genesis = block(null);
    b1 = block(genesis);
    b2 = block(b1);
    p = block(b2);
    pPrime = block(b2);
    for (int i = 0; i < K; i++) {
      commitsOnB2.add(commit(i, b2, 0));
    }
    for (final int i : new int[] {0, 1, 2, X}) {
      commitsOnPRoundZero.add(commit(i, p, 0));
    }
    for (final int i : new int[] {4, 5, 6, X}) {
      commitsOnPRoundTwo.add(commit(i, p, 2));
    }
    for (int i = 0; i <= 6; i++) {
      commitsOnPPrimeRoundThree.add(commit(i, pPrime, 3));
    }
    // X's certificate: the post-quantum seals the honest commits of rounds 0 and 2 carried (X heard them), and its own
    final List<FalconSeal> certificate = new ArrayList<>();
    for (final Commit c : commitsOnPRoundZero) {
      certificate.add(c.getFalconSeal().orElseThrow());
    }
    for (final Commit c : commitsOnPRoundTwo) {
      if (!c.getAuthor().equals(validators.get(X))) {
        certificate.add(c.getFalconSeal().orElseThrow());
      }
    }
    anchor = anchorOver(p, certificate);
  }

  @AfterEach
  public void tearDown() {
    AereDecidedHook.reset();
    PqAnchorProducer.useConfigForTesting(null);
  }

  // ------------------------------------------------------------------------------------------
  // (1) control: the fixture can express the attack
  // ------------------------------------------------------------------------------------------

  @Test
  public void forgedAnchorOverTheUndecidedSiblingPassesR1AndR2() {
    final BftExtraData extra = codec.decodeRaw(anchor.getHeader().getExtraData());
    final Set<Integer> indexes = new TreeSet<>();
    for (final FalconSeal s : extra.getFalconSeals()) {
      indexes.add(s.getValidatorIndex());
    }
    assertThat(indexes)
        .as("control: the certificate carries the seals of rounds 0 (0, 1, 2) and 2 (4, 5, 6) and X's")
        .containsExactly(0, 1, 2, 4, 5, 6, X);
    assertThat(new PqAnchorDigestRule(config).validate(anchor.getHeader(), p.getHeader()))
        .as("control (1): R1 accepts the anchor over p")
        .isTrue();
    assertThat(
            new PqAnchorSealsRule(config, registry())
                .validate(anchor.getHeader(), p.getHeader(), context()))
        .as("control (1): R2 accepts the anchor over p: seven valid seals of distinct members over M(p), K = 7")
        .isTrue();
  }

  // ------------------------------------------------------------------------------------------
  // (2) control: the node that heard round 3 decides p', and the anchor over p is no conflict for it
  // ------------------------------------------------------------------------------------------

  @Test
  public void theNodeThatHeardRoundThreeDecidesTheDecidedSiblingWithoutConflict() {
    final Node decider = new Node("decider");
    decider.store(b2);
    decider.hearAll(commitsOnB2);
    decider.drain();
    assertThat(decider.head.decided().hash())
        .as("control: D = block 2, on the quorum the decider heard at the proof height")
        .isEqualTo(b2.getHash());
    decider.store(pPrime);
    decider.hearAll(commitsOnPRoundZero);
    decider.hearAll(commitsOnPRoundTwo);
    decider.drain();
    assertThat(decider.wiring.evidence().quorumFor(new QbftBlockAdaptor(p)))
        .as("control: no round holds Q commits on p (rounds 0 and 2 hold 4 each)")
        .isEmpty();
    assertThat(decider.wiring.evidence().countedAuthors(3L))
        .as("control: yet the collector counted seven distinct authors' commits on p, across rounds 0 and 2")
        .hasSize(K);
    decider.hearAll(commitsOnPPrimeRoundThree);
    decider.drain();
    assertThat(decider.head.decided().hash())
        .as("control (2): the decider decides p' on the round-3 quorum")
        .isEqualTo(pPrime.getHash());
    decider.store(p);
    decider.store(anchor);
    decider.wiring.evaluate();
    decider.drain();
    assertThat(decider.head.decided().hash())
        .as("control (2): after p and the anchor over it, D is still p'")
        .isEqualTo(pPrime.getHash());
    assertThat(decider.head.conflicts()).as("control (2): and no conflict was raised").isZero();
  }

  // ------------------------------------------------------------------------------------------
  // (3) RF1-3: the laggard
  // ------------------------------------------------------------------------------------------

  @Test
  public void aLaggardDoesNotTakeTheUndecidedSiblingFromTheCertifiedAnchor() {
    final Node laggard = new Node("laggard");
    laggard.store(b2);
    laggard.hearAll(commitsOnB2);
    laggard.hearAll(commitsOnPRoundZero);
    laggard.hearAll(commitsOnPRoundTwo);
    laggard.drain();
    assertThat(laggard.head.decided().hash())
        .as("control: the laggard decided block 2 and did not hear round 3")
        .isEqualTo(b2.getHash());
    laggard.store(p);
    laggard.drain();
    assertThat(laggard.wiring.evidence().quorumFor(new QbftBlockAdaptor(p)))
        .as("control: with p stored, still no round holds Q commits on p")
        .isEmpty();
    laggard.store(anchor);
    laggard.wiring.evaluate();
    laggard.drain();
    assertThat(laggard.head.decided().hash())
        .as(
            "RF1-3: the laggard must not take p as decided from the anchor's certificate (seven seals of"
                + " rounds 0 and 2 over M(p)) while p' is decided at round 3")
        .isNotEqualTo(p.getHash());
    assertThat(decision(laggard.chain).apply(anchor.getHeader()))
        .as("control (3): the certificate does decide something, block 2, which the laggard holds as D")
        .contains(new AereDecidedHead.Decided(2L, b2.getHash()));
  }

  // ------------------------------------------------------------------------------------------
  // (5) RF1-5: the finalized tag on a reader
  // ------------------------------------------------------------------------------------------

  @Test
  public void theFinalizedTagNeverNamesTheUndecidedSibling() {
    final MutableBlockchain reader = chain(List.of(b1, b2, pPrime));
    AerePqFinalityTags.installDecided(config, reader, decision(reader));
    assertThat(reader.getFinalized()).as("control: no tag before an anchor").isEmpty();
    reader.appendBlock(p, List.of());
    reader.appendBlock(anchor, List.of());
    assertThat(reader.getChainHeadHeader().getHash())
        .as("control: the reader follows the heavier branch p <- A")
        .isEqualTo(anchor.getHash());
    assertThat(reader.getFinalized())
        .as("RF1-5: the finalized tag must never name p, which no round decided (p' is decided)")
        .isNotEqualTo(Optional.of(p.getHash()));
    assertThat(reader.getFinalized())
        .as("control (5): the tag did move, onto block 2, the grandparent the certificate decides")
        .contains(b2.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // fixture
  // ------------------------------------------------------------------------------------------

  /** One validator with rule D: its chain (genesis, block 1), decided head, wiring. */
  private final class Node {
    private final MutableBlockchain chain;
    private final AereDecidedHead head;
    private final AereDecidedConsensus wiring;
    private final Deque<Runnable> tasks = new ArrayDeque<>();

    Node(final String name) {
      chain = chain(List.of(b1));
      final ValidatorProvider vp = mock(ValidatorProvider.class);
      when(vp.getValidatorsAtHead()).thenReturn(validators);
      when(vp.getValidatorsAfterBlock(any())).thenReturn(validators);
      when(vp.getValidatorsForBlock(any())).thenReturn(validators);
      final Path dir;
      try {
        dir = Files.createTempDirectory(tmp, name);
      } catch (final IOException e) {
        throw new IllegalStateException(e);
      }
      head = new AereDecidedHead(chain, H_EV, dir.resolve(AereDecidedHead.FILE_NAME), 256, m -> {});
      AereDecidedBlockChoiceRule.install(chain, head);
      head.restore(List.of());
      wiring =
          AereDecidedChainView.install(
              chain,
              head,
              vp,
              blockInterface,
              mock(ValidatorMulticaster.class),
              h -> {},
              config::anchorAppliesAt,
              decision(chain),
              null,
              chain::getChainHeadBlockNumber,
              b -> 100L,
              tasks::add,
              Clock.fixed(Instant.ofEpochMilli(1_000_000L), ZoneOffset.UTC));
    }

    void store(final Block b) {
      chain.appendBlock(b, List.of());
    }

    void hearAll(final List<Commit> commits) {
      for (final Commit c : commits) {
        wiring.observe(c, () -> CommitMessageData.create(c));
      }
    }

    void drain() {
      Runnable r;
      while ((r = tasks.poll()) != null) {
        r.run();
      }
    }
  }

  /** Index i bound to validator i, verified by the real Falcon-512 scheme with validator i's key. */
  private PqSignerRegistry registry() {
    return new PqSignerRegistry() {
      @Override
      public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
        return addressForIndexAtOwnHead(blockNumber, validatorIndex);
      }

      @Override
      public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
        return validatorIndex >= 0 && validatorIndex < VALIDATORS
            ? validators.get(validatorIndex)
            : null;
      }

      @Override
      public boolean verifyAtHistoric(
          final long blockNumber,
          final int validatorIndex,
          final Bytes message,
          final Bytes signature) {
        return verifyAtOwnHead(blockNumber, validatorIndex, message, signature);
      }

      @Override
      public boolean verifyAtOwnHead(
          final long blockNumber,
          final int validatorIndex,
          final Bytes message,
          final Bytes signature) {
        return validatorIndex >= 0
            && validatorIndex < VALIDATORS
            && SealSchemes.FALCON_512.verifyRaw(
                falconPublic.get(validatorIndex), message.toArray(), signature.toArray());
      }
    };
  }

  private ProtocolContext context() {
    final ValidatorProvider vp =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(vp.getValidatorsForBlock(any())).thenReturn(validators);
    when(vp.getValidatorsAfterBlock(any())).thenReturn(validators);
    final BftContext bft = mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bft.getValidatorProvider()).thenReturn(vp);
    when(bft.as(any())).thenReturn(bft);
    return new ProtocolContext.Builder().withConsensusContext(bft).build();
  }

  /**
   * Validator {@code who}'s commit on {@code b} at {@code round}, on the emitter's path (QbftRound):
   * the ECDSA commit seal over the round's commit hash, the Falcon seal over
   * PqAnchorProducer.commitSealMessage (the anchor form from height 3, the round-0 hash).
   */
  private Commit commit(final int who, final Block b, final int round) {
    final QbftBlock qb = new QbftBlockAdaptor(b);
    final Hash commitHash = blockInterface.replaceRoundForCommitBlock(qb, round).getHash();
    final SECPSignature ecdsa = keys.get(who).sign(Bytes32.wrap(commitHash.getBytes()));
    final Bytes32 pqMessage =
        PqAnchorProducer.commitSealMessage(
            b.getHeader().getNumber(),
            () -> blockInterface.replaceRoundForCommitBlock(qb, 0).getHash().getBytes(),
            commitHash,
            round).orElseThrow();
    final byte[] signature =
        SealSchemes.FALCON_512.sign(falconPrivate.get(who), pqMessage.toArray()).orElseThrow();
    return new MessageFactory(keys.get(who), blockCodec)
        .createCommit(
            new ConsensusRoundIdentifier(b.getHeader().getNumber(), round),
            commitHash,
            ecdsa,
            Optional.of(new FalconSeal(who, Bytes.wrap(signature))));
  }

  private MutableBlockchain chain(final List<Block> blocks) {
    final MutableBlockchain chain =
        InMemoryKeyValueStorageProvider.createInMemoryBlockchain(
            genesis, BftBlockHeaderFunctions.forOnchainBlock(codec));
    for (final Block b : blocks) {
      chain.appendBlock(b, List.of());
    }
    return chain;
  }

  /** A block with real QBFT extra data (the ten validators, round 0, a distinct vanity tag). */
  private Block block(final Block parent) {
    tag++;
    final BftExtraData extra =
        new BftExtraData(
            Bytes32.leftPad(Bytes.ofUnsignedLong(tag)), List.of(), Optional.empty(), 0, validators);
    return new Block(header(parent, extra, validators.get(0)), BlockBody.empty());
  }

  /** X's anchor over {@code parent}: the certificate, sorted, and its digest in vanityData (R1's form). */
  private Block anchorOver(final Block parent, final List<FalconSeal> certificate) {
    final List<FalconSeal> sorted = PqAnchor.sortedByIndex(certificate);
    final Bytes32 digest =
        PqAnchor.anchorDigest(
            CHAIN, parent.getHeader().getNumber(), parent.getHash().getBytes(), sorted);
    final BftExtraData extra =
        new BftExtraData(digest, List.of(), Optional.empty(), X, validators, sorted, java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND);
    return new Block(header(parent, extra, validators.get(X)), BlockBody.empty());
  }

  private BlockHeader header(final Block parent, final BftExtraData extra, final Address coinbase) {
    final long number = parent == null ? 0L : parent.getHeader().getNumber() + 1;
    return new BlockHeaderTestFixture()
        .number(number)
        .parentHash(parent == null ? Hash.ZERO : parent.getHash())
        .difficulty(Difficulty.ONE)
        .extraData(codec.encode(extra))
        .timestamp(number)
        .coinbase(coinbase)
        .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(codec))
        .buildHeader();
  }
}
