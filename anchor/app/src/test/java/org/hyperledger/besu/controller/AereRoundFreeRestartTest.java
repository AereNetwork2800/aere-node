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
package org.hyperledger.besu.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.LongPredicate;
import java.util.function.Predicate;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE teza Q3, proba RF1, the restart half (marcaj AERE-Q3-RF1; PROIECT-PASUL3-BLOCANTE-2026-10-01.md,
 * sectiunile 3.1 and 4.1). In the execution of AereRoundFreeCertificateTest (N = 10, X = 9 the single bad
 * key) p collected seven round-free seals over M(p) = keccak(RLP["AERE-PQ-COMMIT-1", chainId, n, hash(p)])
 * in rounds 0 and 2 and was never decided, while its sibling p' was decided at round 3.
 *
 * <p>The node L: D = block 2 durable (Q1), it heard rounds 0 and 2 of height 3 (so its seal cache holds
 * the seven seals over M(p)), it did not hear round 3, and X sent it p (and, in (4), the anchor A over p,
 * whose B1 tag of the morning of 2026-10-01 named p). Then L restarts, through the builder's own
 * functions (AereD412DecidedWiring.installHead, finalizedProves, certifiedDecision).
 *
 * <ul>
 *   <li>(4) RF1-4: the restart does not take p from the finalized tag;
 *   <li>(4b) RF1-4b: the restart does not take p from the round-free seals it holds;
 *   <li>control: the production decision of A, from H_hdr, is block 2 (the grandparent), and below H_hdr
 *       it is p (the parent): the fixture is in the regime the claim is about.
 * </ul>
 *
 * <p>On the code of 2026-10-01 morning (4) and (4b) came out RED with their markers (RAPORT-RF1.md): the
 * restart took p through the Keff guard and through {@code sealedHeadEvidence}. Since project 1(a) and
 * step 1 of 2(c) (teza Q3, D-470) the tag counts only when it is what a canonical anchor's certificate
 * decides, and the seal evidence is gone, so (4) and (4b) are expected GREEN, each with a control that
 * the fixture still expresses the attack (the tag on p, the seven seals over p in the cache).
 */
public class AereRoundFreeRestartTest {

  private static final long CHAIN = 220_879L;
  private static final long H_EV = 3L;
  private static final long ANCHOR_HEIGHT = 4L;
  private static final int VALIDATORS = 10;
  private static final int X = 9;
  private static final int K = 7;

  @TempDir Path tmp;

  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();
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
  private final List<Address> validators = new ArrayList<>();
  private final List<byte[]> falconPublic = new ArrayList<>();
  private final List<SealScheme.PrivateHandle> falconPrivate = new ArrayList<>();
  private final List<FalconSeal> sealsOverP = new ArrayList<>();
  private long tag;

  private Block genesis;
  private Block b1;
  private Block b2;
  private Block p;
  private Block anchor;

  @BeforeEach
  public void setUp() {
    PqAnchorProducer.useConfigForTesting(config);
    PqSealCache.instance().clear();
    for (int i = 0; i < VALIDATORS; i++) {
      validators.add(Address.fromHexString("0x" + "0".repeat(38) + "a" + i));
      final SealScheme.GeneratedPair pair = SealSchemes.FALCON_512.generate(random);
      falconPublic.add(pair.publicRegistryForm());
      falconPrivate.add(pair.privateKey());
    }
    genesis = block(null);
    b1 = block(genesis);
    b2 = block(b1);
    p = block(b2);
    // the seals over M(p) of rounds 0 (0, 1, 2), 2 (4, 5, 6) and X's: one message, whatever the round
    final Bytes32 message = PqAnchor.commitMessage(CHAIN, p.getHeader().getNumber(), p.getHash().getBytes());
    for (final int i : new int[] {0, 1, 2, 4, 5, 6, X}) {
      final byte[] signature =
          SealSchemes.FALCON_512.sign(falconPrivate.get(i), message.toArray()).orElseThrow();
      sealsOverP.add(new FalconSeal(i, Bytes.wrap(signature)));
    }
    anchor = anchorOver(p, sealsOverP);
  }

  @AfterEach
  public void tearDown() {
    PqAnchorProducer.useConfigForTesting(null);
    PqSealCache.instance().clear();
  }

  /** H_hdr of this fixture: the anchor at 4 is in the regime where the header carries no ECDSA quorum. */
  private static boolean aboveHhdr(final long height) {
    return height >= ANCHOR_HEIGHT;
  }

  /** The builder's decision, with this fixture's registry and H_hdr. */
  private AereCertifiedDecision decision(final LongPredicate headerSealActive) {
    return AereD412DecidedWiring.certifiedDecision(
        config, codec, validatorProvider(), H_EV, registry(), headerSealActive);
  }

  @Test
  public void controlTheProductionDecisionOfTheForgedAnchorIsTheGrandparent() {
    final MutableBlockchain chain = chain();
    chain.appendBlock(p, List.of());
    chain.appendBlock(anchor, List.of());
    assertThat(decision(AereRoundFreeRestartTest::aboveHhdr).decidedBy(chain, anchor.getHeader()))
        .as("control: from H_hdr the builder's decision of the anchor over p is block 2, its grandparent")
        .contains(new AereDecidedHead.Decided(2L, b2.getHash()));
    assertThat(decision(h -> false).decidedBy(chain, anchor.getHeader()))
        .as("control: below H_hdr (an ECDSA quorum of one round in the anchor's header) it is p, its parent")
        .contains(new AereDecidedHead.Decided(3L, p.getHash()));
  }

  @Test
  public void aRestartDoesNotTakeTheUndecidedSiblingFromTheFinalizedTag() {
    final MutableBlockchain chain = chain();
    final Path dir = tmp.resolve("finalized");
    final Predicate<BlockHeader> proves =
        AereD412DecidedWiring.finalizedProves(
            chain, config, decision(AereRoundFreeRestartTest::aboveHhdr));
    final AereDecidedHead first =
        AereD412DecidedWiring.installHead(chain, H_EV, true, dir, m -> {}, proves).orElseThrow();
    assertThat(first.advance(b2.getHash(), AereDecidedHead.Proof.Q1))
        .as("control: D = block 2, durable")
        .isEqualTo(AereDecidedHead.Outcome.ADVANCED);
    chain.appendBlock(p, List.of());
    chain.appendBlock(anchor, List.of());
    assertThat(chain.getChainHeadHeader().getHash())
        .as("control: L adopted p and the anchor over it (extensions of its decided head)")
        .isEqualTo(anchor.getHash());
    // the tag on p, as B1 set it until 2026-10-01 (the parent of the canonical certified anchor)
    chain.setFinalized(p.getHash());
    final AereDecidedHead restarted =
        AereD412DecidedWiring.installHead(chain, H_EV, true, dir, m -> {}, proves).orElseThrow();
    assertThat(restarted.decided().hash())
        .as(
            "RF1-4: the restart must not take p as decided from the finalized tag (its anchor carries seven"
                + " round-free seals over M(p)); p' is the decided block at height 3")
        .isNotEqualTo(p.getHash());
    assertThat(proves.test(b2.getHeader()))
        .as("control (4): the guard does take the block the anchor's certificate decides, block 2")
        .isTrue();
  }

  @Test
  public void aRestartDoesNotTakeTheUndecidedSiblingFromRoundFreeSeals() {
    final MutableBlockchain chain = chain();
    final Path dir = tmp.resolve("seals");
    final AereDecidedHead first =
        AereD412DecidedWiring.installHead(chain, H_EV, true, dir, m -> {}, f -> false).orElseThrow();
    assertThat(first.advance(b2.getHash(), AereDecidedHead.Proof.Q1))
        .as("control: D = block 2, durable")
        .isEqualTo(AereDecidedHead.Outcome.ADVANCED);
    chain.appendBlock(p, List.of());
    assertThat(chain.getChainHeadHeader().getHash())
        .as("control: L adopted p (an extension of its decided head)")
        .isEqualTo(p.getHash());
    // the seven seals over M(p) that L heard in rounds 0 and 2, in the node's own seal cache (where the seal
    // file restores them at a restart, and where sealedHeadEvidence read them until 2026-10-01)
    PqSealCache.instance().record(p.getHeader().getNumber(), p.getHash(), 0, sealsOverP);
    assertThat(PqSealCache.instance().sealsFor(p.getHeader().getNumber(), p.getHash(), 0))
        .as("control (4b): at the restart the cache holds the seven seals over p, a quorum of ten")
        .hasSize(K);
    final AereDecidedHead restarted =
        AereD412DecidedWiring.installHead(chain, H_EV, true, dir, m -> {}, f -> false).orElseThrow();
    assertThat(restarted.decided().hash())
        .as(
            "RF1-4b: the restart must not take p as decided from the seven seals over M(p) it restored"
                + " (rounds 0 and 2, no round decided p); p' is the decided block at height 3")
        .isNotEqualTo(p.getHash());
    assertThat(restarted.decided().hash())
        .as("control (4b): the restart keeps the durable D, block 2")
        .isEqualTo(b2.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // fixture
  // ------------------------------------------------------------------------------------------

  private ValidatorProvider validatorProvider() {
    final ValidatorProvider vp = mock(ValidatorProvider.class);
    when(vp.getValidatorsAtHead()).thenReturn(validators);
    when(vp.getValidatorsAfterBlock(any())).thenReturn(validators);
    when(vp.getValidatorsForBlock(any())).thenReturn(validators);
    return vp;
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

  /** L's chain before X's blocks: genesis, 1, 2. */
  private MutableBlockchain chain() {
    final MutableBlockchain chain =
        InMemoryKeyValueStorageProvider.createInMemoryBlockchain(
            genesis, BftBlockHeaderFunctions.forOnchainBlock(codec));
    chain.appendBlock(b1, List.of());
    chain.appendBlock(b2, List.of());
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

  /** X's anchor over {@code parent}: the certificate, sorted, and its digest in vanityData. */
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
