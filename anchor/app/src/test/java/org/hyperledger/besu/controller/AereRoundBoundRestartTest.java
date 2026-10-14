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
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV2;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV3;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqSealStore;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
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

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.LongPredicate;
import java.util.function.Predicate;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE 1(b), D-470, pasul 5 (2026-10-02): the restart half of RF1 REDONE ON THE NEW FORM (project 5.4, marker
 * AERE-Q3-RF1-V3; the round-free original is {@link AereRoundFreeRestartTest}). The execution: N = 10, X = 9; at height 3
 * the seals over p are of rounds 0 (0, 1, 2, X) and 2 (4, 5, 6, X), now over M_0(p) and M_2(p) (H_r = 4), and p' was
 * decided at round 3. The node L durably decided block 2, heard rounds 0 and 2 (not 3), adopted p and X's anchor over it
 * (the v3 that carries all seven members under round 2), and restarts through the builder's own functions
 * (AereD412DecidedWiring.installHead, finalizedProves, certifiedDecision).
 *
 * <ul>
 *   <li>the restart does not take p from the finalized tag: the guard asks what a canonical anchor's certificate decides,
 *       and from H_r that is never p for X's certificate (four members of one round at most);
 *   <li>both from H_hdr and BELOW it (the regime of 2800 at H_r, where the old rule named p through the ECDSA branch);
 *   <li>the restart from the SEALSTORE-2 head file does not take p: the file is restored (rounds 0 and 2, four rows each,
 *       re-verified over their own M_r, seven distinct members over p), and the decided head it installs is still the
 *       durable block 2.
 * </ul>
 */
public class AereRoundBoundRestartTest {

  private static final long CHAIN = 220_893L;
  private static final long ANCHOR_BLOCK = 2L;
  private static final long V2 = 3L;
  private static final long HR = 4L;
  private static final long H_EV = 3L;
  private static final int VALIDATORS = 10;
  private static final int X = 9;
  private static final int K = 7;
  private static final byte FALCON = SealSchemes.FALCON_512.wireId();

  @TempDir Path tmp;

  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();
  private final PqAnchorConfig config =
      new PqAnchorConfig(
              CHAIN, ANCHOR_BLOCK, Map.of(ANCHOR_BLOCK, K), OptionalInt.empty(), false, OptionalInt.empty(), OptionalInt.empty())
          .withAnchorV2Block(V2)
          .withCommitRoundBlock(HR);
  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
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
  private Block honestAnchor;
  private final List<FalconSeal> roundZero = new ArrayList<>();
  private final List<FalconSeal> roundTwo = new ArrayList<>();

  @BeforeEach
  public void setUp() {
    PqAnchorProducer.useConfigForTesting(config);
    PqSealCache.instance().clear();
    for (int i = 0; i < VALIDATORS; i++) {
      validators.add(Address.fromHexString("0x" + "0".repeat(38) + "b" + i));
      final SealScheme.GeneratedPair pair = SealSchemes.FALCON_512.generate(random);
      falconPublic.add(pair.publicRegistryForm());
      falconPrivate.add(pair.privateKey());
    }
    genesis = block(null);
    b1 = block(genesis);
    b2 = block(b1);
    p = block(b2);
    pPrime = block(b2);
    for (final int i : new int[] {0, 1, 2, X}) {
      roundZero.add(seal(i, p, 0));
    }
    for (final int i : new int[] {4, 5, 6, X}) {
      roundTwo.add(seal(i, p, 2));
    }
    final List<FalconSeal> roundThreeOnPPrime = new ArrayList<>();
    for (int i = 0; i <= 6; i++) {
      roundThreeOnPPrime.add(seal(i, pPrime, 3));
    }
    honestAnchor = v3AnchorOver(pPrime, 3, rows(roundThreeOnPPrime));
    // X's best certificate over p: all seven members under round 2 (its own seal of round 2)
    final List<SchemeSeal> rows = new ArrayList<>();
    for (final FalconSeal s : roundZero) {
      if (s.getValidatorIndex() != X) {
        rows.add(new SchemeSeal(FALCON, s.getValidatorIndex(), s.getSignature()));
      }
    }
    for (final FalconSeal s : roundTwo) {
      rows.add(new SchemeSeal(FALCON, s.getValidatorIndex(), s.getSignature()));
    }
    anchor = v3AnchorOver(p, 2, rows);
  }

  @AfterEach
  public void tearDown() {
    PqAnchorProducer.useConfigForTesting(null);
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
  }

  private AereCertifiedDecision decision(final LongPredicate headerSealActive) {
    return AereD412DecidedWiring.certifiedDecision(config, codec, validatorProvider(), H_EV, registry(), headerSealActive);
  }

  @Test
  public void controlTheProductionDecisionOfXsAnchorIsTheGrandparentFromHhdrAndNothingBelow() {
    final MutableBlockchain chain = chain();
    chain.appendBlock(p, List.of());
    chain.appendBlock(anchor, List.of());
    assertThat(decision(h -> h >= HR).decidedBy(chain, anchor.getHeader()))
        .as("control: from H_hdr the builder's decision of X's v3 over p is block 2 (four members of round 2, f + 1)")
        .contains(new AereDecidedHead.Decided(2L, b2.getHash()));
    assertThat(decision(h -> false).decidedBy(chain, anchor.getHeader()))
        .as("AERE-Q3-RF1-V3: below H_hdr nothing (round-free, the old rule named p here through the ECDSA branch)")
        .isEmpty();
  }

  @Test
  public void aRestartDoesNotTakeTheUndecidedSiblingFromTheFinalizedTag() {
    restartFromTheFinalizedTag(true);
  }

  /**
   * The regime of 2800 at H_r (review of step 5, point 6): TR comes BEFORE T5, so at H_r the live headers are below H_hdr,
   * exactly where the old rule named p through the ECDSA branch.
   */
  @Test
  public void belowHhdrARestartDoesNotTakeTheUndecidedSiblingFromTheFinalizedTag() {
    restartFromTheFinalizedTag(false);
    // control of the guard below H_hdr: on the chain of p' and its honest certificate (Q of round 3) it does take p'
    final MutableBlockchain decided = chain();
    decided.appendBlock(pPrime, List.of());
    decided.appendBlock(honestAnchor, List.of());
    assertThat(AereD412DecidedWiring.finalizedProves(decided, config, decision(h -> false)).test(pPrime.getHeader()))
        .as("control: below H_hdr the guard takes p', which seven seals of ONE round decide")
        .isTrue();
  }

  private void restartFromTheFinalizedTag(final boolean fromHhdr) {
    final MutableBlockchain chain = chain();
    final Path dir = tmp.resolve(fromHhdr ? "finalized-hhdr" : "finalized-sub-hhdr");
    final LongPredicate hhdr = fromHhdr ? h -> h >= HR : h -> false;
    final Predicate<BlockHeader> proves =
        AereD412DecidedWiring.finalizedProves(chain, config, decision(hhdr));
    final AereDecidedHead first =
        AereD412DecidedWiring.installHead(chain, H_EV, true, dir, m -> {}, proves).orElseThrow();
    assertThat(first.advance(b2.getHash(), AereDecidedHead.Proof.Q1))
        .as("control: D = block 2, durable")
        .isEqualTo(AereDecidedHead.Outcome.ADVANCED);
    chain.appendBlock(p, List.of());
    chain.appendBlock(anchor, List.of());
    assertThat(chain.getChainHeadHeader().getHash())
        .as("control: L adopted p and X's anchor over it")
        .isEqualTo(anchor.getHash());
    chain.setFinalized(p.getHash());
    assertThat(proves.test(p.getHeader()))
        .as("AERE-Q3-RF1-V3: the guard does not take p from X's certificate")
        .isFalse();
    final AereDecidedHead restarted =
        AereD412DecidedWiring.installHead(chain, H_EV, true, dir, m -> {}, proves).orElseThrow();
    assertThat(restarted.decided().hash())
        .as(
            "AERE-Q3-RF1-V3: the restart must not take p from the finalized tag (from H_hdr: %s); p' is decided at height 3",
            fromHhdr)
        .isNotEqualTo(p.getHash());
    if (fromHhdr) {
      assertThat(proves.test(b2.getHeader()))
          .as("control: the guard does take the block the certificate decides, block 2")
          .isTrue();
    }
  }

  /**
   * Review of step 5, point 5: the restart FROM SEALSTORE-2. The head file a node writes from H_r - 1 (every round, its rows)
   * holds the seals of rounds 0 and 2 over p; the restart restores them, re-verified over their own M_r (measured: both
   * rounds are back, four rows each), and the decided head it installs is still the durable block 2. The decided head reads
   * no seals at all since 1(a) / 2(c); what this pins is that restoring the file does not change that.
   */
  @Test
  public void aRestartFromTheSealStoreFileDoesNotTakeTheUndecidedSibling() throws Exception {
    final MutableBlockchain chain = chain();
    final Path dir = tmp.resolve("seals");
    final Path data = tmp.resolve("data");
    Files.createDirectories(data);
    final AereDecidedHead first =
        AereD412DecidedWiring.installHead(chain, H_EV, true, dir, m -> {}, f -> false).orElseThrow();
    assertThat(first.advance(b2.getHash(), AereDecidedHead.Proof.Q1))
        .as("control: D = block 2, durable")
        .isEqualTo(AereDecidedHead.Outcome.ADVANCED);
    chain.appendBlock(p, List.of());
    final TreeMap<Integer, List<SchemeSeal>> rounds = new TreeMap<>();
    rounds.put(0, rows(roundZero));
    rounds.put(2, rows(roundTwo));
    PqSealStore.writeAtomically(
        PqSealStore.fileIn(data), PqSealStore.encodeRounds(CHAIN, 3L, p.getHash().getBytes(), rounds));
    PqSealCache.instance().clear();
    PqSealCache.instance().enablePersistence(data, CHAIN);
    final int restored = PqSealCache.instance().restoreFromDisk(3L, p.getHash(), registry());
    assertThat(restored).as("control: the restart restored seals from the SEALSTORE-2 file").isGreaterThan(0);
    assertThat(PqSealCache.instance().roundsFor(3L, p.getHash()).keySet())
        .as("control: both rounds came back from the file, apart")
        .containsExactly(0, 2);
    assertThat(PqSealCache.instance().sealsFor(3L, p.getHash(), 0)).as("control: round 0, four rows").hasSize(4);
    assertThat(PqSealCache.instance().sealsFor(3L, p.getHash(), 2))
        .as("control: round 2, four rows (re-verified over M_2, not M_0)")
        .hasSize(4);
    final TreeSet<Integer> members = new TreeSet<>();
    PqSealCache.instance()
        .roundsFor(3L, p.getHash())
        .values()
        .forEach(r -> r.falcon().forEach(s -> members.add(s.getValidatorIndex())));
    assertThat(members)
        .as("control: across the rounds L holds seals of seven distinct members over p (the attack is expressible)")
        .containsExactly(0, 1, 2, 4, 5, 6, X);
    final AereDecidedHead restarted =
        AereD412DecidedWiring.installHead(chain, H_EV, true, dir, m -> {}, f -> false).orElseThrow();
    assertThat(restarted.decided().hash())
        .as("AERE-Q3-RF1-V3: the restart keeps the durable D, block 2, never p from the seals it holds")
        .isEqualTo(b2.getHash());
  }

  // ------------------------------------------------------------------------------------------
  // fixture
  // ------------------------------------------------------------------------------------------

  /**
   * Validator {@code who}'s seal on {@code b} at {@code round}, over the message of the one place under the configuration.
   * No assertion on the message here (review of step 5, point 1: an assertion in setUp turned every probe of the class RED
   * under a plantation, from setUp and not from the decision); the message is checked in AereRoundBoundCertificateTest.
   */
  private FalconSeal seal(final int who, final Block b, final int round) {
    final Bytes32 m =
        PqAnchorProducer.anchorSealMessage(config, b.getHeader().getNumber(), b.getHash().getBytes(), round).orElseThrow();
    final byte[] signature = SealSchemes.FALCON_512.sign(falconPrivate.get(who), m.toArray()).orElseThrow();
    return new FalconSeal(who, Bytes.wrap(signature));
  }

  private static List<SchemeSeal> rows(final List<FalconSeal> seals) {
    final List<SchemeSeal> out = new ArrayList<>();
    for (final FalconSeal s : seals) {
      out.add(new SchemeSeal(FALCON, s.getValidatorIndex(), s.getSignature()));
    }
    out.sort(PqAnchorV2.CANONICAL);
    return out;
  }

  private ValidatorProvider validatorProvider() {
    final ValidatorProvider vp = mock(ValidatorProvider.class);
    when(vp.getValidatorsAtHead()).thenReturn(validators);
    when(vp.getValidatorsAfterBlock(any())).thenReturn(validators);
    when(vp.getValidatorsForBlock(any())).thenReturn(validators);
    return vp;
  }

  private PqSignerRegistry registry() {
    return new PqSignerRegistry() {
      @Override
      public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
        return validatorIndex >= 0 && validatorIndex < VALIDATORS ? validators.get(validatorIndex) : null;
      }

      @Override
      public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
        return addressForIndexAtHistoric(blockNumber, validatorIndex);
      }

      @Override
      public boolean verifyAtHistoric(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        return validatorIndex >= 0
            && validatorIndex < VALIDATORS
            && SealSchemes.FALCON_512.verifyRaw(falconPublic.get(validatorIndex), message.toArray(), signature.toArray());
      }

      @Override
      public boolean verifyAtOwnHead(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
      }
    };
  }

  /** L's chain before X's blocks: genesis, 1, 2. */
  private MutableBlockchain chain() {
    final MutableBlockchain chain =
        InMemoryKeyValueStorageProvider.createInMemoryBlockchain(genesis, BftBlockHeaderFunctions.forOnchainBlock(codec));
    chain.appendBlock(b1, List.of());
    chain.appendBlock(b2, List.of());
    return chain;
  }

  private Block block(final Block parent) {
    tag++;
    final BftExtraData extra =
        new BftExtraData(Bytes32.leftPad(Bytes.ofUnsignedLong(tag)), List.of(), Optional.empty(), 0, validators);
    return new Block(header(parent, extra, validators.get(0)), BlockBody.empty());
  }

  private Block v3AnchorOver(final Block parent, final int round, final List<SchemeSeal> rows) {
    final List<SchemeSeal> sorted = new ArrayList<>(rows);
    sorted.sort(PqAnchorV2.CANONICAL);
    final BftExtraData extra =
        new BftExtraData(
            PqAnchorV3.anchorDigestV3(
                CHAIN, parent.getHeader().getNumber(), parent.getHash().getBytes(), new PqAnchorV3.Certificate(round, sorted)),
            List.of(),
            Optional.empty(),
            X,
            validators,
            List.of(),
            sorted,
            round);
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
