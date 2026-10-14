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

import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqFinalityTags;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV2;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV3;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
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

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.LongPredicate;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), D-470, pasul 4 (2026-10-01): {@link AereCertifiedDecision} at a v3 anchor (project section 3.1 B, marker
 * AERE-R1B-PARINTE-Q; vector class VDEC). Real Falcon-512 keys, N = 10 (Q = 7, f + 1 = 4), chain genesis, 1, 2, p = 3,
 * anchor A = 4 = H_r (so p = H_r - 1 is round-bound: decision H3).
 *
 * <ul>
 *   <li>Q verified distinct members of ONE round over M_r(p): the PARENT, below H_hdr and above, with no H_ev;
 *   <li>Q - 1 of them below H_hdr: NOTHING. No ECDSA branch from H_r (RF-C3): control, the same headers with H_r unset give
 *       the parent through the old rule;
 *   <li>from H_hdr, f + 1 .. Q - 1 with p &gt;= H_ev: the GRANDPARENT; with p below H_ev: nothing;
 *   <li>seals over ANOTHER round's message count for nothing (no sum over rounds), nor a non-member, nor a second index;
 *   <li>what proves the parent is the quorum of the set, never the configured K (here K = 3);
 *   <li>the empty v3 certificate (K_eff = 0) proves nothing, and B1's predicate says it carries no certificate.
 * </ul>
 */
public class AereCertifiedDecisionV3Test {

  private static final long CHAIN = 220_883L;
  private static final long ANCHOR_BLOCK = 2L;
  private static final long V2 = 3L;
  private static final long HR = 4L;
  private static final int VALIDATORS = 10;
  private static final int OUTSIDER = 10;
  private static final int SECOND_OF_ZERO = 11;
  private static final int ROUND = 2;

  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();
  private final PqAnchorConfig withHr = config(true);
  private final PqAnchorConfig withoutHr = config(false);
  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private final List<Address> validators = new ArrayList<>();
  private final Address outsider = Address.fromHexString("0x" + "0".repeat(38) + "ee");
  private final List<byte[]> falconPublic = new ArrayList<>();
  private final List<SealScheme.PrivateHandle> falconPrivate = new ArrayList<>();
  private long tag;

  private Block genesis;
  private Block b1;
  private Block b2;
  private Block p;

  @BeforeEach
  public void setUp() {
    for (int i = 0; i < VALIDATORS; i++) {
      validators.add(Address.fromHexString("0x" + "0".repeat(38) + "d" + i));
    }
    for (int i = 0; i <= SECOND_OF_ZERO; i++) {
      final SealScheme.GeneratedPair pair = SealSchemes.FALCON_512.generate(random);
      falconPublic.add(pair.publicRegistryForm());
      falconPrivate.add(pair.privateKey());
    }
    genesis = block(null, null, 0);
    b1 = block(genesis, null, 0);
    b2 = block(b1, null, 0);
    p = block(b2, null, 0);
  }

  private static PqAnchorConfig config(final boolean armHr) {
    final PqAnchorConfig c =
        new PqAnchorConfig(
                CHAIN,
                ANCHOR_BLOCK,
                Map.of(ANCHOR_BLOCK, 3),
                OptionalInt.empty(),
                false,
                OptionalInt.empty(),
                OptionalInt.empty())
            .withAnchorV2Block(V2);
    return armHr ? c.withCommitRoundBlock(HR) : c;
  }

  private AereCertifiedDecision decision(
      final PqAnchorConfig cfg, final LongPredicate headerSealActive, final long hEv) {
    return new AereCertifiedDecision(cfg, codec, registry(), h -> validators, headerSealActive, hEv);
  }

  private static boolean belowHhdr(final long h) {
    return false;
  }

  private static boolean fromHhdr(final long h) {
    return h >= HR;
  }

  @Test
  public void aQuorumOfOneRoundDecidesTheParentWithoutHev() {
    final Block anchor = anchor(ROUND, sealsOver(p, ROUND, 0, 1, 2, 3, 4, 5, 6));
    final MutableBlockchain chain = chainWith(anchor);
    final AereDecidedHead.Decided parent = new AereDecidedHead.Decided(3L, p.getHash());
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::belowHhdr, Long.MAX_VALUE).decidedBy(chain, anchor.getHeader()))
        .as("Q = 7 verified members of round 2 over M_2(p): the PARENT, with H_ev never reached")
        .contains(parent);
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::fromHhdr, Long.MAX_VALUE).decidedBy(chain, anchor.getHeader()))
        .as("and from H_hdr too: the parent, never only the grandparent")
        .contains(parent);
  }

  @Test
  public void belowTheQuorumBelowHhdrNothingIsDecidedThereIsNoEcdsaBranch() {
    final Block anchor = anchor(ROUND, sealsOver(p, ROUND, 0, 1, 2, 3, 4, 5));
    final MutableBlockchain chain = chainWith(anchor);
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::belowHhdr, 0L).decidedBy(chain, anchor.getHeader()))
        .as("RF-C3: Q - 1 of one round, below H_hdr, at a >= H_r: NOTHING (no ECDSA branch from H_r)")
        .isEmpty();
    assertThat(decision(withoutHr, AereCertifiedDecisionV3Test::belowHhdr, 0L).decidedBy(chain, anchor.getHeader()))
        .as("control: with H_r unset the same header is judged by the old rule, which below H_hdr names the parent")
        .contains(new AereDecidedHead.Decided(3L, p.getHash()));
  }

  @Test
  public void fromHhdrFPlusOneOfOneRoundDecidesTheGrandparentWhenThePArentIsAtOrAboveHev() {
    final Block anchor = anchor(ROUND, sealsOver(p, ROUND, 0, 1, 2, 3));
    final MutableBlockchain chain = chainWith(anchor);
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::fromHhdr, 3L).decidedBy(chain, anchor.getHeader()))
        .as("f + 1 = 4 of round 2, from H_hdr, p = H_ev: the GRANDPARENT (Teorema 3 with M_r)")
        .contains(new AereDecidedHead.Decided(2L, b2.getHash()));
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::fromHhdr, 4L).decidedBy(chain, anchor.getHeader()))
        .as("control: p below H_ev decides nothing")
        .isEmpty();
    final Block three = anchor(ROUND, sealsOver(p, ROUND, 0, 1, 2));
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::fromHhdr, 3L).decidedBy(chainWith(three), three.getHeader()))
        .as("control: f = 3 proves nothing")
        .isEmpty();
  }

  @Test
  public void sealsOverAnotherRoundsMessageCountForNothing() {
    // seven rows under round 2: four signed over M_2(p), three over M_0(p) (the same block, another round)
    final List<SchemeSeal> rows = new ArrayList<>(sealsOver(p, ROUND, 0, 1, 2, 3));
    rows.addAll(sealsOver(p, 0, 4, 5, 6));
    final Block anchor = anchor(ROUND, rows);
    final MutableBlockchain chain = chainWith(anchor);
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::belowHhdr, 0L).decidedBy(chain, anchor.getHeader()))
        .as("4 + 3 from two rounds is never 7: below H_hdr nothing")
        .isEmpty();
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::fromHhdr, 3L).decidedBy(chain, anchor.getHeader()))
        .as("and from H_hdr only the grandparent, on the four of round 2")
        .contains(new AereDecidedHead.Decided(2L, b2.getHash()));
    final AereCertifiedDecision d = decision(withHr, AereCertifiedDecisionV3Test::fromHhdr, 3L);
    final BftExtraData extra = codec.decodeRaw(anchor.getHeader().getExtraData());
    assertThat(d.verifiedMembersOfRound(p.getHeader(), extra, validators, ROUND)).isEqualTo(4);
    assertThat(d.verifiedMembersOfRound(p.getHeader(), extra, validators, 0))
        .as("control of the metric: the same rows counted over M_0 give the other three")
        .isEqualTo(3);
  }

  @Test
  public void aNonMemberAndASecondIndexOfOneMemberCountForNothing() {
    final Block anchor = anchor(ROUND, sealsOver(p, ROUND, 0, 1, 2, 3, 4, 5, OUTSIDER, SECOND_OF_ZERO));
    final MutableBlockchain chain = chainWith(anchor);
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::belowHhdr, 0L).decidedBy(chain, anchor.getHeader()))
        .as("six members, an outsider and a second index of validator 0: six, not the quorum of seven")
        .isEmpty();
  }

  @Test
  public void theParentNeedsTheQuorumOfTheSetNotTheConfiguredK() {
    assertThat(withHr.minSealsAt(HR)).as("control: the configuration asks for K = 3").isEqualTo(3);
    final Block five = anchor(ROUND, sealsOver(p, ROUND, 0, 1, 2, 3, 4));
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::belowHhdr, 0L).decidedBy(chainWith(five), five.getHeader()))
        .as("five verified members are above K = 3 and below Q = 7: not the parent")
        .isEmpty();
  }

  @Test
  public void theEmptyV3CertificateProvesNothing() {
    final Block empty = anchor(0, List.of());
    final BftExtraData extra = codec.decodeRaw(empty.getHeader().getExtraData());
    assertThat(extra.getCertificateRound()).as("control: the header carries the empty v3, round 0").hasValue(0);
    assertThat(AerePqFinalityTags.carriesCertificate(extra))
        .as("B1's predicate: the empty v3 carries no certificate (decision H5)")
        .isFalse();
    assertThat(decision(withHr, AereCertifiedDecisionV3Test::belowHhdr, 0L).decidedBy(chainWith(empty), empty.getHeader()))
        .isEmpty();
  }

  // ------------------------------------------------------------------------------------------
  // B1 (the finalized and safe tags) on a v3 anchor: AerePqFinalityTags reads the same answer
  // ------------------------------------------------------------------------------------------

  @Test
  public void b1MovesTheTagsToTheParentOnAV3AnchorWithAQuorumOfOneRound() {
    final MutableBlockchain chain = chainUpToP();
    AerePqFinalityTags.installDecided(
        withHr, chain, decision(withHr, AereCertifiedDecisionV3Test::belowHhdr, Long.MAX_VALUE).over(chain));
    assertThat(chain.getFinalized()).as("control: no tag before the anchor").isEmpty();
    chain.appendBlock(anchor(ROUND, sealsOver(p, ROUND, 0, 1, 2, 3, 4, 5, 6)), List.of());
    assertThat(chain.getFinalized())
        .as("a v3 anchor with Q of round 2 over p: finalized names p, the PARENT (1(b), 3.1 B)")
        .contains(p.getHash());
    assertThat(chain.getSafeBlock()).contains(p.getHash());
  }

  @Test
  public void b1DoesNotMoveOnTheEmptyV3NorOnAMixOfRounds() {
    final MutableBlockchain chain = chainUpToP();
    AerePqFinalityTags.installDecided(
        withHr, chain, decision(withHr, AereCertifiedDecisionV3Test::belowHhdr, Long.MAX_VALUE).over(chain));
    chain.appendBlock(anchor(0, List.of()), List.of());
    assertThat(chain.getFinalized()).as("the empty v3 (K_eff = 0) proves nothing").isEmpty();
    final MutableBlockchain mixed = chainUpToP();
    AerePqFinalityTags.installDecided(
        withHr, mixed, decision(withHr, AereCertifiedDecisionV3Test::belowHhdr, Long.MAX_VALUE).over(mixed));
    final List<SchemeSeal> rows = new ArrayList<>(sealsOver(p, ROUND, 0, 1, 2, 3));
    rows.addAll(sealsOver(p, 0, 4, 5, 6));
    mixed.appendBlock(anchor(ROUND, rows), List.of());
    assertThat(mixed.getFinalized()).as("4 of round 2 and 3 of round 0 are never a quorum").isEmpty();
  }

  private MutableBlockchain chainUpToP() {
    final MutableBlockchain chain =
        InMemoryKeyValueStorageProvider.createInMemoryBlockchain(genesis, BftBlockHeaderFunctions.forOnchainBlock(codec));
    chain.appendBlock(b1, List.of());
    chain.appendBlock(b2, List.of());
    chain.appendBlock(p, List.of());
    return chain;
  }

  // ------------------------------------------------------------------------------------------
  // fixture
  // ------------------------------------------------------------------------------------------

  /** Rows of the given indexes over M_round(b) (COMMIT-2, computed with the primitive), each signed with its real key. */
  private List<SchemeSeal> sealsOver(final Block b, final int round, final int... indexes) {
    final Bytes32 message =
        PqAnchor.commitMessageRound(CHAIN, b.getHeader().getNumber(), round, b.getHash().getBytes());
    final List<SchemeSeal> out = new ArrayList<>();
    for (final int i : indexes) {
      out.add(
          new SchemeSeal(
              SealSchemes.FALCON_512.wireId(),
              i,
              Bytes.wrap(SealSchemes.FALCON_512.sign(falconPrivate.get(i), message.toArray()).orElseThrow())));
    }
    return out;
  }

  private PqSignerRegistry registry() {
    return new PqSignerRegistry() {
      @Override
      public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
        if (validatorIndex == OUTSIDER) {
          return outsider;
        }
        if (validatorIndex == SECOND_OF_ZERO) {
          return validators.get(0);
        }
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
            && validatorIndex <= SECOND_OF_ZERO
            && SealSchemes.FALCON_512.verifyRaw(falconPublic.get(validatorIndex), message.toArray(), signature.toArray());
      }

      @Override
      public boolean verifyAtOwnHead(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
      }
    };
  }

  private MutableBlockchain chainWith(final Block anchor) {
    final MutableBlockchain chain =
        InMemoryKeyValueStorageProvider.createInMemoryBlockchain(genesis, BftBlockHeaderFunctions.forOnchainBlock(codec));
    chain.appendBlock(b1, List.of());
    chain.appendBlock(b2, List.of());
    chain.appendBlock(p, List.of());
    chain.appendBlock(anchor, List.of());
    return chain;
  }

  /** A v3 anchor over p of round {@code round} carrying {@code rows} (canonical; D3 in vanityData). */
  private Block anchor(final int round, final List<SchemeSeal> rows) {
    return block(p, rows, round);
  }

  private Block block(final Block parent, final List<SchemeSeal> rows, final int round) {
    final long number = parent == null ? 0L : parent.getHeader().getNumber() + 1;
    return new Block(header(number, parent == null ? Hash.ZERO : parent.getHash(), rows, round), BlockBody.empty());
  }

  private BlockHeader header(final long number, final Hash parentHash, final List<SchemeSeal> rows, final int round) {
    tag++;
    final BftExtraData extra;
    if (rows == null) {
      extra = new BftExtraData(Bytes32.leftPad(Bytes.ofUnsignedLong(tag)), List.of(), Optional.empty(), 0, validators);
    } else {
      final List<SchemeSeal> sorted = new ArrayList<>(rows);
      sorted.sort(PqAnchorV2.CANONICAL);
      extra =
          new BftExtraData(
              PqAnchorV3.anchorDigestV3(
                  CHAIN, number - 1L, parentHash.getBytes(), new PqAnchorV3.Certificate(round, sorted)),
              List.of(),
              Optional.empty(),
              0,
              validators,
              List.of(),
              sorted,
              round);
    }
    return new BlockHeaderTestFixture()
        .number(number)
        .parentHash(parentHash)
        .difficulty(Difficulty.ONE)
        .extraData(codec.encode(extra))
        .timestamp(number)
        .coinbase(validators.get(0))
        .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(codec))
        .buildHeader();
  }
}
