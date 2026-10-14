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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorLapse;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.Blockchain;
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
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongPredicate;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE teza Q3 / D-470 (2026-10-01), project 1(a): {@link AereCertifiedDecision}, the ONE answer to
 * "which block does this anchor's certificate prove decided?" (Q3, the finalized tags B1, the restart),
 * measured with real Falcon-512 keys at N = 10 (f + 1 = 4) on a chain genesis, 1, 2, p = 3, anchor A = 4.
 *
 * <ul>
 *   <li>below H_hdr: the PARENT, whatever the seals (the anchor's header carries the ECDSA quorum of one
 *       round), and the registry is not even asked;
 *   <li>from H_hdr: the GRANDPARENT on f + 1 verified seals of distinct members of the set that decides p,
 *       nothing on f;
 *   <li>a seal that does not verify NOW counts for nothing (the seals are re-verified, never trusted from
 *       the import);
 *   <li>the number that proves is the count of verified members, not the threshold the configuration asks
 *       for (Keff);
 *   <li>a parent below H_ev decides nothing (rule D does not govern the commits on it);
 *   <li>a non-member and a second index of one member count for nothing;
 *   <li>an anchor inside a named lapse window of 2800 decides nothing.
 * </ul>
 *
 * Each property has a control on the same fixture with one thing changed, and a plantation in the class
 * (planteaza-1a.py) that turns its proof RED.
 */
public class AereCertifiedDecisionTest {

  private static final long CHAIN = 220_881L;
  private static final long H_EV = 3L;
  private static final long ANCHOR_HEIGHT = 4L;
  private static final int VALIDATORS = 10;
  // index 10 is bound to an address outside the set, index 11 to validator 0 (a second index of one member)
  private static final int OUTSIDER = 10;
  private static final int SECOND_OF_ZERO = 11;

  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();
  private final PqAnchorConfig config =
      new PqAnchorConfig(
          CHAIN,
          ANCHOR_HEIGHT,
          Map.of(ANCHOR_HEIGHT, 7),
          OptionalInt.empty(),
          false,
          OptionalInt.empty(),
          OptionalInt.of(4));
  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private final List<Address> validators = new ArrayList<>();
  private final Address outsider = Address.fromHexString("0x" + "0".repeat(38) + "ee");
  private final List<byte[]> falconPublic = new ArrayList<>();
  private final List<SealScheme.PrivateHandle> falconPrivate = new ArrayList<>();
  private final AtomicInteger registryCalls = new AtomicInteger();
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
    genesis = block(null, List.of());
    b1 = block(genesis, List.of());
    b2 = block(b1, List.of());
    p = block(b2, List.of());
  }

  private static boolean aboveHhdr(final long height) {
    return height >= ANCHOR_HEIGHT;
  }

  private AereCertifiedDecision decision(final LongPredicate headerSealActive, final long hEv) {
    return new AereCertifiedDecision(config, codec, registry(), h -> validators, headerSealActive, hEv);
  }

  // ------------------------------------------------------------------------------------------
  // below H_hdr: the parent
  // ------------------------------------------------------------------------------------------

  @Test
  public void belowHhdrTheCertificateDecidesTheParentAndNoSealIsAsked() {
    final Block four = anchor(sealsOver(p, 0, 1, 2, 3));
    final Block one = anchor(sealsOver(p, 0));
    final MutableBlockchain chain = chainWith(four);
    assertThat(decision(h -> false, H_EV).decidedBy(chain, four.getHeader()))
        .as("below H_hdr: the anchor's parent p")
        .contains(new AereDecidedHead.Decided(3L, p.getHash()));
    assertThat(decision(h -> false, H_EV).decidedBy(chain, one.getHeader()))
        .as("below H_hdr the count of seals plays no part: one seal, still the parent")
        .contains(new AereDecidedHead.Decided(3L, p.getHash()));
    assertThat(registryCalls.get()).as("below H_hdr the registry is not asked").isZero();
  }

  // ------------------------------------------------------------------------------------------
  // from H_hdr: the grandparent, on f + 1 verified members
  // ------------------------------------------------------------------------------------------

  @Test
  public void fromHhdrTheGrandparentNeedsFPlusOneVerifiedMembers() {
    final Block four = anchor(sealsOver(p, 0, 1, 2, 3));
    final Block three = anchor(sealsOver(p, 0, 1, 2));
    final MutableBlockchain chain = chainWith(four);
    assertThat(decision(AereCertifiedDecisionTest::aboveHhdr, H_EV).decidedBy(chain, four.getHeader()))
        .as("f + 1 = 4 verified members of the ten: the grandparent, block 2, never the parent p")
        .contains(new AereDecidedHead.Decided(2L, b2.getHash()));
    assertThat(decision(AereCertifiedDecisionTest::aboveHhdr, H_EV).decidedBy(chain, three.getHeader()))
        .as("control: f = 3 verified members prove nothing")
        .isEmpty();
  }

  @Test
  public void aSealThatDoesNotVerifyCountsForNothing() {
    final List<FalconSeal> seals = sealsOver(p, 0, 1, 2);
    // index 3 signs the message of ANOTHER block (b2): a seal of the right shape that does not verify over M(p)
    seals.addAll(sealsOver(b2, 3));
    final Block anchor = anchor(seals);
    final MutableBlockchain chain = chainWith(anchor);
    assertThat(decision(AereCertifiedDecisionTest::aboveHhdr, H_EV).decidedBy(chain, anchor.getHeader()))
        .as("three verified members and one seal that does not verify over M(p): nothing is decided")
        .isEmpty();
    assertThat(registryCalls.get())
        .as("control: the seals were checked against the registry")
        .isGreaterThan(0);
  }

  @Test
  public void theNumberThatProvesIsTheVerifiedCountNotTheConfiguredThreshold() {
    assertThat(config.minSealsAt(ANCHOR_HEIGHT)).as("control: the configuration asks for K = 7").isEqualTo(7);
    final Block three = anchor(sealsOver(p, 0, 1, 2));
    final MutableBlockchain chain = chainWith(three);
    assertThat(decision(AereCertifiedDecisionTest::aboveHhdr, H_EV).decidedBy(chain, three.getHeader()))
        .as("K = 7 is asked, three seals verify: three is not f + 1, nothing is decided")
        .isEmpty();
  }

  @Test
  public void aParentBelowHevDecidesNothing() {
    final Block four = anchor(sealsOver(p, 0, 1, 2, 3));
    final MutableBlockchain chain = chainWith(four);
    assertThat(decision(AereCertifiedDecisionTest::aboveHhdr, 4L).decidedBy(chain, four.getHeader()))
        .as("H_ev = 4: rule D does not govern the commits on p (3), so its seals prove nothing")
        .isEmpty();
    assertThat(decision(AereCertifiedDecisionTest::aboveHhdr, 3L).decidedBy(chain, four.getHeader()))
        .as("control: H_ev = 3, the same certificate decides the grandparent")
        .contains(new AereDecidedHead.Decided(2L, b2.getHash()));
  }

  @Test
  public void aNonMemberAndASecondIndexOfOneMemberCountForNothing() {
    final Block withOutsider = anchor(sealsOver(p, 0, 1, 2, OUTSIDER));
    final Block withSecond = anchor(sealsOver(p, 0, 1, 2, SECOND_OF_ZERO));
    final MutableBlockchain chain = chainWith(withOutsider);
    assertThat(
            decision(AereCertifiedDecisionTest::aboveHhdr, H_EV)
                .decidedBy(chain, withOutsider.getHeader()))
        .as("a valid seal of an index bound outside the set is no member: three, nothing is decided")
        .isEmpty();
    assertThat(
            decision(AereCertifiedDecisionTest::aboveHhdr, H_EV)
                .decidedBy(chain, withSecond.getHeader()))
        .as("a valid seal of a second index of validator 0 is the same member: three, nothing is decided")
        .isEmpty();
  }

  @Test
  public void anAnchorInsideALapseWindowOf2800DecidesNothing() {
    final PqAnchorConfig live =
        new PqAnchorConfig(
            PqAnchorLapse.CHAIN_ID,
            13_014_000L,
            Map.of(13_014_000L, 3),
            OptionalInt.empty(),
            false,
            OptionalInt.empty(),
            OptionalInt.of(32));
    final long inside = 13_014_000L + 32L * 9_000L;
    final long outside = 13_014_000L + 32L * 30_000L;
    assertThat(PqAnchorLapse.windowCovering(PqAnchorLapse.CHAIN_ID, inside))
        .as("control: the first height is inside a named window")
        .isPresent();
    assertThat(PqAnchorLapse.windowCovering(PqAnchorLapse.CHAIN_ID, outside))
        .as("control: the second is not")
        .isEmpty();
    assertThat(decideAt(live, inside)).as("inside a lapse window: nothing is decided").isEmpty();
    assertThat(decideAt(live, outside))
        .as("control: the same construction outside it decides the grandparent")
        .isPresent();
  }

  /** An anchor of 2800 at {@code a} over a parent with f + 1 verified seals, headers served by a mock chain. */
  private Optional<AereDecidedHead.Decided> decideAt(final PqAnchorConfig live, final long a) {
    final BlockHeader grand = header(a - 2L, Hash.ZERO, List.of());
    final BlockHeader parent = header(a - 1L, grand.getHash(), List.of());
    final Bytes32 message =
        PqAnchor.commitMessage(PqAnchorLapse.CHAIN_ID, a - 1L, parent.getHash().getBytes());
    final List<FalconSeal> seals = new ArrayList<>();
    for (final int i : new int[] {0, 1, 2, 3}) {
      seals.add(
          new FalconSeal(
              i,
              Bytes.wrap(SealSchemes.FALCON_512.sign(falconPrivate.get(i), message.toArray()).orElseThrow())));
    }
    final BlockHeader anchor = header(a, parent.getHash(), seals);
    final Blockchain chain = mock(Blockchain.class);
    when(chain.getBlockHeader(parent.getHash())).thenReturn(Optional.of(parent));
    return new AereCertifiedDecision(
            live, codec, registry(), h -> validators, AereCertifiedDecisionTest::aboveHhdr, 0L)
        .decidedBy(chain, anchor);
  }

  // ------------------------------------------------------------------------------------------
  // fixture
  // ------------------------------------------------------------------------------------------

  /** The seals of the given indexes over M(b), each signed with that index's real Falcon key. */
  private List<FalconSeal> sealsOver(final Block b, final int... indexes) {
    final Bytes32 message = PqAnchor.commitMessage(CHAIN, b.getHeader().getNumber(), b.getHash().getBytes());
    final List<FalconSeal> out = new ArrayList<>();
    for (final int i : indexes) {
      out.add(
          new FalconSeal(
              i,
              Bytes.wrap(SealSchemes.FALCON_512.sign(falconPrivate.get(i), message.toArray()).orElseThrow())));
    }
    return out;
  }

  /** Index i bound to validator i (10 to an outsider, 11 to validator 0), verified with index i's key. */
  private PqSignerRegistry registry() {
    return new PqSignerRegistry() {
      @Override
      public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
        registryCalls.incrementAndGet();
        if (validatorIndex == OUTSIDER) {
          return outsider;
        }
        if (validatorIndex == SECOND_OF_ZERO) {
          return validators.get(0);
        }
        return validatorIndex >= 0 && validatorIndex < VALIDATORS
            ? validators.get(validatorIndex)
            : null;
      }

      @Override
      public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
        return addressForIndexAtHistoric(blockNumber, validatorIndex);
      }

      @Override
      public boolean verifyAtHistoric(
          final long blockNumber,
          final int validatorIndex,
          final Bytes message,
          final Bytes signature) {
        registryCalls.incrementAndGet();
        return validatorIndex >= 0
            && validatorIndex <= SECOND_OF_ZERO
            && SealSchemes.FALCON_512.verifyRaw(
                falconPublic.get(validatorIndex), message.toArray(), signature.toArray());
      }

      @Override
      public boolean verifyAtOwnHead(
          final long blockNumber,
          final int validatorIndex,
          final Bytes message,
          final Bytes signature) {
        return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
      }
    };
  }

  private MutableBlockchain chainWith(final Block anchor) {
    final MutableBlockchain chain =
        InMemoryKeyValueStorageProvider.createInMemoryBlockchain(
            genesis, BftBlockHeaderFunctions.forOnchainBlock(codec));
    chain.appendBlock(b1, List.of());
    chain.appendBlock(b2, List.of());
    chain.appendBlock(p, List.of());
    chain.appendBlock(anchor, List.of());
    return chain;
  }

  /** An anchor over p carrying {@code certificate} (sorted, its digest in vanityData). */
  private Block anchor(final List<FalconSeal> certificate) {
    return block(p, certificate);
  }

  private Block block(final Block parent, final List<FalconSeal> certificate) {
    final long number = parent == null ? 0L : parent.getHeader().getNumber() + 1;
    return new Block(
        header(number, parent == null ? Hash.ZERO : parent.getHash(), certificate), BlockBody.empty());
  }

  private BlockHeader header(final long number, final Hash parentHash, final List<FalconSeal> certificate) {
    tag++;
    final BftExtraData extra;
    if (certificate.isEmpty()) {
      extra =
          new BftExtraData(
              Bytes32.leftPad(Bytes.ofUnsignedLong(tag)), List.of(), Optional.empty(), 0, validators);
    } else {
      final List<FalconSeal> sorted = PqAnchor.sortedByIndex(certificate);
      extra =
          new BftExtraData(
              PqAnchor.anchorDigest(CHAIN, number - 1L, parentHash.getBytes(), sorted),
              List.of(),
              Optional.empty(),
              0,
              validators,
              sorted, java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND);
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
