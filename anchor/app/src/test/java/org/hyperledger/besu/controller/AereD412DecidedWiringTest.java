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
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedBlockChoiceRule;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftEventQueue;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.events.BftEvent;
import org.hyperledger.besu.consensus.common.bft.events.NewChainHead;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockCodecAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockInterfaceAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockchainAdaptor;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedConsensus;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedHook;
import org.hyperledger.besu.consensus.qbft.core.types.QbftProtocolSchedule;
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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 3: the builder's decisions about rule D ({@link
 * AereD412DecidedWiring}, which the builder calls): H_ev unset is today's node, H_ev garbage refuses to
 * start (CONF-01), ENFORCE under rule D refuses to start (CONF-02) and can never be built anyway, a
 * reader gets no decided head and keeps total difficulty, a validator gets the decided head and its
 * block choice rule on its chain; a restart takes the finalized tag only when it is what its anchor's
 * certificate decides. Since 2026-10-01 (teza Q3, D-470) the restart takes nothing from the restored
 * post-quantum commit seals, and the builder's decision counts the set that decides the parent.
 */
public class AereD412DecidedWiringTest {

  @TempDir Path tmp;

  private final Address local = Address.fromHexString("0x00000000000000000000000000000000000000b1");
  private final Address other = Address.fromHexString("0x00000000000000000000000000000000000000b2");
  private long tag;

  /** The height the set at the head seals; with the identity disarmed it only names the argument. */
  private static final long SEALS = 1L;

  @Test
  public void anUnsetActivationHeightIsTodaysNode() {
    assertThat(AereD412DecidedWiring.parseActivationHeight(null, null)).isEqualTo(AerePqIdentity.NEVER);
    assertThat(AereD412DecidedWiring.configured(AerePqIdentity.NEVER)).isFalse();
    AereD412DecidedWiring.verifyGateModeOrAbort(AerePqIdentity.NEVER, "enforce", null);
    final MutableBlockchain chain = chain();
    final Comparator<BlockHeader> before = chain.getBlockChoiceRule();
    assertThat(
            AereD412DecidedWiring.installHead(
                chain, AerePqIdentity.NEVER, true, tmp, m -> {}, f -> true))
        .isEmpty();
    assertThat(chain.getBlockChoiceRule()).as("the chain's rule is untouched").isSameAs(before);
    assertThat(tipGate(AerePqIdentity.NEVER, true).isEnforcing())
        .as("without rule D, ENFORCE asked for is ENFORCE, as today")
        .isTrue();
  }

  @Test
  public void aMistypedActivationHeightRefusesToStart() {
    assertThat(AereD412DecidedWiring.parseActivationHeight(" 1200 ", null)).isEqualTo(1200L);
    assertThat(AereD412DecidedWiring.parseActivationHeight(null, "77")).isEqualTo(77L);
    assertThat(AereD412DecidedWiring.parseActivationHeight("5", "77")).as("the property wins").isEqualTo(5L);
    for (final String bad : List.of("12x", "", "-5", "1,200")) {
      assertThatThrownBy(() -> AereD412DecidedWiring.parseActivationHeight(bad, null))
          .as("'%s' must refuse, never disarm", bad)
          .isInstanceOf(IllegalStateException.class)
          .hasMessageContaining(AereD412DecidedWiring.CODE_CONF_01);
    }
    assertThatThrownBy(() -> AereD412DecidedWiring.parseActivationHeight(null, "x"))
        .hasMessageContaining(AereD412DecidedWiring.CODE_CONF_01);
  }

  @Test
  public void enforceOfTheOldGateIsRefusedUnderRuleDAndCanNeverBeBuilt() {
    assertThatThrownBy(() -> AereD412DecidedWiring.verifyGateModeOrAbort(100L, "enforce", null))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining(AereD412DecidedWiring.CODE_CONF_02);
    assertThatThrownBy(() -> AereD412DecidedWiring.verifyGateModeOrAbort(100L, null, " ENFORCE "))
        .hasMessageContaining(AereD412DecidedWiring.CODE_CONF_02);
    AereD412DecidedWiring.verifyGateModeOrAbort(100L, "observe", null);
    AereD412DecidedWiring.verifyGateModeOrAbort(100L, null, null);
    assertThat(tipGate(100L, true).isEnforcing())
        .as("under rule D the gate is never ENFORCE, whatever is asked for")
        .isFalse();
    assertThat(tipGate(100L, false).isEnforcing()).isFalse();
  }

  @Test
  public void aReaderGetsNoDecidedHeadAndKeepsTotalDifficulty() {
    assertThat(AereD412DecidedWiring.isValidatorNode(false, List.of(other), local, SEALS)).isFalse();
    assertThat(AereD412DecidedWiring.isValidatorNode(false, List.of(), local, SEALS)).isFalse();
    assertThat(AereD412DecidedWiring.isValidatorNode(true, List.of(other), local, SEALS))
        .as("a node that seals is a validator")
        .isTrue();
    assertThat(AereD412DecidedWiring.isValidatorNode(false, List.of(other, local), local, SEALS))
        .as("a node in the set at the head is a validator")
        .isTrue();
    final MutableBlockchain chain = chain();
    final Comparator<BlockHeader> before = chain.getBlockChoiceRule();
    final Optional<AereDecidedHead> head =
        AereD412DecidedWiring.installHead(
            chain,
            2L,
            AereD412DecidedWiring.isValidatorNode(false, List.of(other), local, SEALS),
            tmp.resolve("reader"),
            m -> {},
            f -> true);
    assertThat(head).as("a reader has no decided head").isEmpty();
    assertThat(chain.getBlockChoiceRule()).as("and keeps total difficulty").isSameAs(before);
  }

  /**
   * D-571: the set at the head seals head + 1, and the node is looked for in it as AerePqIdentity.local
   * names it at that height. A second epoch at {@code bindB} moves row X's ECDSA link from this node's
   * key to another: up to bindB - 1 this node is row X, from bindB it is not (the proposer check already
   * said so), and a node on the new key is row X only from bindB. The earlier form took no height and
   * accepted the link of any installed epoch, so it answered true on both sides of bindB.
   */
  @Test
  public void aValidatorIsJudgedByItsLinkAtTheHeightTheSetSeals() {
    final Address idX = Address.fromHexString("0x00000000000000000000000000000000000000d1");
    final Address moved = Address.fromHexString("0x00000000000000000000000000000000000000c1");
    final long hId = 10L;
    final long bindB = 100L;
    final java.util.TreeMap<Long, PqRegistryV3.Registry> epochs = new java.util.TreeMap<>();
    epochs.put(hId, epochLinking(hId, idX, local));
    epochs.put(bindB, epochLinking(bindB, idX, moved));
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(hId, epochs));
    try {
      assertThat(AereD412DecidedWiring.isValidatorNode(false, List.of(idX), local, bindB - 1)).isTrue();
      assertThat(AereD412DecidedWiring.isValidatorNode(false, List.of(idX), local, bindB))
          .as("a key whose link a newer epoch replaced is no voter from that epoch")
          .isFalse();
      assertThat(AereD412DecidedWiring.isValidatorNode(false, List.of(idX), moved, bindB - 1))
          .as("a key linked only by an epoch not yet in force is no voter before it")
          .isFalse();
      assertThat(AereD412DecidedWiring.isValidatorNode(false, List.of(idX), moved, bindB)).isTrue();
    } finally {
      AerePqIdentity.uninstall();
    }
  }

  /** One row (id, ECDSA link), built from the records: only the link rule is under test. */
  private static PqRegistryV3.Registry epochLinking(
      final long bindHeight, final Address id, final Address link) {
    final PqRegistryV3.Row row =
        new PqRegistryV3.Row(
            0,
            id.getBytes().toArrayUnsafe(),
            new java.util.TreeMap<>(),
            null,
            Map.of(),
            link.getBytes().toArrayUnsafe(),
            null);
    return new PqRegistryV3.Registry(
        2800L, bindHeight, 1, List.of(row), List.of(Bytes32.ZERO), Bytes32.ZERO, Bytes32.ZERO);
  }

  @Test
  public void aValidatorGetsTheDecidedHeadAndItsBlockChoiceRule() {
    final MutableBlockchain chain = chain();
    final List<String> alarms = new ArrayList<>();
    final Optional<AereDecidedHead> head =
        AereD412DecidedWiring.installHead(
            chain,
            3L,
            AereD412DecidedWiring.isValidatorNode(false, List.of(other, local), local, SEALS),
            tmp.resolve("validator"),
            alarms::add,
            f -> false);
    assertThat(head).isPresent();
    assertThat(chain.getBlockChoiceRule())
        .as("the decided head's rule is on the chain")
        .isInstanceOf(AereDecidedBlockChoiceRule.class);
    assertThat(head.get().activationHeight()).isEqualTo(3L);
    assertThat(head.get().decided().number())
        .as("restored: D is block 1 (Q5 stops below the proof height H_ev - 1 = 2)")
        .isEqualTo(1L);
    assertThat(head.get().file()).isEqualTo(tmp.resolve("validator").resolve(AereDecidedHead.FILE_NAME));
    assertThat(alarms).isEmpty();
  }

  @Test
  public void theProductionWiringBecomesTheHookAndPostsTheDecidedHeadToTheEventQueue()
      throws InterruptedException {
    final MutableBlockchain chain = chain();
    final Optional<AereDecidedHead> head =
        AereD412DecidedWiring.installHead(chain, 2L, true, tmp.resolve("wired"), m -> {}, f -> false);
    assertThat(head).isPresent();
    final QbftExtraDataCodec codec = new QbftExtraDataCodec();
    final BftEventQueue queue = new BftEventQueue(100);
    queue.start();
    final ValidatorProvider vp = mock(ValidatorProvider.class);
    when(vp.getValidatorsAtHead()).thenReturn(List.of(local, other));
    try {
      final AereDecidedConsensus wiring =
          AereD412DecidedWiring.installConsensus(
              chain,
              head.get(),
              vp,
              new QbftBlockInterfaceAdaptor(new BftBlockInterface(codec)),
              mock(ValidatorMulticaster.class),
              queue,
              PqAnchorConfig.never(28001L),
              AereD412DecidedWiring.certifiedDecision(PqAnchorConfig.never(28001L), codec, vp, 2L),
              new QbftBlockCodecAdaptor(codec),
              codec,
              tmp.resolve("wired"),
              mock(QbftProtocolSchedule.class));
      assertThat(AereDecidedHook.current()).as("the wiring is the process hook").isSameAs(wiring);
      assertThat(wiring.journalRefused())
          .as("2(c): an empty journal restores nothing and skips nothing")
          .isZero();
      final Hash two = chain.getBlockHashByNumber(2L).orElseThrow();
      assertThat(head.get().advance(two, AereDecidedHead.Proof.Q1))
          .isEqualTo(AereDecidedHead.Outcome.ADVANCED);
      final BftEvent event = queue.poll(5, TimeUnit.SECONDS);
      assertThat(event).as("the move of D reached the BFT event queue").isInstanceOf(NewChainHead.class);
      assertThat(((NewChainHead) event).getNewChainHeadHeader().getHash())
          .as("as a new chain head event for D")
          .isEqualTo(two);
    } finally {
      AereDecidedHook.reset();
    }
  }

  /**
   * Review of step 3 (2026-09-30), BLOCKING 2, in the form of 2026-10-01 (teza Q3, D-470): B1 put the
   * finalized tag on the PARENT of a canonical certified anchor, and on a validator with rule D the
   * canonical head may be a provisional tail. The restart takes the tag only when it is EXACTLY the
   * block a canonical anchor above it decides ({@link AereD412DecidedWiring#finalizedProves}, the answer
   * of {@link AereCertifiedDecision}). Here the anchor at 4 decides its grandparent 2 (the form from
   * H_hdr), so the tag on 3 is not taken and D stays the durable 2. Control on the same fixture: when the
   * anchor decides its parent 3 (the form below H_hdr), the restart takes the tag.
   */
  @Test
  public void aRestartTakesTheFinalizedTagOnlyWhenItsAnchorProvesIt() {
    assertThat(restartAfterACertifiedTail(tmp.resolve("bunic"), 2L))
        .as("the anchor 4 decides 2: the tag on its parent 3 is not taken, the restart keeps the durable D (2)")
        .isEqualTo(2L);
    assertThat(restartAfterACertifiedTail(tmp.resolve("parinte"), 3L))
        .as("control: the same tail and tag, the anchor decides 3, and the restart takes the tag")
        .isEqualTo(3L);
  }

  /** D = 2 durable; a tail 3 <- anchor 4 on top, the tag on 3 (as B1 set it until 2026-10-01); a restart. */
  private long restartAfterACertifiedTail(final Path dir, final long decides) {
    final MutableBlockchain chain = chain();
    final Predicate<BlockHeader> proves =
        AereD412DecidedWiring.finalizedProves(
            chain,
            h -> h == 4L,
            a ->
                Optional.of(
                    new AereDecidedHead.Decided(
                        decides, chain.getBlockHashByNumber(decides).orElseThrow())));
    final AereDecidedHead first =
        AereD412DecidedWiring.installHead(chain, 2L, true, dir, m -> {}, proves).orElseThrow();
    assertThat(first.advance(chain.getBlockHashByNumber(2L).orElseThrow(), AereDecidedHead.Proof.Q1))
        .isEqualTo(AereDecidedHead.Outcome.ADVANCED);
    final Block anchor = block(chain.getBlockByNumber(3L).orElseThrow());
    chain.appendBlock(anchor, List.of());
    assertThat(chain.getChainHeadBlockNumber()).as("control: the anchor 4 is the canonical head").isEqualTo(4L);
    chain.setFinalized(chain.getBlockHashByNumber(3L).orElseThrow());
    final AereDecidedHead restarted =
        AereD412DecidedWiring.installHead(chain, 2L, true, dir, m -> {}, proves).orElseThrow();
    return restarted.decided().number();
  }

  /**
   * The window between the own round's import and the durable write of D (second review of step 3,
   * 2026-10-01). The node's own round imported block 3 (the chain holds it) and the node stopped before
   * D = 3 was written (the file says 2). Until the afternoon of 2026-10-01 the restart took 3 back from
   * the commit seals of block 3 in the seal cache ({@code sealedHeadEvidence}, the name of this proof was
   * aRestartInTheImportToFsyncWindowTakesTheHeadItsRestoredSealsProve). Those seals carry no round, and a
   * quorum of them over a block does not show it decided (Teorema 1; RF1-4b measured the restart taking
   * an undecided sibling with them), so that evidence is GONE (teza Q3, D-470, step 1 of project 2(c)).
   * The restart keeps the durable 2 and the node runs height 3 again: the window is OPEN until the
   * decision journal (steps 2 and on of 2(c)), and this proof states it. Control: at the restart the
   * cache does hold a quorum of seals over block 3.
   */
  @Test
  public void aRestartInTheImportToFsyncWindowTakesOnlyTheDurableHeadUntilTheJournal() {
    final MutableBlockchain chain = chain();
    final Path dir = tmp.resolve("window");
    PqSealCache.instance().clear();
    try {
      final AereDecidedHead first =
          AereD412DecidedWiring.installHead(chain, 2L, true, dir, m -> {}, f -> false).orElseThrow();
      assertThat(first.advance(chain.getBlockHashByNumber(2L).orElseThrow(), AereDecidedHead.Proof.Q1))
          .isEqualTo(AereDecidedHead.Outcome.ADVANCED);
      assertThat(chain.getChainHeadBlockNumber()).as("control: the chain holds block 3").isEqualTo(3L);
      final Hash three = chain.getBlockHashByNumber(3L).orElseThrow();
      PqSealCache.instance()
          .record(
              3L,
              three, 0,
              List.of(
                  new FalconSeal(0, Bytes.of(1)),
                  new FalconSeal(1, Bytes.of(1)),
                  new FalconSeal(2, Bytes.of(1))));
      assertThat(PqSealCache.instance().sealsFor(3L, three, 0))
          .as("control: at the restart the cache holds three seals over block 3, a quorum of four")
          .hasSize(3);
      final List<String> alarms = new ArrayList<>();
      final AereDecidedHead restarted =
          AereD412DecidedWiring.installHead(chain, 2L, true, dir, alarms::add, f -> false).orElseThrow();
      assertThat(restarted.decided().number())
          .as("the restart keeps the durable D, 2: round-free seals over block 3 prove nothing")
          .isEqualTo(2L);
      assertThat(new QbftBlockchainAdaptor(chain, restarted).getChainHeadBlockNumber())
          .as("the controller's head after the restart is D = 2: height 3 runs again (the window of the journal)")
          .isEqualTo(2L);
      assertThat(alarms).as("no alarm at such a restart").isEmpty();
    } finally {
      PqSealCache.instance().clear();
    }
  }

  /**
   * Teza Q3 (D-470, 2026-10-01), project 1(a): the builder's decision counts f + 1 in the set that
   * decides the anchor's PARENT p (the set FOR p, the one R2 checks the certificate against), not the set
   * after p. With a vote in p the two differ: thirteen validators decide p (f + 1 = 5), ten remain after
   * it (f + 1 = 4). Four verified seals of members of both are not f + 1 of the thirteen: nothing is
   * decided. Control on the same certificate: when the set for p is the ten, the grandparent is decided.
   */
  @Test
  public void theCertifiedDecisionCountsTheSetThatDecidesTheParent() {
    final long chainId = 220_880L;
    final List<Address> thirteen = new ArrayList<>();
    for (int i = 0; i < 13; i++) {
      thirteen.add(Address.fromHexString("0x" + "0".repeat(38) + "c" + Integer.toHexString(i)));
    }
    final List<Address> ten = thirteen.subList(0, 10);
    final QbftExtraDataCodec codec = new QbftExtraDataCodec();
    final PqAnchorConfig config =
        new PqAnchorConfig(chainId, 3L, Map.of(3L, 4), OptionalInt.empty(), false);
    final Block g = bftBlock(codec, null, thirteen, List.of());
    final Block b1 = bftBlock(codec, g, thirteen, List.of());
    final Block p = bftBlock(codec, b1, ten, List.of());
    final Bytes32 message = PqAnchor.commitMessage(chainId, 2L, p.getHash().getBytes());
    final List<FalconSeal> four = new ArrayList<>();
    for (int i = 0; i < 4; i++) {
      four.add(new FalconSeal(i, Bytes.of(1)));
    }
    final Block anchor = bftBlock(codec, p, ten, four);
    final MutableBlockchain chain =
        InMemoryKeyValueStorageProvider.createInMemoryBlockchain(
            g, BftBlockHeaderFunctions.forOnchainBlock(codec));
    chain.appendBlock(b1, List.of());
    chain.appendBlock(p, List.of());
    chain.appendBlock(anchor, List.of());
    final PqSignerRegistry registry =
        new PqSignerRegistry() {
          @Override
          public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
            return validatorIndex >= 0 && validatorIndex < 13 ? thirteen.get(validatorIndex) : null;
          }

          @Override
          public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
            return addressForIndexAtHistoric(blockNumber, validatorIndex);
          }

          @Override
          public boolean verifyAtHistoric(
              final long blockNumber,
              final int validatorIndex,
              final Bytes m,
              final Bytes signature) {
            return blockNumber == 2L && m.equals(message) && signature.equals(Bytes.of(1));
          }

          @Override
          public boolean verifyAtOwnHead(
              final long blockNumber,
              final int validatorIndex,
              final Bytes m,
              final Bytes signature) {
            return verifyAtHistoric(blockNumber, validatorIndex, m, signature);
          }
        };
    final ValidatorProvider vote = mock(ValidatorProvider.class);
    when(vote.getValidatorsForBlock(any())).thenReturn(thirteen);
    when(vote.getValidatorsAfterBlock(any())).thenReturn(ten);
    assertThat(
            AereD412DecidedWiring.certifiedDecision(config, codec, vote, 2L, registry, h -> true)
                .decidedBy(chain, anchor.getHeader()))
        .as("four verified seals are not f + 1 = 5 of the thirteen that decide p: nothing is decided")
        .isEmpty();
    final ValidatorProvider noVote = mock(ValidatorProvider.class);
    when(noVote.getValidatorsForBlock(any())).thenReturn(ten);
    when(noVote.getValidatorsAfterBlock(any())).thenReturn(ten);
    assertThat(
            AereD412DecidedWiring.certifiedDecision(config, codec, noVote, 2L, registry, h -> true)
                .decidedBy(chain, anchor.getHeader()))
        .as("control: the same four of the ten that decide p are f + 1, and the grandparent is decided")
        .contains(new AereDecidedHead.Decided(1L, b1.getHash()));
  }

  private Block bftBlock(
      final QbftExtraDataCodec codec,
      final Block parent,
      final List<Address> validators,
      final List<FalconSeal> certificate) {
    tag++;
    final long number = parent == null ? 0L : parent.getHeader().getNumber() + 1;
    final BftExtraData extra =
        certificate.isEmpty()
            ? new BftExtraData(
                Bytes32.leftPad(Bytes.ofUnsignedLong(tag)), List.of(), Optional.empty(), 0, validators)
            : new BftExtraData(
                Bytes32.leftPad(Bytes.ofUnsignedLong(tag)),
                List.of(),
                Optional.empty(),
                0,
                validators,
                certificate, java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND);
    return new Block(
        new BlockHeaderTestFixture()
            .number(number)
            .parentHash(parent == null ? Hash.ZERO : parent.getHash())
            .difficulty(Difficulty.ONE)
            .extraData(codec.encode(extra))
            .timestamp(number)
            .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(codec))
            .buildHeader(),
        BlockBody.empty());
  }

  private PqTipAdoptionGate tipGate(final long hEv, final boolean enforceRequested) {
    final ValidatorProvider vp = mock(ValidatorProvider.class);
    when(vp.getValidatorsForBlock(any())).thenReturn(List.of(local, other));
    return AereD412DecidedWiring.tipGate(
        hEv, vp, local, 28001L, PqSealCache.instance(), (n, i, m, s) -> false, enforceRequested, h -> true);
  }

  private MutableBlockchain chain() {
    final Block g = block(null);
    final MutableBlockchain chain = InMemoryKeyValueStorageProvider.createInMemoryBlockchain(g);
    Block p = g;
    for (int i = 0; i < 3; i++) {
      p = block(p);
      chain.appendBlock(p, List.of());
    }
    return chain;
  }

  private Block block(final Block parent) {
    tag++;
    final long number = parent == null ? 0L : parent.getHeader().getNumber() + 1;
    return new Block(
        new BlockHeaderTestFixture()
            .number(number)
            .parentHash(parent == null ? Hash.ZERO : parent.getHash())
            .difficulty(Difficulty.ONE)
            .extraData(Bytes.ofUnsignedLong(tag))
            .timestamp(number)
            .buildHeader(),
        BlockBody.empty());
  }
}
