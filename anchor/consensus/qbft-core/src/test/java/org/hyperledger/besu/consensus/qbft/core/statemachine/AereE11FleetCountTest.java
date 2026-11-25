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
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.MessageTracker;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.blockcreation.ProposerSelector;
import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Proposal;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.payload.ProposalPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereE11Messages.EBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockValidator;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockchain;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.consensus.qbft.core.types.QbftGossiper;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftNewChainHead;
import org.hyperledger.besu.consensus.qbft.core.types.QbftProtocolSchedule;
import org.hyperledger.besu.consensus.qbft.core.types.QbftReceivedMessageEvent;
import org.hyperledger.besu.consensus.qbft.core.types.QbftValidatorProvider;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.MessageValidatorFactory;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.consensus.qbft.core.validation.PqPrepareEnforcement;
import org.hyperledger.besu.consensus.qbft.core.validation.PqProposalEnforcement;
import org.hyperledger.besu.consensus.qbft.core.validation.PqRoundChangeEnforcement;
import org.hyperledger.besu.consensus.qbft.core.validation.PrepareValidator;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

/**
 * AERE stage E (b), review of E11 (finding MEDIU 1, written 2026-11-12; AIP-22 draft 33, 10.8 "the same bytes are not verified twice
 * on one node", proof 10.11 (10)): the Falcon-512 verifications per received message ON THE CONFIGURATION OF THE FLEET OF CHAIN 2800,
 * where AereE11CountTest counts with the FULL-PQ validation layers disarmed (D-311: a rehearsal without every option of the fleet
 * measures another chain).
 *
 * <p>What is armed as on 2800 (aips/aip22-conformitate/configuratia-2800/noduri-2800.properties): the three layers by their system
 * properties (proposalPq, roundChangePq, preparePq, in the fleet's order and all below H_fin), H_fin by its property and installed by the
 * startup path ({@link AerePqFinality#installFromSystemProperties}: the verifier of the seal layers, FalconSealSupport.verifyAtOwnHead),
 * the memo installed after it as QbftBesuControllerBuilder does, and the chain id of the anchor configuration. Every Falcon-512
 * verification of this node then goes through the ONE production verifier, FalconSealSupport.verifyAtOwnHead (the receive path through
 * PqSignerRegistry.falconSealSupport(), the layers built by fromSystemConfig() through the same), so the figure is the number of
 * invocations of that method on the process-wide instance, replaced here by a spy of itself (AereE09SignWireTest's way to reach it).
 *
 * <p>The height manager is a mock whose handlers make exactly the validation calls of the lab tree's QbftBlockHeightManager for a
 * manager at round 0, through the REAL MessageValidatorFactory (its collaborators accept every block and name the proposer of the
 * proposal): a Proposal of a later round is validated by FutureRoundProposalMessageValidator and then again by the new round's
 * RoundState (QbftBlockHeightManager.handleProposalPayload, startNewRound, QbftRound.handleProposalMessage, RoundState.setProposedBlock);
 * a Proposal of round 0 once; a RoundChange by RoundChangeMessageValidator (RoundChangeManager.appendRoundChangeMessage); a Prepare of
 * the round in progress after its Proposal by the PrepareValidator SubsequentMessageValidator builds (RoundState.addPrepareMessage).
 * The block of AereE11Messages has a zero coinbase, so a round-0 Proposal is refused by ProposalValidator's coinbase check, which comes
 * AFTER ProposalPayloadValidator judged its seal: the count is the one of an accepted proposal. The gossiper is a mock (its own decode
 * below H_e is AereE07GossiperTest's), as in AereE11CountTest.
 *
 * <p>Two figures per scenario, both written to {@code build/aere-e11-fleet-count.tsv} BEFORE any assertion: the verifications, and the
 * memo hits (from H_e every seal a layer judges after the receive path verified it is a hit; below H_e the memo is never consulted).
 * Below H_e (H_e at 100, the same heights 41 and 42) the figures are the ones of the binary of today and must not change (inert); from
 * H_e the budget of 10.8: one verification per seal and carrier on the node, the layers served by the memo.
 */
public class AereE11FleetCountTest {

  private static final long H_E = 40L;
  private static final long H_E_LATER = 100L;
  private static final long HEAD = 40L;
  private static final long H = 41L;
  private static final Path OUT = Path.of("build", "aere-e11-fleet-count.tsv");
  // the FULL-PQ layers as on 2800 (proposalPq 17,400,000, roundChangePq 17,550,000, preparePq 17,700,000, H_fin 24,300,000), the same
  // order below H_FIN = 20 here, and H_fin by its own property (the startup path reads it)
  private static final String[][] FLEET = {
    {PqProposalEnforcement.PROPERTY_FORK_BLOCK, "11"},
    {PqRoundChangeEnforcement.PROPERTY_FORK_BLOCK, "13"},
    {PqPrepareEnforcement.PROPERTY_FORK_BLOCK, "14"},
    {AerePqFinality.PROPERTY, Long.toString(AereD412Fixture.H_FIN)}
  };

  private AereD412Fixture fx;
  private AereE11Messages msgs;
  private FalconSealSupport falcon;
  private AereVerificationMemo memo;
  private MessageValidatorFactory factory;
  private final AtomicLong headNumber = new AtomicLong(HEAD);
  private final List<Boolean> proposalsAccepted = new ArrayList<>();
  private final List<Boolean> othersAccepted = new ArrayList<>();

  @BeforeEach
  public void setUp() throws Exception {
    AereDecidedHook.reset();
    for (final String[] p : FLEET) {
      System.clearProperty(p[0]);
    }
    // the process-wide Falcon subsystem, fresh, then a spy of itself in its place: every verification of the node is counted there
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
    falcon = Mockito.spy(FalconSealSupport.instance());
    f.set(null, falcon);
    fx = new AereD412Fixture(4, true);
    fx.installFinality();
    msgs = new AereE11Messages(fx);
    for (final String[] p : FLEET) {
      System.setProperty(p[0], p[1]);
    }
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(AereD412Fixture.CHAIN, 1L, Map.of(1L, 0), OptionalInt.empty(), false));
    AerePqEcdsaFree.install(H_E);
    AerePqFinality.installFromSystemProperties(AereD412Fixture.CHAIN);
    memo = new AereVerificationMemo();
    AerePqFinality.installMemo(memo);
    PqCommitEnforcement.useGrammarExtrasForTesting(h -> false);
    factory = factory();
    headNumber.set(HEAD);
    proposalsAccepted.clear();
    othersAccepted.clear();
  }

  @AfterEach
  public void tearDown() throws Exception {
    AerePqFinality.installMemo(null);
    AerePqEcdsaFree.uninstall();
    PqCommitEnforcement.useGrammarExtrasForTesting(null);
    AereD412Fixture.uninstallAll();
    AereDecidedHook.reset();
    for (final String[] p : FLEET) {
      System.clearProperty(p[0]);
    }
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }

  // ------------------------------------------------------------------------------------- from H_e: the budget of 10.8 on the fleet

  @Test
  public void aPrepareOfTheRoundInProgressFromHe() {
    final QbftController c = controller();
    final long[] n = arrive(c, QbftV1.PREPARE, AereE11Messages.prepare(msgs.preparePayload(2, H, 0, AereE11Messages.block(H, 1).getHash())));
    record("prepare", "he-current", n);
    assertThat(othersAccepted).containsExactly(true);
    assertThat(n[0]).isEqualTo(1L);
    assertThat(n[1]).isEqualTo(1L);
  }

  @Test
  public void aBareRoundChangeOfTheHeightInProgressFromHe() {
    final QbftController c = controller();
    final long[] n = arrive(c, QbftV1.ROUND_CHANGE, msgs.roundChange(3, H, 1, Optional.empty(), List.of()));
    record("roundchange-bare", "he-current", n);
    assertThat(othersAccepted).containsExactly(true);
    assertThat(n[0]).isEqualTo(2L);
    assertThat(n[1]).isEqualTo(1L);
  }

  @Test
  public void aPreparedRoundChangeOfTheHeightInProgressFromHe() {
    final QbftController c = controller();
    final EBlock b = AereE11Messages.block(H, 7);
    final long[] n = arrive(c, QbftV1.ROUND_CHANGE, msgs.roundChange(3, H, 2, Optional.of(b), msgs.prepares(H, 1, b.getHash(), 0, 1, 2)));
    record("roundchange-prepared-3", "he-current", n);
    assertThat(othersAccepted).containsExactly(true);
    // the wire seal, ROUNDCHANGE-1 and the three nested PREPARE-1 once; the layers judge the four seals again, all served by the memo
    assertThat(n[0]).isEqualTo(5L);
    assertThat(n[1]).isEqualTo(4L);
  }

  @Test
  public void aRoundZeroProposalOfTheHeightInProgressFromHe() {
    final QbftController c = controller();
    final long[] n = arrive(c, QbftV1.PROPOSAL, msgs.proposal(0, H, 0, AereE11Messages.block(H, 3), List.of(), List.of()));
    record("proposal-r0", "he-current", n);
    assertThat(proposalsAccepted).hasSize(1);
    assertThat(n[0]).isEqualTo(2L);
    assertThat(n[1]).isEqualTo(1L);
  }

  @Test
  public void aRoundTwoProposalWithItsCertificateOfTheHeightInProgressFromHe() {
    final QbftController c = controller();
    final long[] n = arrive(c, QbftV1.PROPOSAL, roundTwoProposal(H, 0));
    record("proposal-r2-3rc-3prep", "he-current", n);
    // a proposal of a later round is validated twice by the height manager (as a future round, then by the round it starts)
    assertThat(proposalsAccepted).containsExactly(true, true);
    // 8 on the receive path (the wire seal, PROPOSAL-1, three ROUNDCHANGE-1, three PREPARE-1); 2 x 7 seals judged by the layers, all
    // served by the memo
    assertThat(n[0]).isEqualTo(8L);
    assertThat(n[1]).isEqualTo(14L);
  }

  @Test
  public void aRoundZeroProposalOfTheNextHeightFromHe() {
    final QbftController c = controller();
    final long[] arrival = arrive(c, QbftV1.PROPOSAL, msgs.proposal(1, H + 1, 0, AereE11Messages.block(H + 1, 3), List.of(), List.of()));
    final long[] replay = startNextHeight(c);
    record("proposal-r0", "he-future-arrival", arrival);
    record("proposal-r0", "he-future-replay", replay);
    assertThat(proposalsAccepted).hasSize(1);
    assertThat(arrival[0] + replay[0]).isEqualTo(2L);
    assertThat(arrival[1] + replay[1]).isEqualTo(1L);
  }

  @Test
  public void aPreparedRoundChangeOfTheNextHeightFromHe() {
    final QbftController c = controller();
    final EBlock b = AereE11Messages.block(H + 1, 7);
    final long[] arrival =
        arrive(c, QbftV1.ROUND_CHANGE, msgs.roundChange(3, H + 1, 2, Optional.of(b), msgs.prepares(H + 1, 1, b.getHash(), 0, 1, 2)));
    final long[] replay = startNextHeight(c);
    record("roundchange-prepared-3", "he-future-arrival", arrival);
    record("roundchange-prepared-3", "he-future-replay", replay);
    assertThat(othersAccepted).containsExactly(true);
    assertThat(arrival[0]).isEqualTo(2L);
    assertThat(arrival[0] + replay[0]).isEqualTo(5L);
    assertThat(arrival[1] + replay[1]).isEqualTo(4L);
  }

  @Test
  public void aRoundTwoProposalOfTheNextHeightFromHe() {
    final QbftController c = controller();
    final long[] arrival = arrive(c, QbftV1.PROPOSAL, roundTwoProposal(H + 1, 1));
    final long[] replay = startNextHeight(c);
    record("proposal-r2-3rc-3prep", "he-future-arrival", arrival);
    record("proposal-r2-3rc-3prep", "he-future-replay", replay);
    assertThat(proposalsAccepted).containsExactly(true, true);
    assertThat(arrival[0]).isEqualTo(2L);
    assertThat(arrival[0] + replay[0]).isEqualTo(8L);
    assertThat(arrival[1] + replay[1]).isEqualTo(14L);
  }

  // ------------------------------------------------------------------------------------- below H_e: the figures of today, unchanged

  @Test
  public void aPrepareOfTheRoundInProgressBelowHe() {
    AerePqEcdsaFree.install(H_E_LATER);
    final QbftController c = controller();
    final long[] n = arrive(c, QbftV1.PREPARE, legacyPrepare(2, H, 0, AereE11Messages.block(H, 1).getHash()));
    record("prepare", "below-he-current", n);
    assertThat(othersAccepted).containsExactly(true);
    // the decoder (its own seal, from H_fin) and the layer: the memo is never consulted below H_e
    assertThat(n[0]).isEqualTo(2L);
    assertThat(n[1]).isZero();
  }

  @Test
  public void aBareRoundChangeOfTheHeightInProgressBelowHe() {
    AerePqEcdsaFree.install(H_E_LATER);
    final QbftController c = controller();
    final long[] n = arrive(c, QbftV1.ROUND_CHANGE, legacyRoundChange(3, H, 1, Optional.empty(), List.of()));
    record("roundchange-bare", "below-he-current", n);
    assertThat(othersAccepted).containsExactly(true);
    assertThat(n[0]).isEqualTo(2L);
    assertThat(n[1]).isZero();
  }

  @Test
  public void aPreparedRoundChangeOfTheHeightInProgressBelowHe() {
    AerePqEcdsaFree.install(H_E_LATER);
    final QbftController c = controller();
    final EBlock b = AereE11Messages.block(H, 7);
    final long[] n = arrive(c, QbftV1.ROUND_CHANGE, legacyRoundChange(3, H, 2, Optional.of(b), legacyPrepares(H, 1, b.getHash(), 0, 1, 2)));
    record("roundchange-prepared-3", "below-he-current", n);
    assertThat(othersAccepted).containsExactly(true);
    // the decoder: ROUNDCHANGE-1 and the three PREPARE-1; the layers: the same four again
    assertThat(n[0]).isEqualTo(8L);
    assertThat(n[1]).isZero();
  }

  @Test
  public void aRoundZeroProposalOfTheHeightInProgressBelowHe() {
    AerePqEcdsaFree.install(H_E_LATER);
    final QbftController c = controller();
    final long[] n = arrive(c, QbftV1.PROPOSAL, legacyProposal(0, H, 0, AereE11Messages.block(H, 3), List.of(), List.of()));
    record("proposal-r0", "below-he-current", n);
    assertThat(proposalsAccepted).hasSize(1);
    assertThat(n[0]).isEqualTo(2L);
    assertThat(n[1]).isZero();
  }

  @Test
  public void aRoundTwoProposalWithItsCertificateOfTheHeightInProgressBelowHe() {
    AerePqEcdsaFree.install(H_E_LATER);
    final QbftController c = controller();
    final long[] n = arrive(c, QbftV1.PROPOSAL, legacyRoundTwoProposal(H, 0));
    record("proposal-r2-3rc-3prep", "below-he-current", n);
    assertThat(proposalsAccepted).containsExactly(true, true);
    // the decoder: PROPOSAL-1, three ROUNDCHANGE-1, three PREPARE-1 (7); the layers: 2 x 7
    assertThat(n[0]).isEqualTo(21L);
    assertThat(n[1]).isZero();
  }

  @Test
  public void aRoundTwoProposalOfTheNextHeightBelowHe() {
    AerePqEcdsaFree.install(H_E_LATER);
    final QbftController c = controller();
    final long[] arrival = arrive(c, QbftV1.PROPOSAL, legacyRoundTwoProposal(H + 1, 1));
    final long[] replay = startNextHeight(c);
    record("proposal-r2-3rc-3prep", "below-he-future-arrival", arrival);
    record("proposal-r2-3rc-3prep", "below-he-future-replay", replay);
    assertThat(proposalsAccepted).containsExactly(true, true);
    // below H_e the buffer holds the raw bytes: decoded (7) at arrival and again (7) at the replay, then the layers (2 x 7)
    assertThat(arrival[0]).isEqualTo(7L);
    assertThat(arrival[0] + replay[0]).isEqualTo(28L);
    assertThat(arrival[1] + replay[1]).isZero();
  }

  // ------------------------------------------------------------------------------------- the controller and its height manager

  private QbftController controller() {
    final QbftBlockchain blockchain = mock(QbftBlockchain.class);
    final QbftFinalState finalState = mock(QbftFinalState.class);
    final BaseQbftBlockHeightManager hm41 = mock(BaseQbftBlockHeightManager.class);
    final BaseQbftBlockHeightManager hm42 = mock(BaseQbftBlockHeightManager.class);
    final QbftBlockHeader head = header(HEAD, Hash.ZERO);
    final QbftBlockHeader head41 = header(H, Hash.hash(Bytes.of(4, 1)));
    final QbftBlockHeightManagerFactory factoryOfManagers = mock(QbftBlockHeightManagerFactory.class);
    when(blockchain.getChainHeadHeader()).thenReturn(head);
    when(blockchain.getChainHeadBlockNumber()).thenAnswer(inv -> headNumber.get());
    when(factoryOfManagers.create(any())).thenReturn(hm41, hm42);
    when(hm41.getChainHeight()).thenReturn(H);
    when(hm41.getParentBlockHeader()).thenReturn(head);
    when(hm42.getChainHeight()).thenReturn(H + 1);
    when(hm42.getParentBlockHeader()).thenReturn(head41);
    validatesAsTheHeightManager(hm41, H, head);
    validatesAsTheHeightManager(hm42, H + 1, head41);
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
            AereE11Messages.CODEC);
    c.aereUseMemo(memo);
    c.start();
    return c;
  }

  /**
   * The validation calls of the lab tree's QbftBlockHeightManager (a manager at round 0) for the messages the controller hands it,
   * through the real MessageValidatorFactory, whose validators build their FULL-PQ layers by fromSystemConfig(), as on a fleet node.
   */
  private void validatesAsTheHeightManager(final BaseQbftBlockHeightManager hm, final long height, final QbftBlockHeader parent) {
    doAnswer(
            inv -> {
              final Proposal p = inv.getArgument(0);
              final ConsensusRoundIdentifier r = p.getRoundIdentifier();
              if (r.getRoundNumber() > 0) {
                final boolean future =
                    factory.createFutureRoundProposalMessageValidator(height, parent).validateProposalMessage(p);
                proposalsAccepted.add(future);
                if (!future) {
                  return null;
                }
              }
              proposalsAccepted.add(factory.createMessageValidator(r, parent).validateProposal(p));
              return null;
            })
        .when(hm)
        .handleProposalPayload(any());
    doAnswer(
            inv -> {
              final RoundChange rc = inv.getArgument(0);
              othersAccepted.add(factory.createRoundChangeMessageValidator(height, parent).validate(rc));
              return null;
            })
        .when(hm)
        .handleRoundChangePayload(any());
    doAnswer(
            inv -> {
              final Prepare prepare = inv.getArgument(0);
              othersAccepted.add(
                  new PrepareValidator(
                          fx.addresses(0, 1, 2, 3),
                          prepare.getRoundIdentifier(),
                          prepare.getSignedPayload().getPayload().getDigest())
                      .validate(prepare));
              return null;
            })
        .when(hm)
        .handlePreparePayload(any());
  }

  /** The factory of the lab tree, its collaborators accepting every block and naming row 0 the proposer at H, row 1 at H + 1. */
  private MessageValidatorFactory factory() {
    final ProposerSelector selector = mock(ProposerSelector.class);
    when(selector.selectProposerForRound(any()))
        .thenAnswer(inv -> fx.address(((ConsensusRoundIdentifier) inv.getArgument(0)).getSequenceNumber() == H ? 0 : 1));
    final QbftBlockValidator blockValidator = mock(QbftBlockValidator.class);
    when(blockValidator.validateBlock(any(), any())).thenReturn(new QbftBlockValidator.ValidationResult(true, Optional.empty()));
    final QbftProtocolSchedule schedule = mock(QbftProtocolSchedule.class);
    when(schedule.getBlockValidator(any())).thenReturn(blockValidator);
    final QbftValidatorProvider provider = mock(QbftValidatorProvider.class);
    final Collection<Address> set = fx.addresses(0, 1, 2, 3);
    when(provider.getValidatorsAfterBlock(any())).thenReturn(set);
    final QbftBlockInterface sameBlock =
        new QbftBlockInterface() {
          @Override
          public QbftBlock replaceRoundForCommitBlock(final QbftBlock proposalBlock, final int roundNumber) {
            return proposalBlock;
          }

          @Override
          public QbftBlock replaceRoundAndProposerForProposalBlock(
              final QbftBlock proposalBlock, final int roundNumber, final Address proposer) {
            return proposalBlock;
          }
        };
    return new MessageValidatorFactory(selector, schedule, provider, sameBlock);
  }

  /** [verifications, memo hits] the node spends on one frame, whatever it does with it. */
  private long[] arrive(final QbftController c, final int code, final Bytes data) {
    final long before = falconVerifications();
    final long hits = memo.hits();
    final RawMessage m = new RawMessage(code, data);
    final QbftMessage msg = () -> m;
    final QbftReceivedMessageEvent e = mock(QbftReceivedMessageEvent.class);
    when(e.getMessage()).thenReturn(msg);
    try {
      c.handleMessageEvent(e);
    } catch (final RuntimeException refused) {
      // a refusal thrown to the processor's loop: counted all the same
    }
    return new long[] {falconVerifications() - before, memo.hits() - hits};
  }

  /** Height 42 starts (block 41 is the new head): [verifications, memo hits] of the replay of the held messages. */
  private long[] startNextHeight(final QbftController c) {
    final long before = falconVerifications();
    final long hits = memo.hits();
    headNumber.set(H);
    try {
      c.handleNewBlockEvent(new QbftNewChainHead(header(H, Hash.hash(Bytes.of(4, 1)))));
    } catch (final RuntimeException refused) {
      // counted all the same
    }
    return new long[] {falconVerifications() - before, memo.hits() - hits};
  }

  /** The Falcon-512 verifications of this process: the invocations of the production verifier's two doors on its instance. */
  private long falconVerifications() {
    return Mockito.mockingDetails(falcon).getInvocations().stream()
        .filter(i -> "verifyAtOwnHead".equals(i.getMethod().getName()) || "verifyAtHistoric".equals(i.getMethod().getName()))
        .count();
  }

  private static void record(final String type, final String path, final long[] n) {
    try {
      Files.createDirectories(OUT.getParent());
      Files.writeString(
          OUT,
          type + "\t" + path + "\t" + n[0] + "\t" + n[1] + "\n",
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

  // ------------------------------------------------------------------------------------- messages

  /** From H_e (10.7): a round-2 proposal of row {@code proposer} re-proposing the value prepared at round 1, three RC, three prepares. */
  private Bytes roundTwoProposal(final long h, final int proposer) {
    final EBlock b = AereE11Messages.block(h, 7);
    final List<Bytes> rcs =
        List.of(
            msgs.nestedRoundChange(1, h, 2, Optional.of(new PreparedRoundMetadata(b.getHash(), 1))),
            msgs.nestedRoundChange(2, h, 2, Optional.empty()),
            msgs.nestedRoundChange(3, h, 2, Optional.empty()));
    return msgs.proposal(proposer, h, 2, b, rcs, msgs.prepares(h, 1, b.getHash(), 0, 1, 2));
  }

  /** Below H_e: the same proposal, every envelope an ECDSA signature of the row's node key (the form of today). */
  private Bytes legacyRoundTwoProposal(final long h, final int proposer) {
    final EBlock b = AereE11Messages.block(h, 7);
    final List<Bytes> rcs =
        List.of(
            ecdsa(roundChangePayload(1, h, 2, Optional.of(new PreparedRoundMetadata(b.getHash(), 1))), 1),
            ecdsa(roundChangePayload(2, h, 2, Optional.empty()), 2),
            ecdsa(roundChangePayload(3, h, 2, Optional.empty()), 3));
    return legacyProposal(proposer, h, 2, b, rcs, legacyPrepares(h, 1, b.getHash(), 0, 1, 2));
  }

  private Bytes ecdsa(final Payload payload, final int signer) {
    final SECPSignature s =
        fx.nodes.getNode(signer).getNodeKey().sign(Bytes32.wrap(payload.hashForSignature().getBytes()));
    return AereE11Messages.signedData(payload.encoded(), s.encodedBytes());
  }

  private FalconSeal seal(final int signer, final Bytes32 message) {
    return fx.falconSeal(signer, signer, message);
  }

  private PreparePayload preparePayload(final int signer, final long h, final int round, final Hash digest) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 m = new PreparePayload(r, digest, Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return new PreparePayload(r, digest, Optional.of(seal(signer, m)));
  }

  private RoundChangePayload roundChangePayload(
      final int signer, final long h, final int round, final Optional<PreparedRoundMetadata> meta) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 m = new RoundChangePayload(r, meta, Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return new RoundChangePayload(r, meta, Optional.of(seal(signer, m)));
  }

  private Bytes legacyPrepare(final int signer, final long h, final int round, final Hash digest) {
    return ecdsa(preparePayload(signer, h, round, digest), signer);
  }

  private List<Bytes> legacyPrepares(final long h, final int round, final Hash digest, final int... signers) {
    final List<Bytes> out = new ArrayList<>();
    for (final int s : signers) {
      out.add(legacyPrepare(s, h, round, digest));
    }
    return out;
  }

  /** [sd, block or 0xc0, 0x80, prepares], the signed data with an ECDSA envelope. */
  private Bytes legacyRoundChange(
      final int signer, final long h, final int round, final Optional<EBlock> prepared, final List<Bytes> prepares) {
    final Optional<PreparedRoundMetadata> meta = prepared.map(b -> new PreparedRoundMetadata(b.getHash(), round - 1));
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(ecdsa(roundChangePayload(signer, h, round, meta), signer));
    if (prepared.isPresent()) {
      AereE11Messages.CODEC.writeTo(prepared.get(), o);
    } else {
      o.writeEmptyList();
    }
    o.writeBytes(Bytes.EMPTY);
    o.startList();
    for (final Bytes p : prepares) {
      o.writeRaw(p);
    }
    o.endList();
    o.endList();
    return o.encoded();
  }

  /** [sd, [round changes, prepares]], the signed data with an ECDSA envelope. */
  private Bytes legacyProposal(
      final int proposer, final long h, final int round, final EBlock b, final List<Bytes> rcs, final List<Bytes> prepares) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 m =
        new ProposalPayload(r, b, AereE11Messages.CODEC, Optional.empty(), Optional.empty())
            .pqSealMessage(AereD412Fixture.CHAIN)
            .orElseThrow();
    final ProposalPayload payload =
        new ProposalPayload(r, b, AereE11Messages.CODEC, Optional.empty(), Optional.of(seal(proposer, m)));
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(ecdsa(payload, proposer));
    o.startList();
    o.startList();
    for (final Bytes rc : rcs) {
      o.writeRaw(rc);
    }
    o.endList();
    o.startList();
    for (final Bytes p : prepares) {
      o.writeRaw(p);
    }
    o.endList();
    o.endList();
    o.endList();
    return o.encoded();
  }
}
