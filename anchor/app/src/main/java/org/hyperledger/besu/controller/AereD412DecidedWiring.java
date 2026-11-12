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

import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedBlockChoiceRule;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqHeaderSeal;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftEventQueue;
import org.hyperledger.besu.consensus.common.bft.BftExtraDataCodec;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.events.NewChainHead;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.AereDecidedChainView;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockAdaptor;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecidedConsensus;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecisionJournal;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.types.QbftProtocolSchedule;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.RLP;

import java.nio.file.Path;
import java.time.Clock;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongPredicate;
import java.util.function.Predicate;

import org.apache.tuweni.bytes.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE D-412 / the DECIDED HEAD (rule D), step 3: the decisions the QBFT controller builder makes
 * about rule D, in one place a proof can call directly:
 *
 * <ul>
 *   <li>H_ev ({@value #PROPERTY_HEV} / {@value #ENV_HEV}): UNSET means rule D is off and the node is
 *       exactly as before; present but not a non-negative height refuses to start ({@value
 *       #CODE_CONF_01}), never a silent disarm;
 *   <li>the propagation adoption gate: with rule D it is ALLOW (the D-419 gate is kept as an OBSERVE
 *       counter and never refuses), and ENFORCE asked for explicitly refuses to start ({@value
 *       #CODE_CONF_02}, "replaced by rule D"); without rule D the gate is exactly today's;
 *   <li>the decided head, its block choice rule and the wiring go on VALIDATORS only (a node that seals
 *       or is in the set at the head); readers keep total difficulty, finalized (B1) and the anchor
 *       bound (B2), unchanged;
 *   <li>what a certified anchor proves decided has ONE answer, {@link AereCertifiedDecision} (teza Q3,
 *       D-470, 2026-10-01): below H_hdr the anchor's parent, from H_hdr its grandparent on f + 1
 *       re-verified seals of distinct members, with the parent at or above H_ev. Q3 ({@link
 *       #installConsensus}), the finalized tags (B1, the builder) and the restart ({@link
 *       #finalizedProves}) all read it;
 *   <li>at a restart D is taken from the durable file FIRST, and from the finalized tag only when it
 *       is what a canonical anchor above it decides and is on the durable D's line. The head the
 *       restored post-quantum commit seals proved ({@code sealedHeadEvidence}, 2026-10-01 morning) is
 *       GONE: those seals carry no round, so a quorum of them over a block never showed it decided
 *       (Teorema 1; RF1-4b measured it taking an undecided sibling). The window between the own
 *       round's import and the durable write of D is open again until the decision journal (project
 *       2(c), steps 2 and on).
 * </ul>
 *
 * <p>The builder's own lines (the adaptor and the final state with D, the wiring installed, the
 * validator decision) are measured by {@code AereD412BuilderTest}, which runs the real builder.
 */
public final class AereD412DecidedWiring {

  private static final Logger LOG = LoggerFactory.getLogger(AereD412DecidedWiring.class);

  /** System property: H_ev, the height from which rule D applies. Unset: rule D is off. */
  public static final String PROPERTY_HEV = "aere.d412.hev";

  /** Environment twin of {@link #PROPERTY_HEV}. */
  public static final String ENV_HEV = "AERE_D412_HEV";

  /** H_ev is present but not a non-negative block height. */
  public static final String CODE_CONF_01 = "AERE-D412-CONF-01";

  /** ENFORCE of the propagation adoption gate was asked for on a node with rule D. */
  public static final String CODE_CONF_02 = "AERE-D412-CONF-02";

  private AereD412DecidedWiring() {}

  /**
   * H_ev from a property and an environment value (the property wins).
   *
   * @param property the system property value, possibly null
   * @param env the environment value, possibly null
   * @return H_ev, or {@link AerePqIdentity#NEVER} when neither is set
   * @throws IllegalStateException {@value #CODE_CONF_01} when a value is present but not a
   *     non-negative decimal height
   */
  static long parseActivationHeight(final String property, final String env) {
    final String raw = property != null ? property : env;
    if (raw == null) {
      return AerePqIdentity.NEVER;
    }
    try {
      final long h = Long.parseLong(raw.trim());
      if (h < 0) {
        throw new NumberFormatException("negative");
      }
      return h;
    } catch (final NumberFormatException e) {
      throw new IllegalStateException(
          CODE_CONF_01
              + ": "
              + PROPERTY_HEV
              + " / "
              + ENV_HEV
              + " is set but not a non-negative block height: '"
              + raw
              + "'. A mistyped value must refuse to start, never silently disarm rule D.");
    }
  }

  /**
   * H_ev of this process.
   *
   * @return H_ev, or {@link AerePqIdentity#NEVER}
   */
  public static long activationHeightFromSystem() {
    return parseActivationHeight(System.getProperty(PROPERTY_HEV), System.getenv(ENV_HEV));
  }

  /**
   * Whether rule D is configured.
   *
   * @param hEv H_ev
   * @return true when H_ev is set
   */
  public static boolean configured(final long hEv) {
    return hEv != AerePqIdentity.NEVER;
  }

  /**
   * Refuse ENFORCE of the propagation adoption gate on a node with rule D.
   *
   * @param hEv H_ev
   * @param property the gate-mode property value, possibly null
   * @param env the gate-mode environment value, possibly null
   * @throws IllegalStateException {@value #CODE_CONF_02}
   */
  static void verifyGateModeOrAbort(final long hEv, final String property, final String env) {
    if (configured(hEv) && PqTipAdoptionGate.enforceRequested(property, env)) {
      throw new IllegalStateException(
          CODE_CONF_02
              + ": the propagation adoption gate ENFORCE ("
              + PqTipAdoptionGate.PROPERTY_MODE
              + " / "
              + PqTipAdoptionGate.ENV_MODE
              + ") is replaced by rule D on this node (H_ev="
              + hEv
              + "); ENFORCE refused a block the fleet had decided and wedged a validator (D-419)."
              + " Remove the setting: with rule D the gate is ALLOW and the decided head decides.");
    }
  }

  /**
   * {@link #verifyGateModeOrAbort} on this process's configuration.
   *
   * @param hEv H_ev
   */
  public static void verifyGateModeFromSystemOrAbort(final long hEv) {
    verifyGateModeOrAbort(
        hEv,
        System.getProperty(PqTipAdoptionGate.PROPERTY_MODE),
        System.getenv(PqTipAdoptionGate.ENV_MODE));
  }

  /**
   * The propagation adoption gate of this process: without rule D exactly today's gate; with rule D
   * the same gate held in OBSERVE (a counter that adopts every block).
   *
   * @param hEv H_ev
   * @param validatorProvider the validator provider
   * @param localAddress this node's ECDSA address
   * @param chainId the chain id
   * @return the gate
   */
  public static PqTipAdoptionGate tipGate(
      final long hEv,
      final ValidatorProvider validatorProvider,
      final Address localAddress,
      final long chainId) {
    if (!configured(hEv)) {
      return new PqTipAdoptionGate(validatorProvider, localAddress, chainId);
    }
    return tipGate(
        hEv,
        validatorProvider,
        localAddress,
        chainId,
        PqSealCache.instance(),
        (n, i, m, s) -> PqSignerRegistry.falconSealSupport().verifyAtHistoric(n, i, m, s),
        PqTipAdoptionGate.enforceRequested(
            System.getProperty(PqTipAdoptionGate.PROPERTY_MODE),
            System.getenv(PqTipAdoptionGate.ENV_MODE)),
        AerePqHeaderSeal::active);
  }

  /**
   * The gate with every input given (for the proofs): ENFORCE only when asked for AND rule D is off.
   *
   * @param hEv H_ev
   * @param validatorProvider the validator provider
   * @param localAddress this node's ECDSA address
   * @param chainId the chain id
   * @param cache the seal cache
   * @param verifier the seal verifier
   * @param enforceRequested whether ENFORCE was asked for
   * @param stage5Active whether a height is at or above H_hdr
   * @return the gate
   */
  static PqTipAdoptionGate tipGate(
      final long hEv,
      final ValidatorProvider validatorProvider,
      final Address localAddress,
      final long chainId,
      final PqSealCache cache,
      final PqTipAdoptionGate.SealVerifier verifier,
      final boolean enforceRequested,
      final LongPredicate stage5Active) {
    final boolean enforce = enforceRequested && !configured(hEv);
    return new PqTipAdoptionGate(
        validatorProvider, localAddress, chainId, cache, verifier, enforce, stage5Active);
  }

  /**
   * Whether this node is a validator for rule D: it seals (holds a validator's post-quantum key) or
   * it is in the set at the head.
   *
   * <p>D-571 (2026-10-29): the set at the head is the set that seals head + 1, so this node is looked
   * for in it as {@link AerePqIdentity#local} names it at head + 1, not by its link in any epoch.
   *
   * @param signingEnabled whether this node seals
   * @param validatorsAtHead the set at the head
   * @param localAddress this node's ECDSA address
   * @param height the height the set at the head seals (head + 1)
   * @return true for a validator
   */
  public static boolean isValidatorNode(
      final boolean signingEnabled,
      final Collection<Address> validatorsAtHead,
      final Address localAddress,
      final long height) {
    if (signingEnabled) {
      return true;
    }
    for (final Address a : validatorsAtHead) {
      if (AerePqIdentity.isLocal(a, localAddress, height)) {
        return true;
      }
    }
    return false;
  }

  /**
   * The node's {@link AereCertifiedDecision}: the ONE answer to "which block does this anchor's
   * certificate prove decided?", read by Q3, by the finalized tags (B1) and by the restart (teza Q3,
   * D-470, 2026-10-01). It replaces the Keff reading of 2026-09-30 ({@code certifiedAnchorKeff}): what
   * proves is the number of seals of distinct members that verify NOW, at the parent's height, against
   * the anchored registry, not the number the configuration asks for.
   *
   * @param anchorConfig the anchor configuration
   * @param extraDataCodec decodes a header's extra data
   * @param validatorProvider the validator provider (the set that decides a block)
   * @param hEv H_ev, or {@link AerePqIdentity#NEVER}
   * @return the decision
   */
  public static AereCertifiedDecision certifiedDecision(
      final PqAnchorConfig anchorConfig,
      final BftExtraDataCodec extraDataCodec,
      final ValidatorProvider validatorProvider,
      final long hEv) {
    return certifiedDecision(
        anchorConfig,
        extraDataCodec,
        validatorProvider,
        hEv,
        PqSignerRegistry.falconSealSupport(),
        AerePqHeaderSeal::active);
  }

  /**
   * {@link #certifiedDecision(PqAnchorConfig, BftExtraDataCodec, ValidatorProvider, long)} with the
   * registry and H_hdr given (for the proofs). The set that decides the parent p is the set FOR p
   * ({@code getValidatorsForBlock}, the set R2 checks the certificate against), not the set after p:
   * with a vote in p the two differ, and so does f.
   *
   * @param anchorConfig the anchor configuration
   * @param extraDataCodec decodes a header's extra data
   * @param validatorProvider the validator provider
   * @param hEv H_ev
   * @param registry the Falcon registry
   * @param headerSealActive whether a height is at or above H_hdr
   * @return the decision
   */
  static AereCertifiedDecision certifiedDecision(
      final PqAnchorConfig anchorConfig,
      final BftExtraDataCodec extraDataCodec,
      final ValidatorProvider validatorProvider,
      final long hEv,
      final PqSignerRegistry registry,
      final LongPredicate headerSealActive) {
    return new AereCertifiedDecision(
        anchorConfig,
        extraDataCodec,
        registry,
        validatorProvider::getValidatorsForBlock,
        headerSealActive,
        hEv);
  }

  /**
   * Whether the finalized tag's header F is proved decided, the guard a restart applies before D is
   * taken from it: F counts only when a canonical anchor at F + 1 or F + 2 (the parent below H_hdr, the
   * grandparent from H_hdr) has a certificate whose decision is EXACTLY F ({@link
   * AereCertifiedDecision#decidedBy}, the same answer as Q3 and B1; teza Q3, D-470, 2026-10-01). Until
   * that day the guard was "F + 1 is a certified anchor with Keff >= f + 1", which took the parent of an
   * anchor whose round-free seals proved nothing (RF1-4).
   *
   * @param blockchain the chain
   * @param anchorHeight whether a height is an anchor height
   * @param decision the block a stored anchor's certificate decides, empty when none
   * @return the predicate on F's header
   */
  public static Predicate<BlockHeader> finalizedProves(
      final Blockchain blockchain,
      final LongPredicate anchorHeight,
      final Function<BlockHeader, Optional<AereDecidedHead.Decided>> decision) {
    return f -> {
      for (long a = f.getNumber() + 1L; a <= f.getNumber() + 2L; a++) {
        if (!anchorHeight.test(a)) {
          continue;
        }
        final Optional<BlockHeader> anchor = blockchain.getBlockHeader(a);
        if (anchor.isEmpty()) {
          continue;
        }
        final Optional<AereDecidedHead.Decided> decided = decision.apply(anchor.get());
        if (decided.isPresent()
            && decided.get().number() == f.getNumber()
            && decided.get().hash().equals(f.getHash())) {
          return true;
        }
      }
      return false;
    };
  }

  /**
   * {@link #finalizedProves(Blockchain, LongPredicate, Function)} over the node's anchor configuration
   * and its {@link AereCertifiedDecision}.
   *
   * @param blockchain the chain
   * @param anchorConfig the anchor configuration
   * @param decision the node's decision ({@link #certifiedDecision})
   * @return the predicate on the finalized tag's header
   */
  public static Predicate<BlockHeader> finalizedProves(
      final Blockchain blockchain,
      final PqAnchorConfig anchorConfig,
      final AereCertifiedDecision decision) {
    return finalizedProves(blockchain, anchorConfig::anchorAppliesAt, decision.over(blockchain));
  }

  /**
   * The decided head of a validator with rule D, with its block choice rule installed on the chain
   * and D restored (Q6: the durable file first, then the finalized tag only when {@code
   * finalizedProves} says a canonical anchor's certificate decides it and it is on the durable D's
   * line). No other restart evidence: the head proved by restored post-quantum commit seals is gone
   * (teza Q3, D-470, 2026-10-01). Nothing for a reader or without rule D.
   *
   * @param blockchain the chain
   * @param hEv H_ev
   * @param validator whether this node is a validator ({@link #isValidatorNode})
   * @param dataDirectory the node's data directory
   * @param alarm the path a human reads
   * @param finalizedProves the restart guard on the finalized tag ({@link #finalizedProves})
   * @return the decided head, or empty
   */
  public static Optional<AereDecidedHead> installHead(
      final MutableBlockchain blockchain,
      final long hEv,
      final boolean validator,
      final Path dataDirectory,
      final Consumer<String> alarm,
      final Predicate<BlockHeader> finalizedProves) {
    return installHead(blockchain, hEv, validator, dataDirectory, alarm, finalizedProves, "");
  }

  /**
   * {@link #installHead(MutableBlockchain, long, boolean, Path, Consumer, Predicate)} with this
   * node's address, which the directory of rule D's durable state records and compares (AERE
   * D-587: another node at the same data path does not adopt that state).
   *
   * @param blockchain the chain
   * @param hEv H_ev
   * @param validator whether this node is a validator ({@link #isValidatorNode})
   * @param dataDirectory the node's data directory
   * @param alarm the path a human reads
   * @param finalizedProves the restart guard on the finalized tag ({@link #finalizedProves})
   * @param nodeIdentity this node's address (0x...), or empty when unknown
   * @return the decided head, or empty
   */
  public static Optional<AereDecidedHead> installHead(
      final MutableBlockchain blockchain,
      final long hEv,
      final boolean validator,
      final Path dataDirectory,
      final Consumer<String> alarm,
      final Predicate<BlockHeader> finalizedProves,
      final String nodeIdentity) {
    if (!configured(hEv) || !validator) {
      LOG.info(
          "AERE D-412 rule D: {}; the block choice rule stays total difficulty on this node",
          configured(hEv) ? "not a validator (reader)" : "H_ev unset");
      return Optional.empty();
    }
    // AERE D-587 (2026-11-05): rule D's durable state (this file and the journal of decisions) lives in the directory of
    // aere.pq.decided.stateDir, the data directory when unset; it is moved there, or refused with a named code, before it
    // is read (a host's local disk keeps both writes off a network volume that can stop, 2800 on 2026-11-04)
    final Path aereStateDirectory =
        AereDecidedStateDir.prepare(
            dataDirectory, AereDecidedStateDir.fromSystem(dataDirectory), nodeIdentity);
    final AereDecidedHead head =
        new AereDecidedHead(
            blockchain,
            hEv,
            AereDecidedStateDir.headFile(aereStateDirectory),
            AereDecidedHead.DEFAULT_MAX_WALK,
            alarm);
    AereDecidedBlockChoiceRule.install(blockchain, head);
    head.restore(List.of(), finalizedProves);
    LOG.info(
        "AERE D-412 rule D: armed from H_ev={} on this validator; decided head D={}, file {}",
        hEv,
        head.decided(),
        head.file());
    return Optional.of(head);
  }

  /**
   * The alarm path of rule D (a second ERROR line prefixed "AERE ALARM", which log-based alerting can
   * match on its own; the decided head already logs the CRIT line itself).
   *
   * @return a consumer that logs the alarm
   */
  public static Consumer<String> alarm() {
    return m -> LOG.error("AERE ALARM {}", m);
  }

  /**
   * Build and install the wiring of a validator with rule D (the process hook of the QBFT controller
   * and round), connected to the BFT event queue for new chain head events and to a multicaster
   * without the send-once filter for the echo.
   *
   * @param blockchain the chain
   * @param head the decided head
   * @param validatorProvider the validator provider
   * @param blockInterface the QBFT block interface
   * @param echoMulticaster sends to every validator without the send-once filter
   * @param eventQueue the BFT event queue
   * @param anchorConfig the anchor configuration (anchor heights)
   * @param decision what a stored anchor's certificate decides (Q3; {@link #certifiedDecision})
   * @param blockCodec encodes a block (its size in the collector)
   * @param extraDataCodec decodes a journaled block with the ON-CHAIN header functions (the codec's own reader uses the
   *     committed-seal functions, whose hash is not the block's hash on chain)
   * @param dataDirectory the node's data directory (the journal of decisions lives there)
   * @param protocolSchedule gives the importer a journaled block is re-imported through
   * @return the installed wiring
   */
  public static AereDecidedConsensus installConsensus(
      final MutableBlockchain blockchain,
      final AereDecidedHead head,
      final ValidatorProvider validatorProvider,
      final QbftBlockInterface blockInterface,
      final ValidatorMulticaster echoMulticaster,
      final BftEventQueue eventQueue,
      final PqAnchorConfig anchorConfig,
      final AereCertifiedDecision decision,
      final QbftBlockCodec blockCodec,
      final BftExtraDataCodec extraDataCodec,
      final Path dataDirectory,
      final QbftProtocolSchedule protocolSchedule) {
    final AereDecidedConsensus consensus =
        AereDecidedChainView.install(
            blockchain,
            head,
            validatorProvider,
            blockInterface,
            echoMulticaster,
            h -> eventQueue.add(new NewChainHead(h)),
            anchorConfig::anchorAppliesAt,
            decision.over(blockchain),
            PqCommitEnforcement.fromSystemConfig(),
            blockchain::getChainHeadBlockNumber,
            b -> RLP.encode(out -> blockCodec.writeTo(b, out)).size(),
            AereDecidedChainView.singleThreadExecutor(),
            Clock.systemUTC());
    // AERE D-412, project 2(c): the journal of decisions, written before each own import and read back now, before the
    // state machine runs: a decision whose durable D was lost in the window import -> D is proved again by the live
    // collector (Q1), and a journaled block that never reached the chain is re-imported through the importer.
    consensus.attachJournal(
        AereDecisionJournal.in(AereDecidedStateDir.of(head.file(), dataDirectory), anchorConfig.chainId()),
        new AereDecidedConsensus.JournalBlocks() {
          @Override
          public Bytes encode(final QbftBlock block) {
            return RLP.encode(out -> blockCodec.writeTo(block, out));
          }

          @Override
          public QbftBlock decode(final Bytes rlp) {
            return new QbftBlockAdaptor(
                Block.readFrom(
                    new BytesValueRLPInput(rlp, false),
                    BftBlockHeaderFunctions.forOnchainBlock(extraDataCodec)));
          }

          @Override
          public boolean importBlock(final QbftBlock block) {
            return protocolSchedule
                .getBlockImporter(block.getHeader())
                .importBlock(block, Optional.empty());
          }
        },
        anchorConfig.chainId());
    consensus.restoreFromJournal();
    return consensus;
  }

  /**
   * A short description of the configuration, for the startup log.
   *
   * @param hEv H_ev
   * @return the description
   */
  public static String describe(final long hEv) {
    return configured(hEv)
        ? String.format(Locale.ROOT, "rule D from H_ev=%d", hEv)
        : "rule D off (H_ev unset)";
  }
}
