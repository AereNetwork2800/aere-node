/*
 * Copyright contributors to Besu.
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
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0008-aere-pq-aip22.patch.
 * Further changes are in patches/0011-aere-pq-decided-consensus-and-hardening.patch.
 */
package org.hyperledger.besu.consensus.qbft.adaptor;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.BlockTimer;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.RoundTimer;
import org.hyperledger.besu.consensus.common.bft.blockcreation.ProposerSelector;
import org.hyperledger.besu.consensus.common.bft.network.ValidatorMulticaster;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCreatorFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftFinalState;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.time.Clock;
import java.util.Collection;
import java.util.Optional;
import java.util.function.LongSupplier;

/** Besu implementation of QbftFinalState for maintaining the state of a QBFT network. */
public class QbftFinalStateImpl implements QbftFinalState {
  private final ValidatorProvider validatorProvider;
  private final NodeKey nodeKey;
  private final Address localAddress;
  private final ProposerSelector proposerSelector;
  private final ValidatorMulticaster validatorMulticaster;
  private final RoundTimer roundTimer;
  private final BlockTimer blockTimer;
  private final QbftBlockCreatorFactory blockCreatorFactory;
  private final Clock clock;
  private final AereDecidedHead aereDecided;
  private final LongSupplier aereHeadNumber;

  /**
   * Constructs a new QBFT final state.
   *
   * @param validatorProvider the validator provider
   * @param nodeKey the node key
   * @param localAddress the local address
   * @param proposerSelector the proposer selector
   * @param validatorMulticaster the validator multicaster
   * @param roundTimer the round timer
   * @param blockTimer the block timer
   * @param blockCreatorFactory the block creator factory
   * @param clock the clock
   */
  public QbftFinalStateImpl(
      final ValidatorProvider validatorProvider,
      final NodeKey nodeKey,
      final Address localAddress,
      final ProposerSelector proposerSelector,
      final ValidatorMulticaster validatorMulticaster,
      final RoundTimer roundTimer,
      final BlockTimer blockTimer,
      final QbftBlockCreatorFactory blockCreatorFactory,
      final Clock clock) {
    this(
        validatorProvider,
        nodeKey,
        localAddress,
        proposerSelector,
        validatorMulticaster,
        roundTimer,
        blockTimer,
        blockCreatorFactory,
        clock,
        null);
  }

  /**
   * Constructs a new QBFT final state for a validator with AERE rule D (D-412, the decided head):
   * while the next height's decided block needs a proof (D + 1 >= max(1, H_ev - 1)), the validator set
   * is the set AFTER the decided head D, the set that decides D + 1, not the set at the provisional
   * canonical head; and below the durable floor of the decided head this node is no voter.
   *
   * @param validatorProvider the validator provider
   * @param nodeKey the node key
   * @param localAddress the local address
   * @param proposerSelector the proposer selector
   * @param validatorMulticaster the validator multicaster
   * @param roundTimer the round timer
   * @param blockTimer the block timer
   * @param blockCreatorFactory the block creator factory
   * @param clock the clock
   * @param aereDecided the node's decided head, or null for upstream behaviour
   */
  public QbftFinalStateImpl(
      final ValidatorProvider validatorProvider,
      final NodeKey nodeKey,
      final Address localAddress,
      final ProposerSelector proposerSelector,
      final ValidatorMulticaster validatorMulticaster,
      final RoundTimer roundTimer,
      final BlockTimer blockTimer,
      final QbftBlockCreatorFactory blockCreatorFactory,
      final Clock clock,
      final AereDecidedHead aereDecided) {
    this(
        validatorProvider,
        nodeKey,
        localAddress,
        proposerSelector,
        validatorMulticaster,
        roundTimer,
        blockTimer,
        blockCreatorFactory,
        clock,
        aereDecided,
        null);
  }

  /**
   * Constructs a new QBFT final state for a validator with AERE rule D and the chain head's number
   * (D-571): isLocalNodeValidator looks for this node in the set of getValidators() as
   * AerePqIdentity.local names it at the height that set seals (D + 1 under rule D, the head + 1
   * otherwise), never by its link in any installed epoch.
   *
   * @param validatorProvider the validator provider
   * @param nodeKey the node key
   * @param localAddress the local address
   * @param proposerSelector the proposer selector
   * @param validatorMulticaster the validator multicaster
   * @param roundTimer the round timer
   * @param blockTimer the block timer
   * @param blockCreatorFactory the block creator factory
   * @param clock the clock
   * @param aereDecided the node's decided head, or null for upstream behaviour
   * @param aereHeadNumber the chain head's number, or null (then D + 1, or the latest epoch's
   *     naming)
   */
  public QbftFinalStateImpl(
      final ValidatorProvider validatorProvider,
      final NodeKey nodeKey,
      final Address localAddress,
      final ProposerSelector proposerSelector,
      final ValidatorMulticaster validatorMulticaster,
      final RoundTimer roundTimer,
      final BlockTimer blockTimer,
      final QbftBlockCreatorFactory blockCreatorFactory,
      final Clock clock,
      final AereDecidedHead aereDecided,
      final LongSupplier aereHeadNumber) {
    this.validatorProvider = validatorProvider;
    this.nodeKey = nodeKey;
    this.localAddress = localAddress;
    this.proposerSelector = proposerSelector;
    this.validatorMulticaster = validatorMulticaster;
    this.roundTimer = roundTimer;
    this.blockTimer = blockTimer;
    this.blockCreatorFactory = blockCreatorFactory;
    this.clock = clock;
    this.aereDecided = aereDecided;
    this.aereHeadNumber = aereHeadNumber;
  }

  /**
   * Gets validators.
   *
   * @return the validators
   */
  @Override
  public Collection<Address> getValidators() {
    // AERE D-412 rule D: the set that decides D + 1 is the set after D, not the set at the canonical head
    if (aereDecided != null && aereDecided.provable(aereDecided.decided().number() + 1)) {
      final Optional<BlockHeader> aereHead = aereDecided.decidedHeader();
      if (aereHead.isPresent()) {
        return validatorProvider.getValidatorsAfterBlock(aereHead.get());
      }
    }
    return validatorProvider.getValidatorsAtHead();
  }

  /**
   * Gets the validator multicaster.
   *
   * @return the validator multicaster
   */
  @Override
  public ValidatorMulticaster getValidatorMulticaster() {
    return validatorMulticaster;
  }

  /**
   * Gets node key.
   *
   * @return the node key
   */
  @Override
  public NodeKey getNodeKey() {
    return nodeKey;
  }

  /**
   * Gets local address.
   *
   * @return the local address
   */
  @Override
  public Address getLocalAddress() {
    return localAddress;
  }

  /**
   * Is local node validator.
   *
   * @return the boolean
   */
  @Override
  public boolean isLocalNodeValidator() {
    // AERE D-412 rule D: below the durable floor (a decision this node wrote durably and whose block it does
    // not hold since its restart) it neither proposes nor votes, so it can never decide those heights twice
    if (aereDecided != null && aereDecided.belowFloor()) {
      return false;
    }
    // AERE D-571: this node is looked for as AerePqIdentity.local names it at the height the
    // set above seals, never by its link in any installed epoch
    final long aereHeight = aereSetHeight();
    return getValidators().stream()
        .anyMatch(a -> AerePqIdentity.isLocal(a, localAddress, aereHeight));
  }

  /**
   * The height the set of getValidators() seals (AERE D-571): D + 1 when rule D governs (the same
   * condition as getValidators), otherwise the chain head + 1; without a head supplier, the latest
   * epoch's naming (Long.MAX_VALUE).
   *
   * @return the height
   */
  private long aereSetHeight() {
    if (aereDecided != null
        && aereDecided.provable(aereDecided.decided().number() + 1)
        && aereDecided.decidedHeader().isPresent()) {
      return aereDecided.decided().number() + 1;
    }
    if (aereHeadNumber != null) {
      return aereHeadNumber.getAsLong() + 1;
    }
    return Long.MAX_VALUE;
  }

  /**
   * Gets round timer.
   *
   * @return the round timer
   */
  @Override
  public RoundTimer getRoundTimer() {
    return roundTimer;
  }

  /**
   * Gets block creator factory.
   *
   * @return the block creator factory
   */
  @Override
  public QbftBlockCreatorFactory getBlockCreatorFactory() {
    return blockCreatorFactory;
  }

  @Override
  public int getQuorum() {
    return BftHelpers.calculateRequiredValidatorQuorum(getValidators().size());
  }

  @Override
  public BlockTimer getBlockTimer() {
    return blockTimer;
  }

  /**
   * Is local node proposer for round.
   *
   * @param roundIdentifier the round identifier
   * @return the boolean
   */
  @Override
  public boolean isLocalNodeProposerForRound(final ConsensusRoundIdentifier roundIdentifier) {
    return getProposerForRound(roundIdentifier)
        .equals(AerePqIdentity.local(localAddress, roundIdentifier.getSequenceNumber()));
  }

  /**
   * Gets proposer for round.
   *
   * @param roundIdentifier the round identifier
   * @return the proposer for round
   */
  public Address getProposerForRound(final ConsensusRoundIdentifier roundIdentifier) {
    return proposerSelector.selectProposerForRound(roundIdentifier);
  }

  /**
   * Gets clock.
   *
   * @return the clock
   */
  @Override
  public Clock getClock() {
    return clock;
  }
}
