/*
 * Copyright ConsenSys AG.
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
 * found, as section 4(c) requires. The change itself is in patches/0003-aere-pq-anchor.patch.
 */
package org.hyperledger.besu.consensus.qbft.blockcreation;

import org.hyperledger.besu.config.QbftConfigOptions;
import org.hyperledger.besu.consensus.common.ConsensusHelpers;
import org.hyperledger.besu.consensus.common.ForksSchedule;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BftExtraDataCodec;
import org.hyperledger.besu.consensus.common.bft.blockcreation.BftBlockCreatorFactory;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.MiningConfiguration;
import org.hyperledger.besu.ethereum.eth.manager.EthScheduler;
import org.hyperledger.besu.ethereum.eth.transactions.TransactionPool;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSchedule;

import java.util.Collections;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;

/** Supports contract based voters and validators in extra data */
public class QbftBlockCreatorFactory extends BftBlockCreatorFactory<QbftConfigOptions> {
  /**
   * Instantiates a new Qbft block creator factory.
   *
   * @param transactionPool the pending transactions
   * @param protocolContext the protocol context
   * @param protocolSchedule the protocol schedule
   * @param forksSchedule the forks schedule
   * @param miningParams the mining params
   * @param localAddress the local address
   * @param bftExtraDataCodec the bft extra data codec
   * @param ethScheduler the scheduler for asynchronous block creation tasks
   */
  public QbftBlockCreatorFactory(
      final TransactionPool transactionPool,
      final ProtocolContext protocolContext,
      final ProtocolSchedule protocolSchedule,
      final ForksSchedule<QbftConfigOptions> forksSchedule,
      final MiningConfiguration miningParams,
      final Address localAddress,
      final BftExtraDataCodec bftExtraDataCodec,
      final EthScheduler ethScheduler) {
    super(
        transactionPool,
        protocolContext,
        protocolSchedule,
        forksSchedule,
        miningParams,
        localAddress,
        bftExtraDataCodec,
        ethScheduler);
  }

  /**
   * AERE ANCHOR V2: the QBFT proposer writes the anchor.
   *
   * <p>Both paths are covered on purpose. The validator-contract path builds its own extra data and
   * does NOT go through the shared base method, so a change made only in the base class would leave
   * that path writing the old vanity and no certificate, which post-fork means every block it
   * proposes is rejected. This is the second of the two measured traps in the producer chain; the
   * other is in {@code QbftBlockCreatorAdaptor.createSealedBlock}.
   *
   * <p>Below the activation height {@link PqAnchorProducer#apply} returns its input unchanged, so
   * this method is byte-for-byte the old one until a height is named.
   *
   * @param round the round
   * @param parentHeader the parent header
   * @return the encoded extra data
   * @throws org.hyperledger.besu.consensus.common.bft.PqAnchorNotReadyException when this node
   *     cannot back the block with a certificate that reaches the staged threshold; callers must
   *     catch it and simply not propose this round
   */
  @Override
  public Bytes createExtraData(final int round, final BlockHeader parentHeader) {
    final BftExtraData base;
    if (forksSchedule
        .getFork(parentHeader.getNumber() + 1L, parentHeader.getTimestamp())
        .getValue()
        .isValidatorContractMode()) {
      // vote and validators will come from contract instead of block
      base =
          new BftExtraData(
              ConsensusHelpers.zeroLeftPad(
                  miningConfiguration.getExtraData(), BftExtraDataCodec.EXTRA_VANITY_LENGTH),
              Collections.emptyList(),
              Optional.empty(),
              round,
              Collections.emptyList());
    } else {
      base = buildExtraData(round, parentHeader);
    }

    return bftExtraDataCodec.encode(
        PqAnchorProducer.apply(base, parentHeader, protocolContext));
  }
}
