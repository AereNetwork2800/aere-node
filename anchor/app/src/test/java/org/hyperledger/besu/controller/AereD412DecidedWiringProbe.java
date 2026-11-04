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

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.eth.sync.PropagatedBlockAdoptionGate;

import java.nio.file.Path;
import java.util.Collection;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.LongPredicate;
import java.util.function.Predicate;

/**
 * AERE D-412 step 3, TEST support only: the builder's rule-D decisions ({@link AereD412DecidedWiring})
 * reached from proofs in another package (the propagation proof lives in the package of the
 * upstream {@code BlockPropagationManager}, whose constructor is package-private). Every method
 * delegates, unchanged, to production code.
 */
public final class AereD412DecidedWiringProbe {

  private AereD412DecidedWiringProbe() {}

  /**
   * The gate of {@link AereD412DecidedWiring} with every input given (the eight-argument form).
   *
   * @param hEv H_ev
   * @param validatorProvider the validator provider
   * @param localAddress this node's address
   * @param chainId the chain id
   * @param cache the seal cache
   * @param verifier the seal verifier
   * @param enforceRequested whether ENFORCE was asked for
   * @param stage5Active whether a height is at or above H_hdr
   * @return the gate
   */
  public static PropagatedBlockAdoptionGate.Gate tipGate(
      final long hEv,
      final ValidatorProvider validatorProvider,
      final Address localAddress,
      final long chainId,
      final PqSealCache cache,
      final PqTipAdoptionGate.SealVerifier verifier,
      final boolean enforceRequested,
      final LongPredicate stage5Active) {
    return AereD412DecidedWiring.tipGate(
        hEv,
        validatorProvider,
        localAddress,
        chainId,
        cache,
        verifier,
        enforceRequested,
        stage5Active);
  }

  /**
   * {@link AereD412DecidedWiring#isValidatorNode}.
   *
   * @param signingEnabled whether this node seals
   * @param validatorsAtHead the set at the head
   * @param localAddress this node's address
   * @param height the height the set at the head seals (head + 1)
   * @return true for a validator
   */
  public static boolean isValidatorNode(
      final boolean signingEnabled,
      final Collection<Address> validatorsAtHead,
      final Address localAddress,
      final long height) {
    return AereD412DecidedWiring.isValidatorNode(
        signingEnabled, validatorsAtHead, localAddress, height);
  }

  /**
   * {@link AereD412DecidedWiring#installHead} (since 2026-10-01 it takes no restart evidence besides the
   * durable file and the guarded finalized tag: teza Q3, D-470).
   *
   * @param blockchain the chain
   * @param hEv H_ev
   * @param validator whether this node is a validator
   * @param dataDirectory the data directory
   * @param alarm the alarm path
   * @param finalizedProves the restart guard on the finalized tag
   * @return the decided head, or empty
   */
  public static Optional<AereDecidedHead> installHead(
      final MutableBlockchain blockchain,
      final long hEv,
      final boolean validator,
      final Path dataDirectory,
      final Consumer<String> alarm,
      final Predicate<BlockHeader> finalizedProves) {
    return AereD412DecidedWiring.installHead(
        blockchain, hEv, validator, dataDirectory, alarm, finalizedProves);
  }
}
