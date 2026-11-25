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
 * found, as section 4(c) requires. The change itself is in patches/0013-aere-pq-fleet-2m-upstream-fixes.patch.
 */
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.RoundChange;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;

import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

/** The Round change artifacts. */
public class RoundChangeArtifacts {

  private final List<SignedData<RoundChangePayload>> roundChanges;
  private final Optional<PreparedCertificate> bestPreparedPeer;

  /**
   * Instantiates a new Round change artifacts.
   *
   * @param roundChanges the round changes
   * @param bestPreparedPeer the best prepared peer
   */
  public RoundChangeArtifacts(
      final List<SignedData<RoundChangePayload>> roundChanges,
      final Optional<PreparedCertificate> bestPreparedPeer) {
    this.roundChanges = roundChanges;
    this.bestPreparedPeer = bestPreparedPeer;
  }

  /**
   * Gets best prepared peer certificate.
   *
   * @return the best prepared peer
   */
  public Optional<PreparedCertificate> getBestPreparedPeer() {
    return bestPreparedPeer;
  }

  /**
   * Gets round changes.
   *
   * @return the round changes
   */
  public List<SignedData<RoundChangePayload>> getRoundChanges() {
    return roundChanges;
  }

  /**
   * Create round change artifacts.
   *
   * @param roundChanges the round changes
   * @return the round change artifacts
   */
  public static RoundChangeArtifacts create(final Collection<RoundChange> roundChanges) {

    final Comparator<RoundChange> preparedRoundComparator =
        (o1, o2) -> {
          if (o1.getPreparedRoundMetadata().isEmpty()) {
            return -1;
          }
          if (o2.getPreparedRoundMetadata().isEmpty()) {
            return 1;
          }

          int o1Round = o1.getPreparedRoundMetadata().get().getPreparedRound();
          int o2Round = o2.getPreparedRoundMetadata().get().getPreparedRound();

          return Integer.compare(o1Round, o2Round);
        };

    final Optional<RoundChange> roundChangeWithNewestPrepare =
        roundChanges.stream()
            .max(preparedRoundComparator)
            .flatMap(rc -> rc.getProposedBlock().map(pb -> rc));

    final Optional<PreparedCertificate> prepCert =
        roundChangeWithNewestPrepare.map(
            roundChange ->
                new PreparedCertificate(
                    roundChange.getProposedBlock().get(),
                    roundChange.getPrepares(),
                    roundChange.getPreparedRound().get(),
                    roundChange.getBlockAccessList()));

    return new RoundChangeArtifacts(
        roundChanges.stream()
            .map(RoundChange::getSignedPayload)
            .map(RoundChangeArtifacts::aereRenest)
            .collect(Collectors.toList()),
        prepCert);
  }

  /**
   * AERE stage E (b), E09 (written 2026-11-09; AIP-22 10.7, "Re-nesting, emission that is not signing"): a round change
   * nested into a Proposal at a height of H_e or above is re-wrapped: its payload kept verbatim, its slot replaced by 65 zero
   * bytes, decided by the nested payload's height (equal to the carrier's), and its author carried, not recomputed (the
   * carrier's decoder verifies its ROUNDCHANGE-1 seal). The outer slot of a round change as received is its wire seal over the
   * bytes of THAT message, which a nested position cannot carry (10.5), so without this every round > 0 proposal from H_e is
   * refused by every node. This is the one place, on the path of the proposer's own proposal: it covers the round changes this
   * node received and its own. Below H_e (and with H_e unset) the signed data is returned unchanged.
   *
   * @param nested the signed data of a round change, as received or as emitted
   * @return the signed data to nest
   */
  static SignedData<RoundChangePayload> aereRenest(final SignedData<RoundChangePayload> nested) {
    if (!AerePqEcdsaFree.active(nested.getPayload().getRoundIdentifier().getSequenceNumber())) {
      return nested;
    }
    return SignedData.aereUnverified(nested.getPayload(), AereWireSeal.ZERO_SLOT).aereWithAuthor(nested.getAuthor());
  }
}
