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
package org.hyperledger.besu.consensus.common.bft;

import static com.google.common.base.Preconditions.checkNotNull;

import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.ParsedExtraData;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;

/** The Bft extra data. */
public class BftExtraData implements ParsedExtraData {
  private final Bytes vanityData;
  private final Collection<SECPSignature> seals;
  private final Collection<Address> validators;
  private final Optional<Vote> vote;
  private final int round;

  /**
   * Parallel, ADDITIVE post-quantum (Falcon-512) seals. These sit alongside the decisive ECDSA
   * {@link #seals} and are excluded from every signed pre-image, so they never disturb the ECDSA
   * committed seals or the block/header hash.
   */
  private final Collection<FalconSeal> falconSeals;
  /** AERE ANCHOR V2: the scheme-tagged certificate; empty on every header below the v2 height. */
  private final List<SchemeSeal> hybridSeals;
  /**
   * AERE AIP-22 stage 5: the proposer's post-quantum seal (element 6 of the stored extraData, from
   * H_hdr), the PROPOSAL layer's seal over the proposal digest; outside every hash, like the
   * certificate. Empty on every header below H_hdr.
   */
  private final Optional<FalconSeal> proposerSeal;

  /**
   * Instantiates a new Bft extra data (no Falcon seals). Retained for callers, notably the IBFT
   * codec, that never carry a parallel post-quantum seal.
   *
   * @param vanityData the vanity data
   * @param seals the seals
   * @param vote the vote
   * @param round the round
   * @param validators the validators
   */
  public BftExtraData(
      final Bytes vanityData,
      final Collection<SECPSignature> seals,
      final Optional<Vote> vote,
      final int round,
      final Collection<Address> validators) {
    this(vanityData, seals, vote, round, validators, Collections.emptyList());
  }

  /**
   * Instantiates a new Bft extra data with a parallel Falcon-512 seal list.
   *
   * @param vanityData the vanity data
   * @param seals the ECDSA committed seals (decisive)
   * @param vote the vote
   * @param round the round
   * @param validators the validators
   * @param falconSeals the parallel post-quantum Falcon seals (additive, log-only)
   */
  public BftExtraData(
      final Bytes vanityData,
      final Collection<SECPSignature> seals,
      final Optional<Vote> vote,
      final int round,
      final Collection<Address> validators,
      final Collection<FalconSeal> falconSeals) {
    this(vanityData, seals, vote, round, validators, falconSeals, Collections.emptyList());
  }

  /**
   * Full constructor.
   *
   * @param hybridSeals the scheme-tagged (v2) certificate, or empty; a header carries the v1 Falcon
   *     list OR the v2 certificate, never both
   */
  public BftExtraData(
      final Bytes vanityData,
      final Collection<SECPSignature> seals,
      final Optional<Vote> vote,
      final int round,
      final Collection<Address> validators,
      final Collection<FalconSeal> falconSeals,
      final List<SchemeSeal> hybridSeals) {
    this(vanityData, seals, vote, round, validators, falconSeals, hybridSeals, Optional.empty());
  }

  /**
   * Full constructor with the proposer's post-quantum seal (AIP-22 stage 5).
   *
   * @param vanityData the vanity data
   * @param seals the ECDSA committed seals (from H_hdr: empty)
   * @param vote the vote
   * @param round the round
   * @param validators the validators
   * @param falconSeals the v1 Falcon certificate, or empty
   * @param hybridSeals the v2 certificate, or empty
   * @param proposerSeal the proposer's seal (element 6), or empty
   */
  public BftExtraData(
      final Bytes vanityData,
      final Collection<SECPSignature> seals,
      final Optional<Vote> vote,
      final int round,
      final Collection<Address> validators,
      final Collection<FalconSeal> falconSeals,
      final List<SchemeSeal> hybridSeals,
      final Optional<FalconSeal> proposerSeal) {
    checkNotNull(vanityData);
    checkNotNull(proposerSeal);
    this.proposerSeal = proposerSeal;
    checkNotNull(hybridSeals);
    if (!hybridSeals.isEmpty() && falconSeals != null && !falconSeals.isEmpty()) {
      throw new IllegalArgumentException(
          "AERE ANCHOR V2: a header carries the v1 Falcon list OR the v2 certificate, not both");
    }
    this.hybridSeals = List.copyOf(hybridSeals);
    checkNotNull(seals);
    checkNotNull(validators);
    checkNotNull(falconSeals);
    this.vanityData = vanityData;
    this.seals = seals;
    this.validators = validators;
    this.vote = vote;
    this.round = round;
    this.falconSeals = falconSeals;
  }

  /**
   * Gets vanity data.
   *
   * @return the vanity data
   */
  public Bytes getVanityData() {
    return vanityData;
  }

  /**
   * Gets seals.
   *
   * @return the seals
   */
  public Collection<SECPSignature> getSeals() {
    return seals;
  }

  /**
   * Gets validators.
   *
   * @return the validators
   */
  public Collection<Address> getValidators() {
    return validators;
  }

  /**
   * Gets vote.
   *
   * @return the vote
   */
  public Optional<Vote> getVote() {
    return vote;
  }

  /**
   * Gets round.
   *
   * @return the round
   */
  public int getRound() {
    return round;
  }

  /**
   * Gets the parallel post-quantum Falcon seals.
   *
   * @return the Falcon seals (possibly empty, never null)
   */
  public Collection<FalconSeal> getFalconSeals() {
    return falconSeals;
  }

  /**
   * The scheme-tagged (v2) certificate.
   *
   * @return the v2 seals, canonical order; empty below the v2 height
   */
  public List<SchemeSeal> getHybridSeals() {
    return hybridSeals;
  }

  /**
   * The proposer's post-quantum seal (AIP-22 stage 5, element 6).
   *
   * @return the seal, or empty below H_hdr
   */
  public Optional<FalconSeal> getPqProposerSeal() {
    return proposerSeal;
  }

  /**
   * The same extra data with another proposer seal and ECDSA seals, everything else carried over
   * (the certificate included): the one way to seal a stage-5 header, so no caller can drop the
   * certificate while adding the seal (the lesson of 2026-09-03, D-328).
   *
   * @param newSeals the ECDSA committed seals (from H_hdr: empty)
   * @param newProposerSeal the proposer's seal
   * @return the new extra data
   */
  public BftExtraData withSeals(
      final Collection<SECPSignature> newSeals, final Optional<FalconSeal> newProposerSeal) {
    return new BftExtraData(
        vanityData, newSeals, vote, round, validators, falconSeals, hybridSeals, newProposerSeal);
  }

  @Override
  public String toString() {
    return "BftExtraData{"
        + "vanityData="
        + vanityData
        + ", seals="
        + seals
        + ", validators="
        + validators
        + ", vote="
        + vote
        + ", round="
        + round
        + ", falconSeals="
        + falconSeals
        + ", hybridSeals="
        + hybridSeals
        + ", proposerSeal="
        + proposerSeal
        + '}';
  }
}
