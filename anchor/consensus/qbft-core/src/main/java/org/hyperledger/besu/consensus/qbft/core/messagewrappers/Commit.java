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
package org.hyperledger.besu.consensus.qbft.core.messagewrappers;

import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.rlp.RLP;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;

/** The Commit payload message. */
public class Commit extends BftMessage<CommitPayload> {

  /**
   * Instantiates a new Commit.
   *
   * @param payload the payload
   */
  public Commit(final SignedData<CommitPayload> payload) {
    super(payload);
  }

  /**
   * Gets commit seal.
   *
   * @return the commit seal
   */
  public SECPSignature getCommitSeal() {
    return getPayload().getCommitSeal();
  }

  /**
   * Gets the optional parallel post-quantum Falcon seal carried on this commit.
   *
   * @return the Falcon seal if present, otherwise empty
   */
  public Optional<FalconSeal> getFalconSeal() {
    return getPayload().getFalconSeal();
  }

  /**
   * Gets digest.
   *
   * @return the digest
   */
  /**
   * D-339 (2026-09-04): the hybrid extra seals this Commit carries, as a plain accessor.
   *
   * <p>It exists so the two places that keep seals out of a dying message (the late-seal salvage in
   * the controller and the no-proposal path in the round) do not have to reach through the signed
   * payload. Reaching through it also broke every test that mocks a Commit, which is exactly the
   * kind of surprise a wrapper class is meant to absorb.
   *
   * @return the non-Falcon scheme seals, empty on every commit that carries none
   */
  public java.util.List<org.hyperledger.besu.consensus.common.bft.SchemeSeal> getExtraSeals() {
    return getPayload().getExtraSeals();
  }

  public Hash getDigest() {
    return getPayload().getDigest();
  }

  /**
   * Decode.
   *
   * @param data the data
   * @return the commit
   */
  public static Commit decode(final Bytes data) {
    final RLPInput rlpIn = RLP.input(data);

    // AERE stage E (b), E07 (2026-11-08): from H_e the author is the row the wire seal verified under (AereStageEMessages)
    return AereStageEMessages.commit(data, rlpIn, new Commit(readPayload(rlpIn, CommitPayload::readFrom)));
  }

  /**
   * Reads only the sequence number (block height) from the encoded message without full decode.
   * AERE D-620 g5j7: a payload whose round identifier is a nested list (the form AereRoundGate.peek also reads) is read too.
   *
   * @param data the raw encoded message bytes
   * @return the sequence number
   */
  public static long decodeSequence(final Bytes data) {
    final RLPInput rlp = RLP.input(data);
    rlp.enterList(); // signed-data wrapper
    rlp.enterList(); // CommitPayload
    if (rlp.nextIsList()) {
      rlp.enterList();
    }
    return rlp.readLongScalar();
  }
}
