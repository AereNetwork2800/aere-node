/*
 * Copyright contributors to the AERE Network.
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
package org.hyperledger.besu.ethereum.core.encoding;

import org.hyperledger.besu.datatypes.AccessListEntry;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.AerePqAlgorithm;
import org.hyperledger.besu.datatypes.AerePqAuthorization;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.TransactionType;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.rlp.RLP;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

import java.math.BigInteger;

import org.apache.tuweni.bytes.Bytes;

/**
 * Decodes an AIP-20 type-0x50 transaction: {@code 0x50 || rlp([chain_id, nonce,
 * max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value, data, access_list, alg_id,
 * public_key, signature])}.
 *
 * <p>The decoder is strict on shape: an unknown {@code alg_id} or a key/signature of the wrong
 * length is rejected here, before any cryptography runs, with an {@link IllegalArgumentException}
 * that the callers of {@link TransactionDecoder} already treat as "malformed transaction".
 */
public class AerePqTransactionDecoder {

  private AerePqTransactionDecoder() {
    // static
  }

  /**
   * Decodes the opaque bytes of a type-0x50 transaction.
   *
   * @param input the opaque bytes, type byte included
   * @return the transaction
   */
  public static Transaction decode(final Bytes input) {
    // AERE AIP-27: type 0x51 names its sender between the access list and the algorithm
    final boolean rekeyed = input.get(0) == AerePqAuthorization.TYPE_BYTE_REKEYED;
    final RLPInput txRlp = RLP.input(input.slice(1)); // skip the transaction type byte
    txRlp.enterList();
    // AERE D-620 cidw (2026-11-12): a chain id is a uint256; an unbounded one is rendered into the validator's error through the
    // superlinear BigInteger.toString (0.79 s at 128 KiB, measured on JDK 21), so it is refused here, as vlat does for a legacy v
    final BigInteger chainId = txRlp.readBigIntegerScalar(32);
    final Transaction.Builder builder =
        Transaction.builder()
            .type(rekeyed ? TransactionType.AERE_PQ_REKEYED : TransactionType.AERE_PQ)
            .chainId(chainId)
            .nonce(txRlp.readLongScalar())
            .maxPriorityFeePerGas(Wei.of(txRlp.readUInt256Scalar()))
            .maxFeePerGas(Wei.of(txRlp.readUInt256Scalar()))
            .gasLimit(txRlp.readLongScalar())
            .to(txRlp.readBytes(v -> v.isEmpty() ? null : Address.wrap(v)))
            .value(Wei.of(txRlp.readUInt256Scalar()))
            .payload(txRlp.readBytes())
            .rawRlp(txRlp.raw())
            .accessList(
                txRlp.readList(
                    accessListEntryRLPInput -> {
                      accessListEntryRLPInput.enterList();
                      final AccessListEntry accessListEntry =
                          new AccessListEntry(
                              Address.wrap(accessListEntryRLPInput.readBytes()),
                              accessListEntryRLPInput.readList(RLPInput::readBytes32));
                      accessListEntryRLPInput.leaveList();
                      return accessListEntry;
                    }))
            .sizeForAnnouncement(input.size())
            .sizeForBlockInclusion(input.size())
            .hash(Hash.hash(input));
    final Address rekeyedSender = rekeyed ? Address.wrap(txRlp.readBytes()) : null;
    final int algId = txRlp.readIntScalar();
    final AerePqAlgorithm algorithm =
        AerePqAlgorithm.byId(algId)
            .orElseThrow(
                () ->
                    new IllegalArgumentException(
                        "AIP-20: unknown post-quantum algorithm identifier " + algId));
    final Bytes publicKey = txRlp.readBytes();
    final Bytes signature = txRlp.readBytes();
    final AerePqAuthorization authorization =
        new AerePqAuthorization(algorithm, publicKey, signature, rekeyedSender);
    if (!authorization.lengthsValid()) {
      throw new IllegalArgumentException(
          "AIP-20: "
              + algorithm
              + " expects a "
              + algorithm.publicKeyLength()
              + "-byte public key and a "
              + algorithm.signatureLength()
              + "-byte signature, got "
              + publicKey.size()
              + " and "
              + signature.size());
    }
    final Transaction transaction = builder.pqAuthorization(authorization).build();
    txRlp.leaveList();
    return transaction;
  }
}
