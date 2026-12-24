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

import static org.hyperledger.besu.ethereum.core.encoding.AccessListTransactionEncoder.writeAccessList;

import org.hyperledger.besu.datatypes.AccessListEntry;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.AerePqAuthorization;
import org.hyperledger.besu.datatypes.BytesHolder;
import org.hyperledger.besu.datatypes.TransactionType;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.rlp.RLP;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.math.BigInteger;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;

/**
 * Encodes an AIP-20 type-0x50 transaction and computes its signing pre-image.
 *
 * <p>Signing pre-image (AIP-20): {@code 0x50 || rlp([chain_id, nonce, max_priority_fee_per_gas,
 * max_fee_per_gas, gas_limit, to, value, data, access_list, alg_id, public_key])}; the signing hash
 * is its keccak256 and is what ML-DSA signs, in the pure (non pre-hash) interface with an empty
 * context string.
 */
public class AerePqTransactionEncoder {

  private AerePqTransactionEncoder() {
    // static
  }

  /**
   * Writes the payload list of the transaction (everything after the type byte).
   *
   * @param transaction the transaction, type 0x50
   * @param out the RLP output
   */
  public static void encode(final Transaction transaction, final RLPOutput out) {
    final AerePqAuthorization auth =
        transaction
            .getPqAuthorization()
            .orElseThrow(
                () ->
                    new IllegalStateException(
                        "type 0x50 transaction without a post-quantum authorization"));
    out.startList();
    writeUnsignedFields(
        transaction.getChainId().orElseThrow(),
        transaction.getNonce(),
        transaction.getMaxPriorityFeePerGas().orElseThrow(),
        transaction.getMaxFeePerGas().orElseThrow(),
        transaction.getGasLimit(),
        transaction.getTo(),
        transaction.getValue(),
        transaction.getPayload(),
        transaction.getAccessList(),
        auth,
        out);
    out.writeBytes(auth.signature());
    out.endList();
  }

  /**
   * The signing pre-image of AIP-20 for the given fields.
   *
   * @param nonce the nonce
   * @param maxPriorityFeePerGas the max priority fee per gas
   * @param maxFeePerGas the max fee per gas
   * @param gasLimit the gas limit
   * @param to the recipient, empty for contract creation
   * @param value the value
   * @param payload the calldata
   * @param chainId the chain id (mandatory for this type)
   * @param accessList the access list
   * @param authorization the authorization whose algorithm and public key are covered
   * @return {@code 0x50 || rlp([...])}
   */
  public static Bytes signingPreimage(
      final long nonce,
      final Wei maxPriorityFeePerGas,
      final Wei maxFeePerGas,
      final long gasLimit,
      final Optional<Address> to,
      final Wei value,
      final Bytes payload,
      final Optional<BigInteger> chainId,
      final Optional<List<AccessListEntry>> accessList,
      final AerePqAuthorization authorization) {
    final Bytes encoded =
        RLP.encode(
            rlpOutput -> {
              rlpOutput.startList();
              writeUnsignedFields(
                  chainId.orElseThrow(
                      () -> new IllegalStateException("type 0x50 requires a chain id")),
                  nonce,
                  maxPriorityFeePerGas,
                  maxFeePerGas,
                  gasLimit,
                  to,
                  value,
                  payload,
                  accessList,
                  authorization,
                  rlpOutput);
              rlpOutput.endList();
            });
    return Bytes.concatenate(
        Bytes.of(
            authorization.isRekeyed()
                ? TransactionType.AERE_PQ_REKEYED.getSerializedType()
                : TransactionType.AERE_PQ.getSerializedType()),
        encoded);
  }

  private static void writeUnsignedFields(
      final BigInteger chainId,
      final long nonce,
      final Wei maxPriorityFeePerGas,
      final Wei maxFeePerGas,
      final long gasLimit,
      final Optional<Address> to,
      final Wei value,
      final Bytes payload,
      final Optional<List<AccessListEntry>> accessList,
      final AerePqAuthorization authorization,
      final RLPOutput out) {
    out.writeBigIntegerScalar(chainId);
    out.writeLongScalar(nonce);
    out.writeUInt256Scalar(maxPriorityFeePerGas);
    out.writeUInt256Scalar(maxFeePerGas);
    out.writeLongScalar(gasLimit);
    out.writeBytes(to.map(BytesHolder::getBytes).map(Bytes::copy).orElse(Bytes.EMPTY));
    out.writeUInt256Scalar(value);
    out.writeBytes(payload);
    writeAccessList(out, accessList);
    if (authorization.isRekeyed()) {
      // AERE AIP-27: the named sender of type 0x51
      out.writeBytes(authorization.rekeyedSender().getBytes());
    }
    out.writeIntScalar(authorization.algorithm().id());
    out.writeBytes(authorization.publicKey());
  }
}
