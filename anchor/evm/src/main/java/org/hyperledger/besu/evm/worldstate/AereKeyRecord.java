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
package org.hyperledger.besu.evm.worldstate;

import org.hyperledger.besu.datatypes.AerePqAlgorithm;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.evm.Code;
import org.hyperledger.besu.evm.account.Account;

import org.apache.tuweni.bytes.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AIP-27, "same address, new key": the key record an account holds as its code once its ECDSA key
 * was replaced by a post-quantum one, and the activation height of the rule.
 *
 * <p>The record is exactly 36 bytes, {@code 0xefae01 || alg_id || keccak256(public_key)}. The
 * prefix is outside 0xef01, the EIP-7702 space. No
 * transaction or contract creation can produce code that starts with 0xef (EIP-3541), so before the
 * activation height no account holds a record. That is why the code-reading rules (a record reads as
 * no code) need only the property to be set, and not the height: they cannot change anything until
 * the first record is written, which only happens from the height on.
 */
public final class AereKeyRecord {

  private static final Logger LOG = LoggerFactory.getLogger(AereKeyRecord.class);

  /** The system property that names the activation height; absent means never. */
  public static final String FORK_BLOCK_PROPERTY = "aere.rekey.forkBlock";

  /** The address a key replacement is sent to (AIP-27, provisional). */
  public static final Address REKEY_ADDRESS =
      Address.fromHexString("0x0000000000000000000000000000000000000af0");

  /** The first three bytes of a key record. */
  public static final Bytes PREFIX = Bytes.fromHexString("0xefae01");

  /** The size of a key record. */
  public static final int SIZE = 36;

  private static final long NEVER = Long.MAX_VALUE;
  private static volatile long forkBlock = readForkBlock();

  private AereKeyRecord() {
    // static
  }

  private static long readForkBlock() {
    final String raw = System.getProperty(FORK_BLOCK_PROPERTY);
    if (raw == null || raw.isBlank()) {
      LOG.info("AERE REKEY: {} absent, accounts keep their keys for ever", FORK_BLOCK_PROPERTY);
      return NEVER;
    }
    try {
      final long value = Long.parseLong(raw.trim());
      if (value < 0) {
        throw new IllegalArgumentException("negative");
      }
      LOG.info("AERE REKEY: key replacement and type 0x51 transactions from block {}", value);
      return value;
    } catch (final IllegalArgumentException e) {
      throw new IllegalStateException(
          "AERE REKEY: "
              + FORK_BLOCK_PROPERTY
              + " must be a non-negative block number, got '"
              + raw
              + "'. Refusing to start with an unreadable consensus parameter.",
          e);
    }
  }

  /**
   * The configured activation height.
   *
   * @return the height, or {@link Long#MAX_VALUE} when the rule is never active
   */
  public static long forkBlock() {
    return forkBlock;
  }

  /**
   * Whether the activation height is configured on this node.
   *
   * @return true when the property is set
   */
  public static boolean isConfigured() {
    return forkBlock != NEVER;
  }

  /**
   * Whether the rule is active in a block at this height.
   *
   * @param blockNumber the block number being validated or built
   * @return true at or above the activation height
   */
  public static boolean isActiveAt(final long blockNumber) {
    return blockNumber >= forkBlock;
  }

  /**
   * Sets the activation height for a test. Never called by the node: the height comes from the
   * property, read once.
   *
   * @param block the height, or {@link Long#MAX_VALUE} for never
   */
  public static void setForkBlockForTesting(final long block) {
    forkBlock = block;
  }

  /**
   * Whether these bytes are exactly a key record.
   *
   * @param code the code of an account
   * @return true for 36 bytes with the record prefix and a known algorithm byte
   */
  public static boolean isRecord(final Bytes code) {
    return code != null
        && code.size() == SIZE
        && code.get(0) == (byte) 0xef
        && code.get(1) == (byte) 0xae
        && code.get(2) == (byte) 0x01
        && AerePqAlgorithm.byId(Byte.toUnsignedInt(code.get(3))).isPresent();
  }

  /**
   * The key record of a key.
   *
   * @param algorithm the algorithm
   * @param publicKey the raw public key
   * @return the 36 bytes
   */
  public static Bytes record(final AerePqAlgorithm algorithm, final Bytes publicKey) {
    return Bytes.concatenate(
        PREFIX, Bytes.of((byte) algorithm.id()), Hash.hash(publicKey).getBytes());
  }

  /**
   * Whether the code is the key record of exactly this key under exactly this algorithm.
   *
   * @param code the code of an account
   * @param algorithm the algorithm
   * @param publicKey the raw public key
   * @return true on an exact match
   */
  public static boolean recordMatches(
      final Bytes code, final AerePqAlgorithm algorithm, final Bytes publicKey) {
    return isRecord(code) && code.equals(record(algorithm, publicKey));
  }

  /**
   * Whether code-reading operations must see this account as holding no code (AIP-27 section 5).
   *
   * @param account the account, or null
   * @return true when the account's code is a key record
   */
  public static boolean hidesCode(final Account account) {
    return isConfigured() && account != null && isRecord(account.getCode());
  }

  /**
   * Whether code about to be executed is a key record, which runs as no code (AIP-27 section 5).
   *
   * @param code the code
   * @return true when it is a key record
   */
  public static boolean hidesCode(final Code code) {
    return isConfigured() && code != null && isRecord(code.getBytes());
  }
}
