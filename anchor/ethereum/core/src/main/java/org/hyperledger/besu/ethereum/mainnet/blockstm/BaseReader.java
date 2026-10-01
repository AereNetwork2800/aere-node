/*
 * Copyright contributors to AERE Network.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.ethereum.mainnet.blockstm;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Wei;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.units.bigints.UInt256;

/**
 * Read-only access to the immutable base (parent-block) world state. A {@code Base} read in
 * MVMemory falls through to here. Implementations must be safe for concurrent reads (the base state
 * does not change during block execution).
 */
@SuppressWarnings("MissingSummary")
public interface BaseReader {

  /**
   * Whether the account exists in base state.
   *
   * @param address the account
   * @return true if present
   */
  boolean accountExists(Address address);

  /**
   * Base nonce (0 if absent).
   *
   * @param address the account
   * @return nonce
   */
  long getNonce(Address address);

  /**
   * Base balance (ZERO if absent).
   *
   * @param address the account
   * @return balance
   */
  Wei getBalance(Address address);

  /**
   * Base code (EMPTY if absent).
   *
   * @param address the account
   * @return code
   */
  Bytes getCode(Address address);

  /**
   * Base storage slot value (ZERO if absent).
   *
   * @param address the account
   * @param slot the slot
   * @return value
   */
  UInt256 getStorageValue(Address address, UInt256 slot);
}
