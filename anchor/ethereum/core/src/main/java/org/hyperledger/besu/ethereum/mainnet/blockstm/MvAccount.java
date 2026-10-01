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
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.evm.fluent.SimpleAccount;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.units.bigints.UInt256;

/**
 * An account facade over multi-version memory for a single Block-STM incarnation. Reads of a storage
 * slot are routed through MVMemory (highest lower-index write, else base), recording the observed
 * provenance into the execution's read set. Writes buffer in the inherited {@link SimpleAccount}
 * overlay and are extracted as the write set after execution.
 */
@SuppressWarnings("MissingSummary")
public class MvAccount extends SimpleAccount {

  private final MvContext ctx;
  private final Address addr;

  // Values this incarnation started from (for write-set diffing).
  private final long seededNonce;
  private final Wei seededBalance;
  private final Hash seededCodeHash;

  MvAccount(
      final MvContext ctx,
      final Address address,
      final long nonce,
      final Wei balance,
      final Bytes code) {
    super(null, address, nonce, balance, code);
    this.ctx = ctx;
    this.addr = address;
    this.seededNonce = nonce;
    this.seededBalance = balance;
    this.seededCodeHash = code == null || code.isEmpty() ? Hash.EMPTY : Hash.hash(code);
  }

  @Override
  public UInt256 getOriginalStorageValue(final UInt256 key) {
    final MvKey k = MvKey.storage(addr, key);
    final MvMemory.ReadResult rr = ctx.mv.read(k, ctx.txnIdx);
    if (rr.isBlocked()) {
      if (ctx.blockedOn < 0) {
        ctx.blockedOn = rr.blockingTxn();
      }
      return UInt256.ZERO;
    }
    if (!rr.descriptor().isBase()) {
      ctx.record(k, rr.descriptor());
      final Object v = rr.value();
      return v == null ? UInt256.ZERO : (UInt256) v;
    }
    ctx.record(k, MvMemory.ReadDescriptor.BASE);
    return ctx.base.getStorageValue(addr, key);
  }

  long seededNonce() {
    return seededNonce;
  }

  Wei seededBalance() {
    return seededBalance;
  }

  Hash seededCodeHash() {
    return seededCodeHash;
  }
}
