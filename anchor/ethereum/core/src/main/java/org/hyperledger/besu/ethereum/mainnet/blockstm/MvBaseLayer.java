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
import org.hyperledger.besu.evm.account.Account;
import org.hyperledger.besu.evm.account.MutableAccount;
import org.hyperledger.besu.evm.fluent.SimpleWorld;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;

/**
 * The base (bottom) world layer for one Block-STM incarnation. It never holds writes: every EVM
 * write lands in a child {@link SimpleWorld} layer obtained via {@link #updater()}. On a miss, this
 * layer materialises an {@link MvAccount} by routing balance/nonce/code reads through MVMemory
 * (highest lower-index write, else the immutable base state), recording provenance into the read
 * set. Storage reads route lazily inside {@link MvAccount}.
 */
@SuppressWarnings("MissingSummary")
public class MvBaseLayer extends SimpleWorld {

  private final MvContext ctx;
  private final Map<Address, MvAccount> materialized = new HashMap<>();
  private final Set<Address> absent = new HashSet<>();

  MvBaseLayer(final MvContext ctx) {
    super();
    this.ctx = ctx;
  }

  @Override
  public Account get(final Address address) {
    return getAccount(address);
  }

  @Override
  public MutableAccount getAccount(final Address address) {
    final MvAccount m = materialized.get(address);
    if (m != null) {
      return m;
    }
    if (absent.contains(address)) {
      return null;
    }
    final MvAccount created = materialize(address);
    if (created == null) {
      absent.add(address);
      return null;
    }
    materialized.put(address, created);
    return created;
  }

  /**
   * The seeded (pre-execution) account, for write-set diffing.
   *
   * @param address the account
   * @return the materialised account, or null if it was absent / freshly created in a child layer
   */
  MvAccount materializedAccount(final Address address) {
    return materialized.get(address);
  }

  private MvAccount materialize(final Address a) {
    boolean exists = ctx.base.accountExists(a);

    // balance (beneficiary balance is excluded from conflict tracking)
    final Wei balance;
    if (ctx.isBeneficiary(a)) {
      balance = ctx.base.getBalance(a);
    } else {
      final MvKey k = MvKey.balance(a);
      final MvMemory.ReadResult rr = ctx.mv.read(k, ctx.txnIdx);
      if (rr.isBlocked()) {
        block(rr);
        balance = Wei.ZERO;
      } else if (!rr.descriptor().isBase()) {
        ctx.record(k, rr.descriptor());
        balance = (Wei) rr.value();
        exists = true;
      } else {
        ctx.record(k, MvMemory.ReadDescriptor.BASE);
        balance = ctx.base.getBalance(a);
      }
    }

    // nonce
    final long nonce;
    {
      final MvKey k = MvKey.nonce(a);
      final MvMemory.ReadResult rr = ctx.mv.read(k, ctx.txnIdx);
      if (rr.isBlocked()) {
        block(rr);
        nonce = 0L;
      } else if (!rr.descriptor().isBase()) {
        ctx.record(k, rr.descriptor());
        nonce = (Long) rr.value();
        exists = true;
      } else {
        ctx.record(k, MvMemory.ReadDescriptor.BASE);
        nonce = ctx.base.getNonce(a);
      }
    }

    // code
    final Bytes code;
    {
      final MvKey k = MvKey.code(a);
      final MvMemory.ReadResult rr = ctx.mv.read(k, ctx.txnIdx);
      if (rr.isBlocked()) {
        block(rr);
        code = Bytes.EMPTY;
      } else if (!rr.descriptor().isBase()) {
        ctx.record(k, rr.descriptor());
        code = (Bytes) rr.value();
        exists = true;
      } else {
        ctx.record(k, MvMemory.ReadDescriptor.BASE);
        code = ctx.base.getCode(a);
      }
    }

    if (!exists) {
      // Absent account: reads recorded so a later creating write is caught by validation.
      return null;
    }
    return new MvAccount(ctx, a, nonce, balance, code);
  }

  private void block(final MvMemory.ReadResult rr) {
    if (ctx.blockedOn < 0) {
      ctx.blockedOn = rr.blockingTxn();
    }
  }
}
