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

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Per-execution capture state for one incarnation of one transaction. Confined to the single worker
 * thread executing that incarnation, so it needs no synchronization internally.
 *
 * <p>Records the read set (key -> observed provenance) for later validation, and the address of the
 * mining beneficiary, whose balance is excluded from conflict detection (its reward is applied
 * additively during in-order commit, mirroring Besu's {@code traceBeforeRewardTransaction} trick).
 */
@SuppressWarnings("MissingSummary")
public final class MvContext {

  final int txnIdx;
  final MvMemory mv;
  final BaseReader base;
  final Address beneficiary;

  /** key -> first observed provenance (dedup on key, preserve encounter order). */
  final Map<MvKey, MvMemory.ReadDescriptor> reads = new LinkedHashMap<>();

  /** set to the blocking txn index (>=0) the first time a read hit an ESTIMATE. */
  int blockedOn = -1;

  MvContext(
      final int txnIdx, final MvMemory mv, final BaseReader base, final Address beneficiary) {
    this.txnIdx = txnIdx;
    this.mv = mv;
    this.base = base;
    this.beneficiary = beneficiary;
  }

  void record(final MvKey key, final MvMemory.ReadDescriptor desc) {
    reads.putIfAbsent(key, desc);
  }

  boolean isBeneficiary(final Address a) {
    return beneficiary != null && beneficiary.equals(a);
  }
}
