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

import java.util.Objects;

import org.apache.tuweni.units.bigints.UInt256;

/**
 * A location in world state that Block-STM tracks for read/write-set conflict detection. Mirrors the
 * Rust {@code Key} enum (Balance / Storage) generalised to the four EVM account facets that a
 * transaction can read or write: BALANCE, NONCE, CODE and a STORAGE slot.
 *
 * <p>This is the unit over which MVMemory shards and over which read-set validation compares
 * provenance. Two {@code MvKey}s are equal iff they refer to the same facet of the same account (and
 * same slot for STORAGE).
 */
@SuppressWarnings("MissingSummary")
public final class MvKey {

  /** The account facet this key addresses. */
  public enum Kind {
    /** Account balance. */
    BALANCE,
    /** Account nonce. */
    NONCE,
    /** Account code. */
    CODE,
    /** A single storage slot. */
    STORAGE
  }

  private final Kind kind;
  private final Address address;
  private final UInt256 slot; // null unless STORAGE
  private final int hash;

  private MvKey(final Kind kind, final Address address, final UInt256 slot) {
    this.kind = kind;
    this.address = address;
    this.slot = slot;
    this.hash = Objects.hash(kind, address, slot);
  }

  /**
   * Balance key.
   *
   * @param address the account
   * @return the key
   */
  public static MvKey balance(final Address address) {
    return new MvKey(Kind.BALANCE, address, null);
  }

  /**
   * Nonce key.
   *
   * @param address the account
   * @return the key
   */
  public static MvKey nonce(final Address address) {
    return new MvKey(Kind.NONCE, address, null);
  }

  /**
   * Code key.
   *
   * @param address the account
   * @return the key
   */
  public static MvKey code(final Address address) {
    return new MvKey(Kind.CODE, address, null);
  }

  /**
   * Storage-slot key.
   *
   * @param address the account
   * @param slot the slot
   * @return the key
   */
  public static MvKey storage(final Address address, final UInt256 slot) {
    return new MvKey(Kind.STORAGE, address, slot);
  }

  /**
   * The facet kind.
   *
   * @return kind
   */
  public Kind kind() {
    return kind;
  }

  /**
   * The account address.
   *
   * @return address
   */
  public Address address() {
    return address;
  }

  /**
   * Deterministic shard index, mirroring the Rust FNV-1a spread.
   *
   * @param shards number of shards
   * @return shard index in [0, shards)
   */
  public int shard(final int shards) {
    long h = 0xcbf29ce484222325L;
    h = fnv(h, kind.ordinal() + 1L);
    h = fnv(h, address.hashCode() & 0xffffffffL);
    h = fnv(h, slot == null ? 0L : slot.hashCode() & 0xffffffffL);
    int s = (int) Long.remainderUnsigned(h, shards);
    return s;
  }

  private static long fnv(final long acc, final long b) {
    long h = acc ^ b;
    h *= 0x100000001b3L;
    return h;
  }

  @Override
  public boolean equals(final Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof MvKey)) {
      return false;
    }
    final MvKey k = (MvKey) o;
    return kind == k.kind && address.equals(k.address) && Objects.equals(slot, k.slot);
  }

  @Override
  public int hashCode() {
    return hash;
  }

  @Override
  public String toString() {
    return kind + "(" + address + (slot == null ? "" : "," + slot.toShortHexString()) + ")";
  }
}
