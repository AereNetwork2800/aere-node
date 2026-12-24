/*
 * Copyright contributors to Besu.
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
 * found, as section 4(c) requires. The change itself is in patches/0015-aere-pq-fleet-2r-rekey-and-upstream-fixes.patch.
 */
package org.hyperledger.besu.ethereum.trie.pathbased.bonsai.worldview;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hyperledger.besu.ethereum.storage.keyvalue.KeyValueSegmentIdentifier.CODE_STORAGE;

import org.hyperledger.besu.config.GenesisConfig;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.GenesisState;
import org.hyperledger.besu.ethereum.core.ExecutionContextTestFixture;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.BonsaiWorldStateProvider;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.cache.BonsaiCachedMerkleTrieLoader;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.cache.CodeCache;
import org.hyperledger.besu.ethereum.trie.pathbased.bonsai.storage.BonsaiWorldStateKeyValueStorage;
import org.hyperledger.besu.ethereum.worldstate.DataStorageConfiguration;
import org.hyperledger.besu.ethereum.worldstate.ImmutableDataStorageConfiguration;
import org.hyperledger.besu.ethereum.worldstate.ImmutablePathBasedExtraStorageConfiguration;
import org.hyperledger.besu.evm.internal.EvmConfiguration;
import org.hyperledger.besu.metrics.noop.NoOpMetricsSystem;
import org.hyperledger.besu.plugin.services.storage.DataStorageFormat;
import org.hyperledger.besu.plugin.services.storage.SegmentedKeyValueStorageTransaction;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Aere port of upstream 976ca7ea0bdb (#182) on the base 26.4.0: a stored account whose code is
 * missing makes the world state fail instead of running empty code, and the archive heals it from a
 * fetcher only when the code is stored by its hash (a write by hash replaces nothing, so it needs no
 * head lock, which this base does not have).
 */
class BonsaiWorldStateMissingCodeTest {

  private static final String GENESIS_CONFIG =
      "/org/hyperledger/besu/ethereum/mainnet/parallelization/genesis-it.json";
  // "Contract reverts immediately when called" (5F5FFD) in that genesis
  private static final Address CONTRACT =
      Address.fromHexString("0x0000000000000000000000000000000000000666");

  private static final DataStorageConfiguration CODE_BY_ACCOUNT_HASH =
      ImmutableDataStorageConfiguration.builder()
          .dataStorageFormat(DataStorageFormat.BONSAI)
          .pathBasedExtraStorageConfiguration(
              ImmutablePathBasedExtraStorageConfiguration.builder()
                  .unstable(
                      ImmutablePathBasedExtraStorageConfiguration.PathBasedUnstable.builder()
                          .codeStoredByCodeHashEnabled(false)
                          .build())
                  .build())
          .build();

  private BonsaiWorldStateProvider archive;
  private BonsaiWorldState worldState;
  private Hash codeHash;

  @BeforeEach
  void setUp() {
    useStorage(true);
  }

  @Test
  void missingCodeOfAStoredAccountThrows() {
    removeCode();

    assertThatThrownBy(() -> worldState.getCode(CONTRACT, codeHash))
        .isInstanceOfSatisfying(
            MissingCodeException.class,
            e -> {
              assertThat(e.getAddress()).isEqualTo(CONTRACT);
              assertThat(e.getCodeHash()).isEqualTo(codeHash);
            });
  }

  @Test
  void missingCodeOfAStoredAccountThrowsWhenStoredByAccount() {
    useStorage(false);
    removeCode();

    assertThatThrownBy(() -> worldState.getCode(CONTRACT, codeHash))
        .isInstanceOf(MissingCodeException.class);
  }

  @Test
  void storedCodeIsRead() {
    assertThat(worldState.getCode(CONTRACT, codeHash)).contains(Bytes.fromHexString("5F5FFD"));
  }

  @Test
  void codeOfAnotherHashThanTheStoredOneIsEmpty() {
    // e.g. the prior lookup of a code that is no longer the account's
    assertThat(worldState.getCode(CONTRACT, Hash.hash(Bytes.of(1)))).isEmpty();
  }

  @Test
  void anAccountWithTheEmptyCodeHashReadsEmptyCode() {
    // as the system contracts of chain 2800 without code (EIP-4788, 7002, 7251: code hash of the empty string, measured 2026-11-21);
    // every block calls them, so this must stay empty code and never become a missing code
    final Address systemLike = Address.fromHexString("0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02");
    final org.hyperledger.besu.evm.worldstate.WorldUpdater updater = worldState.updater();
    updater.createAccount(systemLike, 0L, org.hyperledger.besu.datatypes.Wei.ONE);
    updater.commit();
    worldState.persist(null);
    assertThat(worldState.get(systemLike).getCodeHash()).isEqualTo(Hash.EMPTY);

    assertThat(worldState.getCode(systemLike, Hash.EMPTY)).contains(Bytes.EMPTY);
  }

  @Test
  void codeOfAnAccountThatDoesNotExistIsEmpty() {
    assertThat(worldState.getCode(Address.fromHexString("0x1234"), Hash.hash(Bytes.of(1))))
        .isEmpty();
  }

  @Test
  void healStoresTheMissingCodeByItsHash() {
    final Bytes code = storedCode();
    removeCode();
    archive.setCodeFetcher(hash -> hash.equals(codeHash) ? Optional.of(code) : Optional.empty());

    assertThat(archive.healMissingCode(CONTRACT, codeHash)).isTrue();
    assertThat(worldState.getCode(CONTRACT, codeHash)).contains(code);
  }

  @Test
  void healRejectsACodeOfAnotherHash() {
    removeCode();
    archive.setCodeFetcher(hash -> Optional.of(Bytes.of(1)));

    assertThat(archive.healMissingCode(CONTRACT, codeHash)).isFalse();
    assertThatThrownBy(() -> worldState.getCode(CONTRACT, codeHash))
        .isInstanceOf(MissingCodeException.class);
  }

  @Test
  void healRefusesWhenTheCodeIsStoredByAccount() {
    useStorage(false);
    final Bytes code = storedCode();
    removeCode();
    final AtomicInteger fetches = new AtomicInteger();
    archive.setCodeFetcher(
        hash -> {
          fetches.incrementAndGet();
          return Optional.of(code);
        });

    assertThat(archive.healMissingCode(CONTRACT, codeHash)).isFalse();
    assertThat(fetches).as("refused before asking the peers").hasValue(0);
    assertThatThrownBy(() -> worldState.getCode(CONTRACT, codeHash))
        .isInstanceOf(MissingCodeException.class);
  }

  @Test
  void healFailsWhenTheFetcherThrows() {
    removeCode();
    archive.setCodeFetcher(
        hash -> {
          throw new IllegalStateException("peer request failed");
        });

    assertThat(archive.healMissingCode(CONTRACT, codeHash)).isFalse();
  }

  @Test
  void healFailsWithoutAFetcher() {
    removeCode();

    assertThat(archive.healMissingCode(CONTRACT, codeHash)).isFalse();
  }

  private void useStorage(final boolean codeByCodeHash) {
    final GenesisConfig genesisConfig = GenesisConfig.fromResource(GENESIS_CONFIG);
    final ExecutionContextTestFixture ctx =
        ExecutionContextTestFixture.builder(genesisConfig)
            .dataStorageFormat(DataStorageFormat.BONSAI)
            .build();
    if (codeByCodeHash) {
      archive = (BonsaiWorldStateProvider) ctx.getStateArchive();
    } else {
      archive =
          new BonsaiWorldStateProvider(
              (BonsaiWorldStateKeyValueStorage)
                  new InMemoryKeyValueStorageProvider().createWorldStateStorage(CODE_BY_ACCOUNT_HASH),
              ctx.getBlockchain(),
              CODE_BY_ACCOUNT_HASH.getPathBasedExtraStorageConfiguration(),
              new BonsaiCachedMerkleTrieLoader(new NoOpMetricsSystem()),
              null,
              EvmConfiguration.DEFAULT,
              () -> (account, location) -> {},
              new CodeCache());
      GenesisState.fromConfig(genesisConfig, ctx.getProtocolSchedule(), new CodeCache())
          .writeStateTo(archive.getWorldState());
    }
    worldState = (BonsaiWorldState) archive.getWorldState();
    codeHash = worldState.get(CONTRACT).getCodeHash();
    // the fixture expresses the storage mode the case is about
    assertThat(storage().getFlatDbStrategy().isCodeByCodeHash()).isEqualTo(codeByCodeHash);
    assertThat(codeHash).isNotEqualTo(Hash.EMPTY);
  }

  private BonsaiWorldStateKeyValueStorage storage() {
    return (BonsaiWorldStateKeyValueStorage) archive.getWorldStateKeyValueStorage();
  }

  private Bytes storedCode() {
    return storage().getCode(codeHash, CONTRACT.addressHash()).orElseThrow();
  }

  private void removeCode() {
    // the code is keyed by code hash or by account hash, depending on the storage
    final SegmentedKeyValueStorageTransaction tx =
        storage().getComposedWorldStateStorage().startTransaction();
    tx.remove(CODE_STORAGE, codeHash.getBytes().toArrayUnsafe());
    tx.remove(CODE_STORAGE, CONTRACT.addressHash().getBytes().toArrayUnsafe());
    tx.commit();
    assertThat(storage().getCode(codeHash, CONTRACT.addressHash())).isEmpty();
  }
}
