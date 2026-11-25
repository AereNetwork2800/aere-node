/*
 * AERE D-620 (2026-11-21, -2l), port of upstream 976ca7ea0bdb (#182) on the base 26.4.0: a reset of the cached world storage
 * (as after a healed missing code, BonsaiWorldStateProvider.healMissingCode) closes the cached views, each of which holds a storage
 * snapshot, instead of only dropping them. Upstream tests this in BonsaiWorldStateCacheManagerTest, a class the base does not have.
 */
package org.hyperledger.besu.ethereum.trie.pathbased.common.cache;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.trie.pathbased.common.provider.PathBasedWorldStateProvider;
import org.hyperledger.besu.ethereum.trie.pathbased.common.storage.PathBasedWorldStateKeyValueStorage;
import org.hyperledger.besu.ethereum.trie.pathbased.common.worldview.PathBasedWorldState;
import org.hyperledger.besu.ethereum.trie.pathbased.common.worldview.WorldStateConfig;
import org.hyperledger.besu.evm.internal.EvmConfiguration;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.junit.jupiter.api.Test;

/**
 * Aere port of upstream 976ca7ea0bdb (#182) on the base 26.4.0: a reset (as after a healed missing
 * code) closes the cached views, each of which holds a storage snapshot, instead of only dropping
 * them.
 */
class PathBasedCachedWorldStorageManagerResetTest {

  @Test
  void resetClosesTheCachedWorldViews() {
    final PathBasedCachedWorldView first = mock(PathBasedCachedWorldView.class);
    final PathBasedCachedWorldView second = mock(PathBasedCachedWorldView.class);
    final Map<Hash, PathBasedCachedWorldView> views = new ConcurrentHashMap<>();
    views.put(Hash.ZERO, first);
    views.put(Hash.EMPTY, second);
    final PathBasedCachedWorldStorageManager manager =
        new PathBasedCachedWorldStorageManager(
            mock(PathBasedWorldStateProvider.class),
            mock(PathBasedWorldStateKeyValueStorage.class),
            views,
            EvmConfiguration.DEFAULT,
            WorldStateConfig.createStatefulConfigWithTrie()) {
          @Override
          public PathBasedWorldState createWorldState(
              final PathBasedWorldStateProvider archive,
              final PathBasedWorldStateKeyValueStorage worldStateKeyValueStorage,
              final EvmConfiguration evmConfiguration) {
            throw new UnsupportedOperationException();
          }

          @Override
          public PathBasedWorldStateKeyValueStorage createLayeredKeyValueStorage(
              final PathBasedWorldStateKeyValueStorage worldStateKeyValueStorage) {
            throw new UnsupportedOperationException();
          }

          @Override
          public PathBasedWorldStateKeyValueStorage createSnapshotKeyValueStorage(
              final PathBasedWorldStateKeyValueStorage worldStateKeyValueStorage) {
            throw new UnsupportedOperationException();
          }
        };
    assertThat(manager.contains(Hash.ZERO)).isTrue();

    manager.reset();

    assertThat(manager.contains(Hash.ZERO)).isFalse();
    assertThat(manager.contains(Hash.EMPTY)).isFalse();
    verify(first).close();
    verify(second).close();
  }
}
