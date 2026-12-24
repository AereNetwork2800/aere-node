/*
 * Copyright contributors to Besu / AERE Network.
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
package org.hyperledger.besu.ethereum.eth.sync.state;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;

import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.eth.manager.EthPeers;
import org.hyperledger.besu.ethereum.eth.sync.DefaultSynchronizer;

import java.lang.reflect.Field;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE D-607. DefaultSynchronizer.unsubscribeInSync called syncState.unsubscribeSyncStatus: an in-sync subscriber was never
 * removed, and a sync-status subscriber with the same number was removed in its place. In-sync numbers start at 1 and
 * sync-status numbers at 0, so the second sync-status subscriber has the number of the first in-sync one; the fixture builds
 * exactly that collision and its first test proves it does (a fixture without the collision could not express the defect).
 * The synchronizer is a mock calling its real methods (its constructor needs a whole node) with the real SyncState put in
 * its field: the method under test and the sync state are real, nothing else is called.
 */
public class AereD607UnsubscribeInSyncTest {

  private SyncState syncState;
  private DefaultSynchronizer synchronizer;
  private long inSyncId;
  private long syncStatusIdWithTheSameNumber;

  @BeforeEach
  public void setUp() throws Exception {
    syncState = new SyncState(mock(Blockchain.class), mock(EthPeers.class));
    inSyncId = syncState.subscribeInSync(inSync -> {});
    long id = -1;
    for (int i = 0; i < 8 && id != inSyncId; i++) {
      id = syncState.subscribeSyncStatus(status -> {});
    }
    syncStatusIdWithTheSameNumber = id;
    synchronizer = mock(DefaultSynchronizer.class, CALLS_REAL_METHODS);
    final Field field = DefaultSynchronizer.class.getDeclaredField("syncState");
    field.setAccessible(true);
    field.set(synchronizer, syncState);
  }

  @Test
  public void theFixtureGivesASyncStatusSubscriberTheNumberOfTheInSyncSubscriber() {
    assertThat(syncStatusIdWithTheSameNumber)
        .withFailMessage(
            "the fixture cannot express D-607: no sync-status subscriber got the in-sync number %s", inSyncId)
        .isEqualTo(inSyncId);
  }

  @Test
  public void unsubscribeInSyncRemovesTheInSyncSubscriber() {
    synchronizer.unsubscribeInSync(inSyncId);
    assertThat(syncState.unsubscribeInSync(inSyncId))
        .withFailMessage("the in-sync subscriber is still subscribed after unsubscribeInSync (D-607)")
        .isFalse();
  }

  @Test
  public void unsubscribeInSyncLeavesTheSyncStatusSubscriberWithTheSameNumber() {
    assertThat(syncStatusIdWithTheSameNumber).isEqualTo(inSyncId);
    synchronizer.unsubscribeInSync(inSyncId);
    assertThat(syncState.unsubscribeSyncStatus(syncStatusIdWithTheSameNumber))
        .withFailMessage("the sync-status subscriber with the same number was removed in its place (D-607)")
        .isTrue();
  }
}
