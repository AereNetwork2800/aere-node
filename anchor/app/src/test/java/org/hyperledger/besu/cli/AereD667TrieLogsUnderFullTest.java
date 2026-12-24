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
package org.hyperledger.besu.cli;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import org.hyperledger.besu.ethereum.eth.sync.SyncMode;
import org.hyperledger.besu.ethereum.worldstate.DataStorageConfiguration;
import org.hyperledger.besu.plugin.services.storage.DataStorageFormat;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * AERE D-667 (2026-12-06). Upstream forces {@code --bonsai-limit-trie-logs-enabled=false} under
 * {@code --sync-mode=FULL} with BONSAI storage, so every node of ours kept one trie log per block
 * since genesis. The node property {@code aere.trieLog.limitUnderFull=true} (opt-in, never on the
 * archive node) keeps the option as configured. Without it, or with any other value, the upstream
 * behaviour must stay exactly as it was: the forcing with its warning, and the startup error on an
 * explicit {@code true}. The property name is written here as a literal on purpose: it is the
 * contract the fleet's BESU_OPTS carries, so a rename must turn this test red.
 */
@ExtendWith(MockitoExtension.class)
public class AereD667TrieLogsUnderFullTest extends CommandTestAbstract {

  private static final String PROPERTY = "aere.trieLog.limitUnderFull";
  private static final String FORCING =
      "Forcing {}, since it cannot be enabled with --sync-mode={} and --data-storage-format={}.";

  @BeforeEach
  @AfterEach
  public void clearProperty() {
    System.clearProperty(PROPERTY);
  }

  private boolean limitTrieLogsEnabled() {
    verify(mockControllerBuilder)
        .dataStorageConfiguration(dataStorageConfigurationArgumentCaptor.capture());
    final DataStorageConfiguration c = dataStorageConfigurationArgumentCaptor.getValue();
    assertThat(c.getDataStorageFormat()).isEqualTo(DataStorageFormat.BONSAI);
    return c.getPathBasedExtraStorageConfiguration().getLimitTrieLogsEnabled();
  }

  @Test
  public void withoutThePropertyFullSyncStillForcesTheUpstreamFalse() {
    parseCommand("--sync-mode=FULL");
    assertThat(limitTrieLogsEnabled()).as("upstream forcing kept without the property").isFalse();
    verify(mockLogger)
        .warn(
            FORCING,
            "--bonsai-limit-trie-logs-enabled=false",
            SyncMode.FULL,
            DataStorageFormat.BONSAI);
    assertThat(commandErrorOutput.toString(UTF_8)).isEmpty();
  }

  @Test
  public void withThePropertyFullSyncKeepsTheDefaultPruningOn() {
    System.setProperty(PROPERTY, "true");
    parseCommand("--sync-mode=FULL");
    assertThat(limitTrieLogsEnabled()).as("pruning kept on under FULL with the opt-in").isTrue();
    verify(mockLogger, never()).warn(eq(FORCING), any(), any(), any());
    verify(mockLogger).info(startsWith("AERE-D667: "), any(), any(), any(), any());
    assertThat(commandErrorOutput.toString(UTF_8)).isEmpty();
  }

  @Test
  public void withThePropertyAnExplicitTrueStartsInsteadOfFailing() {
    System.setProperty(PROPERTY, "true");
    parseCommand("--sync-mode=FULL", "--bonsai-limit-trie-logs-enabled=true");
    assertThat(commandErrorOutput.toString(UTF_8)).as("no startup error with the opt-in").isEmpty();
    assertThat(limitTrieLogsEnabled()).isTrue();
  }

  @Test
  public void withThePropertyAnExplicitFalseStaysFalse() {
    System.setProperty(PROPERTY, "true");
    parseCommand("--sync-mode=FULL", "--bonsai-limit-trie-logs-enabled=false");
    assertThat(limitTrieLogsEnabled()).as("the operator's explicit false is kept").isFalse();
    assertThat(commandErrorOutput.toString(UTF_8)).isEmpty();
  }

  @Test
  public void aValueOtherThanExactlyTrueIsIgnored() {
    System.setProperty(PROPERTY, "yes");
    parseCommand("--sync-mode=FULL");
    assertThat(limitTrieLogsEnabled()).as("only the exact value true opts in").isFalse();
    verify(mockLogger)
        .warn(
            FORCING,
            "--bonsai-limit-trie-logs-enabled=false",
            SyncMode.FULL,
            DataStorageFormat.BONSAI);
    verify(mockLogger, never()).info(startsWith("AERE-D667: "), any(), any(), any(), any());
  }

  @Test
  public void withoutThePropertyAnExplicitTrueStillRefusesToStart() {
    parseCommand("--sync-mode=FULL", "--bonsai-limit-trie-logs-enabled=true");
    verifyNoInteractions(mockRunnerBuilder);
    assertThat(commandErrorOutput.toString(UTF_8))
        .as("upstream startup error kept without the property")
        .contains(
            "Cannot enable --bonsai-limit-trie-logs-enabled with --sync-mode=FULL and --data-storage-format=BONSAI.");
  }
}
