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
package org.hyperledger.besu.evmtool;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.ethereum.mainnet.AereFailedTxSelfDestruct;

import java.io.ByteArrayOutputStream;
import java.io.PrintWriter;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

/**
 * AERE D-620 j2cm armed at a height (AereFailedTxSelfDestruct, aere.j2cm.forkBlock), measured on
 * upstream's own consensus vector eip6780-failed-create (a depth-0 CREATE whose initcode makes a
 * child by CREATE2, has it SELFDESTRUCT, then returns oversized code; the block is number 1). The
 * two roots: the form before the fix deletes the pre-existing child, 0x850df194...; the fix and
 * every other client keep it, 0x252171e5... (the reference root of the vector). What must hold,
 * each with its other side: with the property absent the old root (a binary staged ahead of the
 * height changes nothing); below the height the old root; at the height the reference root; an
 * unreadable or negative height refuses (the processor reads it at startup).
 */
public class AereJ2cmForkTest {

  private static final String OLD_ROOT = "\"stateRoot\":\"0x850df194";
  private static final String REFERENCE_ROOT =
      "\"stateRoot\":\"0x252171e59678d6fd87e7fcec3992f266da5566b63c1d5c1595b79ccb53c76145\"";

  @BeforeEach
  @AfterEach
  public void clean() {
    System.clearProperty(AereFailedTxSelfDestruct.FORK_BLOCK_PROPERTY);
    AereFailedTxSelfDestruct.uninstall();
  }

  private static String runVector() {
    final ByteArrayOutputStream baos = new ByteArrayOutputStream();
    final EvmToolCommand parentCommand =
        new EvmToolCommand(System.in, new PrintWriter(baos, true, UTF_8));
    final StateTestSubCommand stateTestSubCommand = new StateTestSubCommand(parentCommand);
    final CommandLine cmd = new CommandLine(stateTestSubCommand);
    cmd.parseArgs(
        StateTestSubCommandTest.class.getResource("eip6780-failed-create.json").getPath());
    stateTestSubCommand.run();
    return baos.toString(UTF_8);
  }

  @Test
  public void withThePropertyAbsentAFailedCreateKeepsTheFormBeforeTheFix() {
    assertThat(AereFailedTxSelfDestruct.forkBlock()).isEqualTo(AereFailedTxSelfDestruct.NEVER);
    final String out = runVector();
    assertThat(out).as("property absent: the old root").contains(OLD_ROOT);
    assertThat(out).doesNotContain(REFERENCE_ROOT);
  }

  @Test
  public void belowTheHeightAFailedCreateKeepsTheFormBeforeTheFix() {
    AereFailedTxSelfDestruct.install(2L);
    final String out = runVector();
    assertThat(out).as("block 1 below the height 2: the old root").contains(OLD_ROOT);
    assertThat(out).doesNotContain(REFERENCE_ROOT);
  }

  @Test
  public void atTheHeightAFailedCreateTakesTheReferenceRoot() {
    AereFailedTxSelfDestruct.install(1L);
    final String out = runVector();
    assertThat(out).as("block 1 at the height 1: the reference root").contains(REFERENCE_ROOT);
    assertThat(out).contains("\"pass\":true");
    assertThat(out).doesNotContain("\"pass\":false");
  }

  @Test
  public void theHeightIsReadFromThePropertyAndAnUnreadableOneRefuses() {
    System.setProperty(AereFailedTxSelfDestruct.FORK_BLOCK_PROPERTY, "1");
    AereFailedTxSelfDestruct.uninstall();
    assertThat(AereFailedTxSelfDestruct.forkBlock()).isEqualTo(1L);
    System.setProperty(AereFailedTxSelfDestruct.FORK_BLOCK_PROPERTY, "unu");
    AereFailedTxSelfDestruct.uninstall();
    assertThatThrownBy(AereFailedTxSelfDestruct::forkBlock)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("Refusing to start");
    System.setProperty(AereFailedTxSelfDestruct.FORK_BLOCK_PROPERTY, "-5");
    AereFailedTxSelfDestruct.uninstall();
    assertThatThrownBy(AereFailedTxSelfDestruct::forkBlock)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("Refusing to start");
  }
}
