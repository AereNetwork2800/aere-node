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
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * THE GATE that emits a seal on the PROPOSAL (AERE PQ, 2026-08-30). Twin of the PREPARE gate,
 * with the same shape on purpose.
 *
 * <p>What is measured here is the CONFIGURATION SURFACE, which is exactly the part that gets typed
 * by hand and therefore mistyped: absent means never, a good value means from that height onwards,
 * and a MISTYPED value refuses loudly instead of booting the node disarmed. The lesson paid for in
 * the anchor loader is that a stray character must never disarm silently, because then nobody finds
 * out.
 *
 * <p>What is NOT measured here, and it is said plainly: that an ARMED node actually produces a
 * seal. That needs a Falcon key and a registry bound to addresses, which means a network; it is
 * measured at the coverage step, on a testnet. What is proven here is that the gate is closed by
 * default and cannot be opened by accident.
 */
class ProposalPqAttachGateTest {

  @AfterEach
  void clearTheProperty() {
    System.clearProperty(FalconSealSupport.PROPOSAL_ATTACH_PROPERTY);
  }

  @Test
  void withoutThePropertyTheGateIsClosedForever() {
    assertThat(FalconSealSupport.proposalAttachBlock()).isEqualTo(Long.MAX_VALUE);
  }

  @Test
  void aGoodValueIsReadAsGiven() {
    System.setProperty(FalconSealSupport.PROPOSAL_ATTACH_PROPERTY, "16500000");
    assertThat(FalconSealSupport.proposalAttachBlock()).isEqualTo(16_500_000L);
  }

  @Test
  void zeroIsALEGALValue() {
    // A threshold of zero means "from genesis", and that is a legitimate configuration on a
    // testnet. Treated as "unset", a correctly configured testnet would run disarmed in silence.
    System.setProperty(FalconSealSupport.PROPOSAL_ATTACH_PROPERTY, "0");
    assertThat(FalconSealSupport.proposalAttachBlock()).isZero();
  }

  @Test
  void aMISTYPEDValueRefusesLoudly() {
    for (final String bad : new String[] {"nu-e-numar", "16_500_000", "1e6", "-1", "  "}) {
      System.setProperty(FalconSealSupport.PROPOSAL_ATTACH_PROPERTY, bad);
      if (bad.isBlank()) {
        // whitespace is "unset", not a mistyped value: an empty field in a configuration file
        // must not stop a node
        assertThat(FalconSealSupport.proposalAttachBlock()).isEqualTo(Long.MAX_VALUE);
        continue;
      }
      assertThatThrownBy(FalconSealSupport::proposalAttachBlock)
          .as("the value '%s'", bad)
          .isInstanceOf(FalconSealSupport.ActivationConfigException.class)
          .hasMessageContaining("AERE-PQC-PROPOSAL-CONF-01");
    }
  }

  @Test
  void withNoKeyNothingIsSignedEvenWithTheGateOpen() {
    // The gate is open from genesis and still nothing comes out: the node has no Falcon key. That
    // is precisely the condition that makes the binary safe to roll onto the fleet before any
    // decision is taken.
    System.setProperty(FalconSealSupport.PROPOSAL_ATTACH_PROPERTY, "0");
    assertThat(FalconSealSupport.instance().signProposal(1L, Bytes32.ZERO)).isEmpty();
  }

  @Test
  void thePROPOSALGateIsNotThePREPAREOrCOMMITGate() {
    // Three layers, three switches. If any two shared one, the day one is turned on would become a
    // flag day for the other - and commit emission is already on since block 13,889,296 on 2800.
    assertThat(FalconSealSupport.PROPOSAL_ATTACH_PROPERTY).isNotEqualTo("aere.falcon.attachBlock");
    assertThat(FalconSealSupport.PROPOSAL_ATTACH_PROPERTY)
        .isNotEqualTo(FalconSealSupport.PREPARE_ATTACH_PROPERTY);
    System.setProperty(FalconSealSupport.PROPOSAL_ATTACH_PROPERTY, "16500000");
    assertThat(FalconSealSupport.proposalAttachBlock()).isEqualTo(16_500_000L);
    // the commit and PREPARE properties stay untouched by the PROPOSAL one
    assertThat(System.getProperty("aere.falcon.attachBlock")).isNull();
    assertThat(System.getProperty(FalconSealSupport.PREPARE_ATTACH_PROPERTY)).isNull();
  }
}
