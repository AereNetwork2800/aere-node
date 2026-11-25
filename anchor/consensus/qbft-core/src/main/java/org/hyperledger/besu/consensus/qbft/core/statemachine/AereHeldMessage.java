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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;

/**
 * AERE stage E (b), package E11 (written 2026-11-11; AIP-22 draft 33, 10.8 step 3, "A held message is not verified twice"): a
 * message held by the future buffer or by the rule-D raw store, as it was decoded at arrival: the raw frame (what is relayed), the
 * decoded message with its VERIFIED outer author (nested seals not verified yet), and the generation of the verifier under which
 * its outer seals verified ({@code AerePqFinality.verifierGeneration}). At replay only the cheap steps are redone; a held message
 * of another generation is judged again from its bytes. Below H_e, and for a store that keeps no decoded form, {@code decoded} is
 * null and the replay decodes the frame as today.
 *
 * @param raw the frame as received
 * @param decoded the message decoded at arrival with its verified author, or null
 * @param generation the verifier generation its outer seals verified under (meaningless when {@code decoded} is null)
 */
public record AereHeldMessage(QbftMessage raw, BftMessage<?> decoded, long generation) {

  /**
   * A frame held without its decoded form (replayed as today).
   *
   * @param raw the frame
   * @return the held message
   */
  public static AereHeldMessage rawOnly(final QbftMessage raw) {
    return new AereHeldMessage(raw, null, Long.MIN_VALUE);
  }
}
