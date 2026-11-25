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
 * found, as section 4(c) requires. The change itself is in patches/0013-aere-pq-fleet-2m-upstream-fixes.patch.
 */
package org.hyperledger.besu.consensus.qbft.core.types;

/** Responsible for rebroadcasting QBFT messages to known validators */
public interface QbftGossiper {

  /**
   * Send a QBFT message to other QBFT validators
   *
   * @param message the QBFT message to send
   * @param isReplay true if this message is being replayed from the future message buffer
   */
  void send(final QbftMessage message, final boolean isReplay);

  /**
   * AERE stage E (b), E07 (2026-11-08; AIP-22 10.5): from H_e the controller hands the author it verified, so the gossiper
   * decodes nothing again. By default the path of today.
   *
   * @param message The raw message to be gossiped
   * @param isReplay Whether this message is being replayed from the future message buffer
   * @param author the author the controller verified
   */
  default void send(
      final QbftMessage message, final boolean isReplay, final org.hyperledger.besu.datatypes.Address author) {
    send(message, isReplay);
  }
}
