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
 * found, as section 4(c) requires. The change itself is in patches/0014-aere-pq-fleet-2o-upstream-fixes.patch.
 */
package org.hyperledger.besu.consensus.qbft.adaptor;

import org.hyperledger.besu.consensus.qbft.core.statemachine.AerePeerBound;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.Message;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;

/** Adaptor class to convert {@link Message} to {@link QbftMessage}. */
public class QbftMessageAdaptor implements QbftMessage, AerePeerBound.Framed {

  private final Message message;
  private final MessageData messageData;

  /**
   * Create a new instance of the adaptor.
   *
   * @param message The {@link Message} to adapt.
   */
  public QbftMessageAdaptor(final Message message) {
    this.message = message;
    this.messageData = message.getData();
  }

  @Override
  public MessageData getData() {
    return messageData;
  }

  /**
   * Gets besu message.
   *
   * @return the besu message
   */
  public Message getBesuMessage() {
    return message;
  }

  /**
   * AERE stage E (b), E13 (2026-11-22; AIP-22 10.8 "A per-peer rate bound"): the connection this frame came on. Its identity
   * is the peer of the controller's per-peer bound: a reconnection, with the same node key or a new one, is another peer.
   *
   * @return the connection
   */
  @Override
  public Object aereConnection() {
    return message.getConnection();
  }

  @Override
  public String toString() {
    return "QbftMessage{" + "message=" + message + ", messageData=" + messageData + '}';
  }
}
