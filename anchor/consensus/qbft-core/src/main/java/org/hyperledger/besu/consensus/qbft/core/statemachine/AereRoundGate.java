/*
 * Copyright contributors to the Aere Network.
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

import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.ethereum.rlp.RLP;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

/**
 * AERE stage E (b), package E04 (2026-11-04; AIP-22 10.6 entries 10 and 15): what the controller reads from a frame BEFORE it
 * decodes it, that is before any signature is recovered, and the round rule it applies there.
 *
 * <p>Entry 15: upstream {@code QbftBlockHeightManager.actionOrBufferMessage} puts every Prepare or Commit of a round above the
 * current one into {@code futureRoundStateBuffer.computeIfAbsent(round)}, one RoundState per round, rounds up to 2^31 - 1, no total,
 * cleared only at the next height, and the message is relayed first. So a Proposal, Prepare or Commit of a round outside [0, {@link
 * #MAX_ROUND}] is dropped here, with a named reason, and not relayed. No honest message is lost: a RoundChange round is capped at
 * 1000 (D-434, {@code MAX_ALLOWED_ROUND}), a Proposal of a future round needs a certificate of at most 1000, and a commit bound to a
 * round above 1024 has no M_r. A RoundChange is NOT judged here (D-434 judges it at validation, with its own reason). The rule is a
 * local policy with NO activation height: it acts from the delivery of the binary, at every height, since no honest message can
 * carry such a round at any height.
 *
 * <p>Entry 10 and 10.11 (11) (b): the height in the frame, read here without a signature, lets the controller drop a message of a
 * past height that no consumer wants BEFORE the decoding and the ECDSA recovery (today's order decodes first). A frame this class
 * cannot read is left to the decoder, which refuses it as today.
 */
public final class AereRoundGate {

  /** The largest round a Proposal, Prepare or Commit may carry (AIP-22 10.6 entry 15). */
  public static final int MAX_ROUND = 1024;

  /** The code, height and round of a frame, read without decoding it. */
  public static final class View {
    /** The message code (QbftV1). */
    public final int code;

    /** The height in the payload. */
    public final long height;

    /** The round in the payload. */
    public final int round;

    View(final int code, final long height, final int round) {
      this.code = code;
      this.height = height;
      this.round = round;
    }
  }

  private AereRoundGate() {}

  /**
   * Reads the code, height and round of a frame without recovering any signature.
   *
   * @param message the raw message
   * @return the view, or null when the frame cannot be read this way (the decoder then judges it)
   */
  public static View peek(final QbftMessage message) {
    try {
      final int code = message.getData().getCode();
      final RLPInput in = RLP.input(message.getData().getData());
      in.enterList();
      if (code == QbftV1.PROPOSAL || code == QbftV1.ROUND_CHANGE) {
        // [SignedData[payload, signature], ...]: the signed data is the first element of the outer list
        in.enterList();
      } else if (code != QbftV1.PREPARE && code != QbftV1.COMMIT) {
        return null;
      }
      // the payload, first element of the signed data
      in.enterList();
      final long height;
      final int round;
      if (in.nextIsList()) {
        in.enterList();
        height = in.readLongScalar();
        round = in.readIntScalar();
      } else {
        height = in.readLongScalar();
        round = in.readIntScalar();
      }
      return new View(code, height, round);
    } catch (final RuntimeException e) {
      return null;
    }
  }

  /**
   * Whether the round of a frame is outside what entry 15 admits for its type.
   *
   * @param view the frame's view
   * @return true for a Proposal, Prepare or Commit of a round outside [0, {@link #MAX_ROUND}]
   */
  public static boolean roundOutOfRange(final View view) {
    if (view.code != QbftV1.PROPOSAL && view.code != QbftV1.PREPARE && view.code != QbftV1.COMMIT) {
      return false;
    }
    return view.round < 0 || view.round > MAX_ROUND;
  }

  /**
   * The name of a type, for the refusal line.
   *
   * @param code the message code
   * @return the name
   */
  public static String typeName(final int code) {
    return switch (code) {
      case QbftV1.PROPOSAL -> "Proposal";
      case QbftV1.PREPARE -> "Prepare";
      case QbftV1.COMMIT -> "Commit";
      case QbftV1.ROUND_CHANGE -> "RoundChange";
      default -> "code " + code;
    };
  }
}
