/*
 * Copyright contributors to Besu / Aere Network.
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

/**
 * Raised by the block producer when this node cannot back the block it is about to propose with a
 * certificate that reaches the staged threshold K.
 *
 * <p>THIS IS A DECISION, NOT A FAULT. The alternative, proposing anyway, means emitting a header
 * this node has ALREADY COMPUTED to be invalid under its own rules. In QBFT both choices cost the
 * same thing, one round timeout, because there is no way for a proposer to yield its turn early:
 * a proposal everyone rejects and a proposal nobody sends both end at the round timer. So proposing
 * anyway buys no liveness at all and only puts a header that cannot be imported into gossip. The
 * refusal is the strictly better of two equal-cost options.
 *
 * <p>WHEN IT CAN HAPPEN. Only above the activation height, and only once the operator has raised K
 * past zero: the first stage is required to be K=0, so activation itself can never refuse. In
 * steady state the usual cause is a node that restarted and has not yet taken part in a commit, at
 * most one proposer turn. The other cause, f validators withholding Falcon seals, is a measured
 * exposure of its own and is the reason the validator set must grow to N&gt;=9 before K is raised to
 * quorum, because at N=7, f=2 the margin is exactly zero.
 *
 * <p>Callers on the consensus path must catch this and simply not propose. It carries the numbers a
 * human needs to see why, so the refusal is never silent.
 */
public class PqAnchorNotReadyException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  /**
   * Find a refusal anywhere in a throwable's cause chain.
   *
   * <p>MEASURED REASON THIS EXISTS, 2026-08-02. {@code AbstractBlockCreator.createBlock} wraps
   * EVERY exception thrown by the extra-data calculator into {@code IllegalStateException("Block
   * creation failed unexpectedly. Will restart on next block added to chain.")} at
   * AbstractBlockCreator.java:366 of commit d2032017, and the producer is called from inside that
   * same try block, at AbstractBlockCreator.java:333. A plain {@code catch
   * (PqAnchorNotReadyException)} on the consensus path is therefore DEAD CODE. Measured on an
   * isolated N=4 network with an unreachable threshold (K=4 from height 30, chain halted at 29):
   * the refusal WARN was logged 0 times on 4 of 4 nodes, while "Block creation failed unexpectedly"
   * and "State machine threw exception while processing event" were each logged once per node, and
   * the escape aborted {@code handleRoundChangePayload} rather than skipping one proposal.
   *
   * <p>Callers must rethrow when this returns null: a refusal is the ONLY exception the consensus
   * path is allowed to swallow, and a broad catch that ate the rest would hide real faults.
   *
   * @param thrown the exception caught on the consensus path
   * @return the refusal carried by that exception, or null when it is not a refusal
   */
  public static PqAnchorNotReadyException findIn(final Throwable thrown) {
    Throwable cursor = thrown;
    // Bounded so a self-referential or cyclic cause chain cannot spin the consensus thread.
    for (int hop = 0; cursor != null && hop < 16; hop++) {
      if (cursor instanceof PqAnchorNotReadyException) {
        return (PqAnchorNotReadyException) cursor;
      }
      final Throwable next = cursor.getCause();
      if (next == cursor) {
        return null;
      }
      cursor = next;
    }
    return null;
  }

  private final long parentNumber;
  private final int seals;
  private final int required;

  /**
   * Instantiates the refusal.
   *
   * @param parentNumber the number of the parent block the certificate would attest
   * @param seals how many valid, eligible seals this node holds for that parent
   * @param required the staged threshold K for the block being produced
   * @param detail a human readable explanation of where the seals came from and what was rejected
   */
  public PqAnchorNotReadyException(
      final long parentNumber, final int seals, final int required, final String detail) {
    super(
        "AERE-PQ-ANCHOR-NOT-READY: refusing to propose on top of block "
            + parentNumber
            + " because this node holds "
            + seals
            + " valid eligible Falcon seal(s) for it and the staged threshold is "
            + required
            + ". "
            + detail);
    this.parentNumber = parentNumber;
    this.seals = seals;
    this.required = required;
  }

  /**
   * The parent the certificate would have attested.
   *
   * @return the parent block number
   */
  public long parentNumber() {
    return parentNumber;
  }

  /**
   * How many valid eligible seals were available.
   *
   * @return the seal count
   */
  public int seals() {
    return seals;
  }

  /**
   * The staged threshold that was not reached.
   *
   * @return the threshold K
   */
  public int required() {
    return required;
  }
}
