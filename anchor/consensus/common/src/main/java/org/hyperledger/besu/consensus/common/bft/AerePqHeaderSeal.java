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
package org.hyperledger.besu.consensus.common.bft;

/**
 * AERE AIP-22 stage 5 (plan 9.7): from H_hdr ({@code aere.pq.headerBlock}) a header carries no ECDSA
 * committed seal; its seventh extraData element is the proposer's Falcon-512 seal, the PROPOSAL layer's
 * seal over the proposal digest, and a header is admitted between anchors iff that seal verifies for
 * its {@code coinbase} (an id) at its height. Finality stays with the anchors (stage 4). H_hdr must be
 * at or above H_fin, because the seal it relies on is only an AUTHOR from H_fin (AERE-PQC-HDR-01).
 * Unset: never, which is every chain today.
 */
public final class AerePqHeaderSeal {

  /** The system property naming H_hdr. */
  public static final String PROPERTY = "aere.pq.headerBlock";

  private static volatile long headerBlock = AerePqIdentity.NEVER;

  private AerePqHeaderSeal() {}

  /**
   * Arms H_hdr.
   *
   * @param hHdr H_hdr, or {@link AerePqIdentity#NEVER}
   */
  public static void install(final long hHdr) {
    if (hHdr != AerePqIdentity.NEVER) {
      final long hFin = AerePqFinality.finalityBlock();
      if (hFin == AerePqIdentity.NEVER || hHdr < hFin) {
        throw new IllegalStateException(
            "AERE-PQC-HDR-01: "
                + PROPERTY
                + "="
                + hHdr
                + " needs H_fin (aere.pq.finalityBlock) armed at or below it (H_fin "
                + (hFin == AerePqIdentity.NEVER ? "unset" : Long.toString(hFin))
                + "): the proposer's seal in the header is an author only from H_fin");
      }
    }
    headerBlock = hHdr;
  }

  /** Disarms (tests). */
  public static void uninstall() {
    headerBlock = AerePqIdentity.NEVER;
  }

  /**
   * H_hdr as armed.
   *
   * @return H_hdr, or {@link AerePqIdentity#NEVER}
   */
  public static long headerBlock() {
    return headerBlock;
  }

  /** Arms from {@link #PROPERTY}; unset means never. Call after H_fin is installed. */
  public static void installFromSystemProperties() {
    final String v = System.getProperty(PROPERTY);
    if (v == null || v.isBlank()) {
      uninstall();
      return;
    }
    final long h;
    try {
      h = Long.parseLong(v.trim());
    } catch (final NumberFormatException e) {
      throw new IllegalStateException("AERE-PQC-HDR-01: " + PROPERTY + "='" + v + "' is not a height", e);
    }
    install(h);
  }

  /**
   * Whether a header at this height carries the proposer's seal instead of ECDSA committed seals.
   *
   * @param height the header's height
   * @return true from H_hdr
   */
  public static boolean active(final long height) {
    return height >= headerBlock;
  }
}
