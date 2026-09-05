/* AERE crypto-agility: the scheme registry. The protocol asks here by name or wire tag and gets
 * an algorithm; swapping the mathematics becomes configuration plus keys, never call-site edits.
 * Wire tags are the certificate-v2 vocabulary: 0x00 stays reserved for the unversioned legacy
 * Falcon certificate already live on chain 2800, so old certificates can never be confused with
 * tagged ones. */
package org.hyperledger.besu.consensus.common.bft;

import java.util.List;
import java.util.Optional;

/** Static registry of the seal schemes this build understands. */
public final class SealSchemes {

  /** Falcon-512 (lattice), the scheme live on chain 2800 today. */
  public static final SealScheme FALCON_512 = new FalconSealScheme();

  /** SLH-DSA-128s (hash-based, FIPS 205), the founder-approved hybrid counterpart. */
  public static final SealScheme SLH_DSA_128S = new SlhDsaSealScheme();

  private static final List<SealScheme> ALL = List.of(FALCON_512, SLH_DSA_128S);

  private SealSchemes() {}

  /** All schemes this build understands, in wire-tag order. */
  public static List<SealScheme> all() {
    return ALL;
  }

  /** Look up by stable id, e.g. {@code "falcon-512"}. Empty for unknown ids: an unknown scheme
   * must be a loud configuration error at the caller, never a silent default. */
  public static Optional<SealScheme> byId(final String id) {
    if (id == null) {
      return Optional.empty();
    }
    // D-325: the SLH-DSA scheme is named "slh-dsa-sha2-128s" on both clients now; the old short id
    // is still understood so an existing schedule string keeps meaning the same mathematics.
    final String wanted = SlhDsaSealScheme.LEGACY_ID.equals(id) ? SLH_DSA_128S.id() : id;
    for (final SealScheme s : ALL) {
      if (s.id().equals(wanted)) {
        return Optional.of(s);
      }
    }
    return Optional.empty();
  }

  /** Look up by certificate-v2 wire tag. Empty for 0x00 (legacy, not a tagged scheme) and for
   * anything unknown. */
  public static Optional<SealScheme> byWireId(final byte wireId) {
    for (final SealScheme s : ALL) {
      if (s.wireId() == wireId) {
        return Optional.of(s);
      }
    }
    return Optional.empty();
  }
}
