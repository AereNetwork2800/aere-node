/*
 * AERE crypto-agility, step 2: the versioned anchor certificate.
 *
 * WHY A NEW FORMAT. The legacy certificate (PqAnchor.writeCertificate, live on chain 2800) is an
 * RLP list of [index, signature] pairs: it cannot say WHICH mathematics signed, so it can never
 * carry the founder-approved hybrid (Falcon + SLH-DSA in one certificate, decision of
 * 2026-08-07). V2 tags every seal with the one-byte scheme id from SealSchemes.
 *
 * HOW THE TWO FORMATS CANNOT BE CONFUSED, by construction and proven in tests:
 *   legacy: RLP [ [idx, sig], ... ]            - first element is a LIST
 *   v2:     RLP [ 0x02, [ [scheme, idx, sig], ... ] ] - first element is a SCALAR byte
 * A legacy reader entering v2 bytes finds a scalar where it demands a list and fails loudly; this
 * decoder REFUSES bytes whose first element is a list (that is legacy, not a malformed v2). The
 * digest uses a NEW domain string, so a v2 digest can never collide with a v1 digest over related
 * content: domain separation, same discipline as ANCHOR_DOMAIN v1.
 *
 * CANONICAL ORDER. Seals are strictly increasing by (validatorIndex, schemeWireId). One validator
 * may seal with BOTH schemes (that is the hybrid), but the same (validator, scheme) pair can
 * appear only once, and any deviation from the canonical order is a decode REFUSAL, not a repair:
 * a certificate with two encodings would have two digests, and a digest that depends on encoder
 * mood is not a commitment.
 */
package org.hyperledger.besu.consensus.common.bft;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.hyperledger.besu.crypto.Hash;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

/** Encoder/decoder and digest for the v2 (scheme-tagged) anchor certificate. */
public final class PqAnchorV2 {

  /** The version scalar that opens every v2 certificate. */
  public static final int VERSION = 2;

  /** Domain for the v2 anchor digest. NEW string: v1 and v2 digests can never collide. */
  public static final String ANCHOR_DOMAIN_V2 = "AERE-PQ-ANCHOR-2";

  /** The domain bytes written into every v2 digest preimage. */
  public static final Bytes ANCHOR_DOMAIN_V2_BYTES =
      Bytes.wrap(ANCHOR_DOMAIN_V2.getBytes(StandardCharsets.UTF_8));

  /** Canonical order: strictly increasing (validatorIndex, schemeWireId). */
  public static final Comparator<SchemeSeal> CANONICAL =
      Comparator.comparingInt(SchemeSeal::getValidatorIndex)
          .thenComparingInt(s -> s.getSchemeWireId() & 0xff);

  /** Hard cap mirroring the legacy store's defence: a certificate is small and bounded. */
  public static final int MAX_SEALS = 64;

  private PqAnchorV2() {}

  /** Encode a v2 certificate. The input must already be in canonical order with no duplicate
   * (validator, scheme) pair and only known schemes; anything else throws: an encoder that
   * silently reorders would let two byte-strings claim the same certificate. */
  public static Bytes encode(final List<SchemeSeal> seals) {
    requireCanonical(seals);
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeIntScalar(VERSION);
    out.writeList(
        seals,
        (seal, rlp) -> {
          rlp.startList();
          rlp.writeIntScalar(seal.getSchemeWireId() & 0xff);
          rlp.writeIntScalar(seal.getValidatorIndex());
          rlp.writeBytes(seal.getSignature());
          rlp.endList();
        });
    out.endList();
    return out.encoded();
  }

  /** Decode a v2 certificate. Throws IllegalArgumentException on ANYTHING that is not a
   * well-formed, canonical, known-scheme v2 certificate - including legacy bytes, which are
   * named as such in the message so the caller can tell "old format" from "garbage". */
  public static List<SchemeSeal> decode(final Bytes encoded) {
    if (encoded == null || encoded.isEmpty()) {
      throw new IllegalArgumentException("AERE PQ V2: empty certificate bytes");
    }
    final RLPInput in = new BytesValueRLPInput(encoded, false);
    in.enterList();
    if (in.nextIsList()) {
      throw new IllegalArgumentException(
          "AERE PQ V2: first element is a list - this is a LEGACY (v1) certificate, not v2");
    }
    final int version = in.readIntScalar();
    if (version != VERSION) {
      throw new IllegalArgumentException(
          "AERE PQ V2: unknown certificate version " + version + " (this build understands 2)");
    }
    final List<SchemeSeal> seals = new ArrayList<>();
    in.enterList();
    while (!in.isEndOfCurrentList()) {
      if (seals.size() >= MAX_SEALS) {
        throw new IllegalArgumentException(
            "AERE PQ V2: certificate exceeds " + MAX_SEALS + " seals");
      }
      in.enterList();
      final int scheme = in.readIntScalar();
      final int index = in.readIntScalar();
      final Bytes signature = in.readBytes();
      in.leaveList();
      if (scheme < 0 || scheme > 0xff) {
        throw new IllegalArgumentException("AERE PQ V2: scheme tag out of byte range: " + scheme);
      }
      seals.add(new SchemeSeal((byte) scheme, index, signature));
    }
    in.leaveList();
    in.leaveList();
    requireCanonical(seals);
    return seals;
  }

  /** The v2 anchor digest: same shape as v1 (chainId, parent number, parent hash, certificate)
   * under the NEW domain, over the CANONICAL encoding. */
  public static Bytes32 anchorDigestV2(
      final long chainId,
      final long parentNumber,
      final Bytes parentHash,
      final List<SchemeSeal> seals) {
    if (parentNumber < 0) {
      throw new IllegalArgumentException("AERE PQ V2: parentNumber must not be negative");
    }
    if (parentHash == null || parentHash.size() != 32) {
      throw new IllegalArgumentException("AERE PQ V2: parentHash must be 32 bytes");
    }
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(ANCHOR_DOMAIN_V2_BYTES);
    out.writeLongScalar(chainId);
    out.writeLongScalar(parentNumber);
    out.writeBytes(parentHash);
    out.writeBytes(encode(seals));
    out.endList();
    return Hash.keccak256(out.encoded());
  }

  /** How many DISTINCT validators sealed with the given scheme. The hybrid threshold question
   * ("K of N under scheme X") is asked per scheme, and a validator counts once per scheme no
   * matter what canonicality allowed. */
  public static int distinctValidatorsWith(final Collection<SchemeSeal> seals, final byte wireId) {
    return (int)
        seals.stream()
            .filter(s -> s.getSchemeWireId() == wireId)
            .mapToInt(SchemeSeal::getValidatorIndex)
            .distinct()
            .count();
  }

  private static void requireCanonical(final List<SchemeSeal> seals) {
    if (seals == null) {
      throw new IllegalArgumentException("AERE PQ V2: null seal list");
    }
    SchemeSeal prev = null;
    for (final SchemeSeal s : seals) {
      if (s.getValidatorIndex() < 0) {
        throw new IllegalArgumentException(
            "AERE PQ V2: negative validator index " + s.getValidatorIndex());
      }
      if (SealSchemes.byWireId(s.getSchemeWireId()).isEmpty()) {
        throw new IllegalArgumentException(
            "AERE PQ V2: unknown scheme tag 0x"
                + Integer.toHexString(s.getSchemeWireId() & 0xff)
                + " - refusing the whole certificate, an unknown scheme must be loud");
      }
      if (prev != null && CANONICAL.compare(prev, s) >= 0) {
        throw new IllegalArgumentException(
            "AERE PQ V2: seals not in strictly increasing (validator, scheme) order: "
                + prev
                + " then "
                + s);
      }
      prev = s;
    }
  }
}
