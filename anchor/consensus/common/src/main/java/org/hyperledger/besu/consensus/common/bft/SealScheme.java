/*
 * AERE crypto-agility layer, step 1 (2026-08-24, TOP-3 list item 9).
 *
 * WHY THIS EXISTS. Until today the anchor certificate code talked to exactly one algorithm,
 * Falcon-512, by name: FalconSeal, FalconSealSupport, FalconPublicKeyParameters. "Safe when the
 * math changes" was a slogan the code could not honour, because changing the math meant editing
 * every call site. This interface is the seam that makes the slogan checkable: the protocol talks
 * to a SealScheme; which lattice (or hash) sits behind it is configuration.
 *
 * WHAT IT DELIBERATELY IS NOT. It does not touch FalconSealSupport yet (that rewiring is step 2,
 * and that file is an overwrite-class file under the D-152 patch discipline). It does not load
 * private keys from disk (production loading stays per-scheme, exactly as today). It does not
 * invent a private-key wire encoding: private keys live only as in-memory handles, so no new
 * secret format exists to leak or to get wrong.
 */
package org.hyperledger.besu.consensus.common.bft;

import java.security.SecureRandom;
import java.util.Optional;

/** A pluggable post-quantum signature scheme for validator seals. Implementations never throw
 * from {@link #verify}: a malformed key or signature is simply an invalid seal. */
public interface SealScheme {

  /** Stable human-readable identifier, e.g. {@code "falcon-512"}. Matches the naming the chain
   * already uses publicly (precompile docs, /v1/pq/verify schemes). */
  String id();

  /** One-byte wire tag reserved for the versioned certificate format (v2) in which each seal
   * names its scheme. 0x00 is reserved for "unversioned legacy Falcon". */
  byte wireId();

  /** Parse the registry form of a public key (the exact bytes a signer registry stores).
   * Empty when the bytes cannot be a key of this scheme. */
  Optional<PublicHandle> parsePublicKey(byte[] registryForm);

  /** The registry-form length in bytes, so registries can sanity-check entries per scheme. */
  int publicKeyLength();

  /** Sign a message. Empty on any failure; never throws. */
  Optional<byte[]> sign(PrivateHandle key, byte[] message);

  /** Verify. False on any failure, including a handle from another scheme; never throws. */
  boolean verify(PublicHandle key, byte[] message, byte[] signature);

  /** Convenience: parse-then-verify straight from registry bytes. False on any failure. */
  default boolean verifyRaw(final byte[] registryForm, final byte[] message, final byte[] signature) {
    try {
      return parsePublicKey(registryForm).map(k -> verify(k, message, signature)).orElse(false);
    } catch (final RuntimeException e) {
      return false;
    }
  }

  /** Generate a fresh key pair. Used by test networks only: real validator keys are born in the
   * vault ceremony, never inside a node. */
  GeneratedPair generate(SecureRandom random);

  /**
   * The scheme's OWN canonical private-key encoding, when it has one. Empty by default.
   *
   * <p>DATED NOTE 2026-08-25, refining the sentence at the top of this file. The layer
   * still does NOT invent a private-key format: the methods below expose exactly the
   * encoding the scheme's library already has, and only schemes that truly have one
   * implement them. Measured today on the shipped jar: SLH-DSA-128s has {@code getEncoded()}
   * with an exact round-trip, so it implements them; Falcon-512 keeps its key in components
   * and its PRODUCTION loading stays untouched in FalconSealSupport, so it does NOT implement
   * them and returns empty. Why it was needed: the hybrid producer must be able to receive
   * the second scheme's key without every call site knowing which scheme it is.
   *
   * @param key the private handle
   * @return the encoding, or empty when this scheme has no canonical one
   */
  default Optional<byte[]> serializePrivateKey(final PrivateHandle key) {
    return Optional.empty();
  }

  /**
   * Rebuild a private handle from {@link #serializePrivateKey}. Empty on anything unusable.
   *
   * @param raw the encoding
   * @return the handle, or empty
   */
  default Optional<PrivateHandle> parsePrivateKey(final byte[] raw) {
    return Optional.empty();
  }

  /** Opaque scheme-specific public key. */
  interface PublicHandle {}

  /** Opaque scheme-specific private key. Never serialised by this layer. */
  interface PrivateHandle {}

  /** A freshly generated pair plus the registry form of its public key. */
  record GeneratedPair(PublicHandle publicKey, PrivateHandle privateKey, byte[] publicRegistryForm) {}
}
