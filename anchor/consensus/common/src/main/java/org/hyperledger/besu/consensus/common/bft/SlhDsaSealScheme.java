/* AERE crypto-agility: SLH-DSA-128s (NIST FIPS 205, the standardised SPHINCS+) behind the
 * SealScheme seam. This is the second half of the founder-approved hybrid direction of
 * 2026-08-07 (option 3): hash-based security alongside lattice-based Falcon, so that a break in
 * either mathematics leaves the other standing. The scheme name matches the precompile the chain
 * already runs at 0x0AE4 since block 9,189,161, so the public naming stays consistent.
 *
 * NOTE ON KEYS: introducing this scheme creates NO keys anywhere. Real hybrid validator keys
 * require a separate founder-approved ceremony (standing rule, 2026-08-07); test networks
 * generate throwaway pairs per run via {@link #generate}. */
package org.hyperledger.besu.consensus.common.bft;

import java.security.SecureRandom;
import java.util.Optional;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSAKeyGenerationParameters;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSAKeyPairGenerator;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSAParameters;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSAPrivateKeyParameters;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSAPublicKeyParameters;
import org.hyperledger.besu.consensus.common.bft.slhdsa.SLHDSASigner;

/** SLH-DSA-128s (small, SHA2 family) as a pluggable seal scheme. */
/*
 * D-337 (2026-09-04): the SLH-DSA classes come from the in-tree copy of Bouncy Castle's engine
 * (package ..bft.slhdsa) whose SHA-2 runs on the JDK's SHA-NI intrinsics. Bouncy Castle's pure-Java
 * digest made one sha2_128s signature cost 1.4-2.7 s on the validators' CPUs, on the QBFT thread, at
 * every anchor parent, and the chain slowed from 0.56 to 0.76 s per block. Measured on the same CPUs
 * the in-tree engine signs in 0.3-0.7 s; same keys, same bytes (SlhDsaFastEngineTest pins that
 * against the original).
 */
public final class SlhDsaSealScheme implements SealScheme {

  /** Registry form: the encoded SLH-DSA-128s public key (PK.seed || PK.root), 32 bytes. */
  public static final int PUBLIC_KEY_LENGTH = 32;

  private static final SLHDSAParameters PARAMS = SLHDSAParameters.sha2_128s;

  private record Pub(SLHDSAPublicKeyParameters params) implements PublicHandle {}

  private record Priv(SLHDSAPrivateKeyParameters params) implements PrivateHandle {}

  // D-325 (2026-09-03): the id the SECOND client and the public verifier use, "slh-dsa-sha2-128s";
  // the shorter "slh-dsa-128s" stays accepted as an alias in SealSchemes.byId so no schedule breaks.
  @Override
  public String id() {
    return "slh-dsa-sha2-128s";
  }

  /** The alias this build accepted before D-325. */
  public static final String LEGACY_ID = "slh-dsa-128s";

  @Override
  public byte wireId() {
    return 0x02;
  }

  @Override
  public int publicKeyLength() {
    return PUBLIC_KEY_LENGTH;
  }

  @Override
  public Optional<PublicHandle> parsePublicKey(final byte[] registryForm) {
    if (registryForm == null || registryForm.length != PUBLIC_KEY_LENGTH) {
      return Optional.empty();
    }
    try {
      return Optional.of(new Pub(new SLHDSAPublicKeyParameters(PARAMS, registryForm)));
    } catch (final RuntimeException e) {
      return Optional.empty();
    }
  }

  @Override
  public Optional<byte[]> sign(final PrivateHandle key, final byte[] message) {
    if (!(key instanceof Priv p) || message == null) {
      return Optional.empty();
    }
    try {
      final SLHDSASigner signer = new SLHDSASigner();
      signer.init(true, p.params());
      return Optional.of(signer.generateSignature(message));
    } catch (final RuntimeException e) {
      return Optional.empty();
    }
  }

  @Override
  public boolean verify(final PublicHandle key, final byte[] message, final byte[] signature) {
    if (!(key instanceof Pub p) || message == null || signature == null) {
      return false;
    }
    try {
      final SLHDSASigner verifier = new SLHDSASigner();
      verifier.init(false, p.params());
      return verifier.verifySignature(message, signature);
    } catch (final RuntimeException e) {
      return false;
    }
  }

  @Override
  public Optional<byte[]> serializePrivateKey(final PrivateHandle key) {
    if (!(key instanceof Priv p)) {
      return Optional.empty();
    }
    try {
      return Optional.ofNullable(p.params().getEncoded());
    } catch (final RuntimeException e) {
      return Optional.empty();
    }
  }

  @Override
  public Optional<PrivateHandle> parsePrivateKey(final byte[] raw) {
    if (raw == null || raw.length == 0) {
      return Optional.empty();
    }
    try {
      return Optional.of(new Priv(new SLHDSAPrivateKeyParameters(PARAMS, raw)));
    } catch (final RuntimeException e) {
      return Optional.empty();
    }
  }

  @Override
  public GeneratedPair generate(final SecureRandom random) {
    final SLHDSAKeyPairGenerator gen = new SLHDSAKeyPairGenerator();
    gen.init(new SLHDSAKeyGenerationParameters(random, PARAMS));
    final AsymmetricCipherKeyPair pair = gen.generateKeyPair();
    final SLHDSAPublicKeyParameters pub = (SLHDSAPublicKeyParameters) pair.getPublic();
    final SLHDSAPrivateKeyParameters priv = (SLHDSAPrivateKeyParameters) pair.getPrivate();
    return new GeneratedPair(new Pub(pub), new Priv(priv), pub.getEncoded());
  }
}
