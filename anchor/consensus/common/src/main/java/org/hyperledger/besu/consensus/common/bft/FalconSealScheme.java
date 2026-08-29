/* AERE crypto-agility: Falcon-512 behind the SealScheme seam. The registry form is the raw
 * Falcon h vector, 896 bytes, exactly what the signer registry stores today (measured on the
 * proof-network registry files, registru-PROBA-v2-*.properties: 896 per entry). The 897-byte
 * form pk(897) = 0x09 || h belongs to the 0x0AE1 PRECOMPILE input format, one header byte above
 * this layer; confusing the two costs a red test, which is exactly how this comment was earned. */
package org.hyperledger.besu.consensus.common.bft;

import java.security.SecureRandom;
import java.util.Optional;

import org.bouncycastle.pqc.crypto.falcon.FalconKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator;
import org.bouncycastle.pqc.crypto.falcon.FalconParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPublicKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconSigner;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;

/** Falcon-512 as a pluggable seal scheme. */
public final class FalconSealScheme implements SealScheme {

  /** Registry form: the raw public h vector for Falcon-512 (no precompile header byte). */
  public static final int PUBLIC_KEY_LENGTH = 896;

  private record Pub(FalconPublicKeyParameters params) implements PublicHandle {}

  private record Priv(FalconPrivateKeyParameters params) implements PrivateHandle {}

  @Override
  public String id() {
    return "falcon-512";
  }

  @Override
  public byte wireId() {
    return 0x01;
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
      return Optional.of(new Pub(new FalconPublicKeyParameters(FalconParameters.falcon_512, registryForm)));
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
      final FalconSigner signer = new FalconSigner();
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
      final FalconSigner verifier = new FalconSigner();
      verifier.init(false, p.params());
      return verifier.verifySignature(message, signature);
    } catch (final RuntimeException e) {
      return false;
    }
  }

  /** Transition bridge for the live signing path: FalconSealSupport loads the node's private
   * key as BC {@link FalconPrivateKeyParameters} long before this layer existed. Routing its
   * signing through the scheme without re-plumbing key loading needs this one adapter. The BC
   * type appears ONLY here, in the class whose whole job is to speak Falcon. */
  public Optional<byte[]> signWithParams(final FalconPrivateKeyParameters key, final byte[] message) {
    if (key == null || message == null) {
      return Optional.empty();
    }
    return sign(new Priv(key), message);
  }

  @Override
  public GeneratedPair generate(final SecureRandom random) {
    final FalconKeyPairGenerator gen = new FalconKeyPairGenerator();
    gen.init(new FalconKeyGenerationParameters(random, FalconParameters.falcon_512));
    final AsymmetricCipherKeyPair pair = gen.generateKeyPair();
    final FalconPublicKeyParameters pub = (FalconPublicKeyParameters) pair.getPublic();
    final FalconPrivateKeyParameters priv = (FalconPrivateKeyParameters) pair.getPrivate();
    return new GeneratedPair(new Pub(pub), new Priv(priv), pub.getH());
  }
}
