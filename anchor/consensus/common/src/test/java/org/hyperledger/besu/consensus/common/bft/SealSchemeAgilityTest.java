/* AERE crypto-agility, step 1 proofs. Every green here has a red twin: flipped signatures,
 * flipped messages, wrong keys, and the cross-scheme controls that are the whole point of the
 * layer (a Falcon artefact must never verify as SLH-DSA, and vice versa). A layer whose schemes
 * cannot be told apart would be worse than no layer. */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Optional;

import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.junit.jupiter.api.Test;

class SealSchemeAgilityTest {

  private static final byte[] MESSAGE = "aere anchor commit hash stand-in".getBytes(StandardCharsets.UTF_8);
  private static final byte[] OTHER_MESSAGE = "a different message entirely....".getBytes(StandardCharsets.UTF_8);

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  // ------------------------------------------------------------------ per-scheme sign/verify

  @Test
  void falconSignsAndVerifies() {
    roundTrip(SealSchemes.FALCON_512);
  }

  @Test
  void slhDsaSignsAndVerifies() {
    roundTrip(SealSchemes.SLH_DSA_128S);
  }

  private void roundTrip(final SealScheme scheme) {
    final SealScheme.GeneratedPair pair = scheme.generate(random);
    final Optional<byte[]> sig = scheme.sign(pair.privateKey(), MESSAGE);
    assertThat(sig).isPresent();
    assertThat(scheme.verify(pair.publicKey(), MESSAGE, sig.get())).isTrue();
    assertThat(scheme.verifyRaw(pair.publicRegistryForm(), MESSAGE, sig.get())).isTrue();
  }

  // ------------------------------------------------------------------ negative controls

  @Test
  void flippedSignatureBitIsRejectedByBothSchemes() {
    for (final SealScheme scheme : SealSchemes.all()) {
      final SealScheme.GeneratedPair pair = scheme.generate(random);
      final byte[] sig = scheme.sign(pair.privateKey(), MESSAGE).orElseThrow();
      sig[sig.length / 2] ^= 0x01;
      assertThat(scheme.verify(pair.publicKey(), MESSAGE, sig))
          .as("%s must reject a signature with one flipped bit", scheme.id())
          .isFalse();
    }
  }

  @Test
  void flippedMessageIsRejectedByBothSchemes() {
    for (final SealScheme scheme : SealSchemes.all()) {
      final SealScheme.GeneratedPair pair = scheme.generate(random);
      final byte[] sig = scheme.sign(pair.privateKey(), MESSAGE).orElseThrow();
      assertThat(scheme.verify(pair.publicKey(), OTHER_MESSAGE, sig))
          .as("%s must reject the signature over a different message", scheme.id())
          .isFalse();
    }
  }

  @Test
  void wrongKeyIsRejectedByBothSchemes() {
    for (final SealScheme scheme : SealSchemes.all()) {
      final SealScheme.GeneratedPair signer = scheme.generate(random);
      final SealScheme.GeneratedPair stranger = scheme.generate(random);
      final byte[] sig = scheme.sign(signer.privateKey(), MESSAGE).orElseThrow();
      assertThat(scheme.verify(stranger.publicKey(), MESSAGE, sig))
          .as("%s must reject a signature under a stranger's key", scheme.id())
          .isFalse();
    }
  }

  // ------------------------------------------------------- the point of the layer: cross-scheme

  @Test
  void falconArtefactsNeverVerifyAsSlhDsa() {
    final SealScheme.GeneratedPair falcon = SealSchemes.FALCON_512.generate(random);
    final byte[] falconSig = SealSchemes.FALCON_512.sign(falcon.privateKey(), MESSAGE).orElseThrow();
    // the raw Falcon key is not even parseable as an SLH-DSA key (896 vs 32 bytes)...
    assertThat(SealSchemes.SLH_DSA_128S.parsePublicKey(falcon.publicRegistryForm())).isEmpty();
    // ...and the raw path must answer false, never throw
    assertThat(SealSchemes.SLH_DSA_128S.verifyRaw(falcon.publicRegistryForm(), MESSAGE, falconSig)).isFalse();
    // a Falcon PRIVATE handle fed to the SLH-DSA signer must refuse, not sign garbage
    assertThat(SealSchemes.SLH_DSA_128S.sign(falcon.privateKey(), MESSAGE)).isEmpty();
  }

  @Test
  void slhDsaArtefactsNeverVerifyAsFalcon() {
    final SealScheme.GeneratedPair slh = SealSchemes.SLH_DSA_128S.generate(random);
    final byte[] slhSig = SealSchemes.SLH_DSA_128S.sign(slh.privateKey(), MESSAGE).orElseThrow();
    assertThat(SealSchemes.FALCON_512.parsePublicKey(slh.publicRegistryForm())).isEmpty();
    assertThat(SealSchemes.FALCON_512.verifyRaw(slh.publicRegistryForm(), MESSAGE, slhSig)).isFalse();
    assertThat(SealSchemes.FALCON_512.sign(slh.privateKey(), MESSAGE)).isEmpty();
  }

  @Test
  void crossSchemeHandlesAreRejectedOnVerifyToo() {
    final SealScheme.GeneratedPair falcon = SealSchemes.FALCON_512.generate(random);
    final SealScheme.GeneratedPair slh = SealSchemes.SLH_DSA_128S.generate(random);
    final byte[] falconSig = SealSchemes.FALCON_512.sign(falcon.privateKey(), MESSAGE).orElseThrow();
    // a foreign PUBLIC handle on verify: false, never a ClassCastException
    assertThat(SealSchemes.SLH_DSA_128S.verify(falcon.publicKey(), MESSAGE, falconSig)).isFalse();
    assertThat(SealSchemes.FALCON_512.verify(slh.publicKey(), MESSAGE, falconSig)).isFalse();
  }

  // ------------------------------------------------------------------ registry and wire form

  @Test
  void registryFindsSchemesByIdAndWireTag() {
    assertThat(SealSchemes.byId("falcon-512")).contains(SealSchemes.FALCON_512);
    assertThat(SealSchemes.byId("slh-dsa-128s")).contains(SealSchemes.SLH_DSA_128S);
    assertThat(SealSchemes.byWireId((byte) 0x01)).contains(SealSchemes.FALCON_512);
    assertThat(SealSchemes.byWireId((byte) 0x02)).contains(SealSchemes.SLH_DSA_128S);
  }

  @Test
  void unknownSchemesAreLoudlyAbsentNeverDefaulted() {
    assertThat(SealSchemes.byId("dilithium-notyet")).isEmpty();
    assertThat(SealSchemes.byId(null)).isEmpty();
    // 0x00 is the legacy untagged certificate, deliberately NOT resolvable as a scheme
    assertThat(SealSchemes.byWireId((byte) 0x00)).isEmpty();
    assertThat(SealSchemes.byWireId((byte) 0x7f)).isEmpty();
  }

  @Test
  void registryFormsHaveTheDocumentedLengths() {
    // Falcon-512: 896 raw h bytes, the exact form the signer registry stores (measured on the
    // proof-network registry files). The 897-byte pk(897) = 0x09 || h is the PRECOMPILE input
    // format, one layer above; the first form of this assertion said 897 and went red, which is
    // the measurement this comment records. Locking 896 here means a scheme change cannot
    // silently change what a registry entry means.
    assertThat(SealSchemes.FALCON_512.publicKeyLength()).isEqualTo(896);
    assertThat(SealSchemes.FALCON_512.generate(random).publicRegistryForm()).hasSize(896);
    // SLH-DSA-128s: 32 bytes (PK.seed || PK.root) per FIPS 205.
    assertThat(SealSchemes.SLH_DSA_128S.publicKeyLength()).isEqualTo(32);
    assertThat(SealSchemes.SLH_DSA_128S.generate(random).publicRegistryForm()).hasSize(32);
  }
}
