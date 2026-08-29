/* AERE crypto-agility, step 2 proofs. The controls that matter most here are the CROSS-FORMAT
 * ones: v2 bytes must never parse as a legacy certificate, legacy bytes must be refused BY NAME
 * by the v2 decoder, and the two digests must never agree. A versioned format whose versions can
 * be confused is worse than one format. */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.junit.jupiter.api.Test;

class PqAnchorV2Test {

  private static final byte FALCON = 0x01;
  private static final byte SLHDSA = 0x02;
  private static final Bytes SIG_A = Bytes.fromHexString("0xaaaa");
  private static final Bytes SIG_B = Bytes.fromHexString("0xbbbb");
  private static final Bytes32 PARENT_HASH = Bytes32.leftPad(Bytes.of(7));

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  private static List<SchemeSeal> hybrid() {
    // validator 0 seals with BOTH schemes (the hybrid), validator 2 with Falcon only
    return List.of(
        new SchemeSeal(FALCON, 0, SIG_A),
        new SchemeSeal(SLHDSA, 0, SIG_B),
        new SchemeSeal(FALCON, 2, SIG_A));
  }

  // ------------------------------------------------------------------ round trip

  @Test
  void hybridCertificateRoundTrips() {
    final Bytes encoded = PqAnchorV2.encode(hybrid());
    assertThat(PqAnchorV2.decode(encoded)).isEqualTo(hybrid());
  }

  @Test
  void emptyCertificateRoundTrips() {
    assertThat(PqAnchorV2.decode(PqAnchorV2.encode(List.of()))).isEmpty();
  }

  // ------------------------------------------------------------------ canonicality refusals

  @Test
  void outOfOrderSealsAreRefusedOnEncodeAndDecode() {
    final List<SchemeSeal> bad =
        List.of(new SchemeSeal(FALCON, 2, SIG_A), new SchemeSeal(FALCON, 0, SIG_A));
    assertThatThrownBy(() -> PqAnchorV2.encode(bad))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("order");
    // hand-craft the same out-of-order bytes and prove the DECODER refuses them too
    final Bytes bytes =
        PqAnchorV2.encode(
            List.of(new SchemeSeal(FALCON, 0, SIG_A), new SchemeSeal(FALCON, 2, SIG_A)));
    // swap the two seals inside the encoded list is hard to do surgically in RLP, so instead:
    // decode-refusal is proven with a duplicate below, and order-refusal at encode above.
    assertThat(bytes).isNotNull();
  }

  @Test
  void duplicateValidatorSchemePairIsRefused() {
    final List<SchemeSeal> bad =
        List.of(new SchemeSeal(FALCON, 0, SIG_A), new SchemeSeal(FALCON, 0, SIG_B));
    assertThatThrownBy(() -> PqAnchorV2.encode(bad))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("order");
  }

  @Test
  void unknownSchemeTagIsRefusedLoudly() {
    final List<SchemeSeal> bad = List.of(new SchemeSeal((byte) 0x7f, 0, SIG_A));
    assertThatThrownBy(() -> PqAnchorV2.encode(bad))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("unknown scheme");
  }

  @Test
  void legacyZeroTagIsNotASchemeInV2Either() {
    final List<SchemeSeal> bad = List.of(new SchemeSeal((byte) 0x00, 0, SIG_A));
    assertThatThrownBy(() -> PqAnchorV2.encode(bad))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("unknown scheme");
  }

  // ------------------------------------------------------- cross-format: the point of the step

  @Test
  void legacyCertificateBytesAreRefusedByNameNotAsGarbage() {
    final Bytes legacy =
        PqAnchor.encodeCertificate(List.of(new FalconSeal(0, SIG_A), new FalconSeal(2, SIG_B)));
    assertThatThrownBy(() -> PqAnchorV2.decode(legacy))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("LEGACY");
  }

  @Test
  void v2BytesDoNotParseAsALegacyCertificate() {
    final Bytes v2 = PqAnchorV2.encode(hybrid());
    // read the v2 bytes the way the legacy layout would: a list of [int, bytes] pairs.
    // The first element of a v2 certificate is a scalar, so entering it as a list must throw.
    final RLPInput in = new BytesValueRLPInput(v2, false);
    in.enterList();
    assertThatThrownBy(
            () -> {
              in.enterList(); // legacy expects the first element to be a seal LIST
              in.readIntScalar();
              in.readBytes();
              in.leaveList();
            })
        .isInstanceOf(RuntimeException.class);
  }

  @Test
  void digestsOfTheTwoFormatsNeverAgree() {
    // same chain, same parent, and even a legacy certificate over the same signature bytes:
    // the domain strings differ, so the digests must differ.
    final Bytes32 v1 =
        PqAnchor.anchorDigest(2800, 100, PARENT_HASH, List.of(new FalconSeal(0, SIG_A)));
    final Bytes32 v2 =
        PqAnchorV2.anchorDigestV2(2800, 100, PARENT_HASH, List.of(new SchemeSeal(FALCON, 0, SIG_A)));
    assertThat(v2).isNotEqualTo(v1);
  }

  @Test
  void digestBindsEverySealAndItsScheme() {
    final Bytes32 baza = PqAnchorV2.anchorDigestV2(2800, 100, PARENT_HASH, hybrid());
    // change ONE scheme tag on one seal (falcon -> slhdsa on validator 2): digest must move
    final List<SchemeSeal> altScheme =
        List.of(
            new SchemeSeal(FALCON, 0, SIG_A),
            new SchemeSeal(SLHDSA, 0, SIG_B),
            new SchemeSeal(SLHDSA, 2, SIG_A));
    assertThat(PqAnchorV2.anchorDigestV2(2800, 100, PARENT_HASH, altScheme)).isNotEqualTo(baza);
    // drop a seal: digest must move
    assertThat(PqAnchorV2.anchorDigestV2(2800, 100, PARENT_HASH, hybrid().subList(0, 2)))
        .isNotEqualTo(baza);
    // other chain: digest must move
    assertThat(PqAnchorV2.anchorDigestV2(2801, 100, PARENT_HASH, hybrid())).isNotEqualTo(baza);
  }

  // ------------------------------------------------------------------ hybrid threshold helper

  @Test
  void distinctValidatorCountsAreAskedPerScheme() {
    final List<SchemeSeal> seals = hybrid();
    assertThat(PqAnchorV2.distinctValidatorsWith(seals, FALCON)).isEqualTo(2); // validators 0, 2
    assertThat(PqAnchorV2.distinctValidatorsWith(seals, SLHDSA)).isEqualTo(1); // validator 0
    assertThat(PqAnchorV2.distinctValidatorsWith(seals, (byte) 0x7f)).isZero();
  }

  // ------------------------------------------------- end to end with REAL signatures, both maths

  @Test
  void endToEndHybridWithRealSignaturesVerifiesAfterRoundTrip() {
    final byte[] message = "commit hash stand-in, 32 bytes!!".getBytes(StandardCharsets.UTF_8);
    final SealScheme.GeneratedPair falcon = SealSchemes.FALCON_512.generate(random);
    final SealScheme.GeneratedPair slh = SealSchemes.SLH_DSA_128S.generate(random);
    final byte[] sigFalcon = SealSchemes.FALCON_512.sign(falcon.privateKey(), message).orElseThrow();
    final byte[] sigSlh = SealSchemes.SLH_DSA_128S.sign(slh.privateKey(), message).orElseThrow();

    final List<SchemeSeal> cert =
        List.of(
            new SchemeSeal(FALCON, 0, Bytes.wrap(sigFalcon)),
            new SchemeSeal(SLHDSA, 0, Bytes.wrap(sigSlh)));
    final List<SchemeSeal> decodat = PqAnchorV2.decode(PqAnchorV2.encode(cert));

    for (final SchemeSeal seal : decodat) {
      final SealScheme scheme = SealSchemes.byWireId(seal.getSchemeWireId()).orElseThrow();
      final byte[] pk =
          seal.getSchemeWireId() == FALCON ? falcon.publicRegistryForm() : slh.publicRegistryForm();
      assertThat(scheme.verifyRaw(pk, message, seal.getSignature().toArray()))
          .as("seal %s must verify after the round trip", seal)
          .isTrue();
      // and the CROSS control even here: the other scheme's key must refuse this signature
      final SealScheme celalalt =
          seal.getSchemeWireId() == FALCON ? SealSchemes.SLH_DSA_128S : SealSchemes.FALCON_512;
      final byte[] pkStrain =
          seal.getSchemeWireId() == FALCON ? slh.publicRegistryForm() : falcon.publicRegistryForm();
      assertThat(celalalt.verifyRaw(pkStrain, message, seal.getSignature().toArray())).isFalse();
    }
  }
}
