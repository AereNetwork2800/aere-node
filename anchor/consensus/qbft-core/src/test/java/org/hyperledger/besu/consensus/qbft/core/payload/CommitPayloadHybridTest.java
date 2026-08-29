/* AERE HYBRID, step 1: the hybrid certificate inside the commit message.
 *
 * The proof that matters most comes FIRST: the golden vectors. They were measured on the
 * binary from BEFORE this change (2026-08-24, by printing the encoding of a CommitPayload
 * built from fixed values) and are copied here to be immovable. As long as they stay green,
 * a commit without extras encodes exactly as on the live fleet, so the new binary can be
 * warmed on a real node with no flag day. If anyone ever changes the base encoding, they
 * turn red before the change can reach the chain.
 *
 * The rest proves the hybrid is truly hybrid: REAL Falcon plus REAL SLH-DSA, two unrelated
 * mathematical families in the same message, each verified with its own scheme. */
package org.hyperledger.besu.consensus.qbft.core.payload;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV2;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPException;

import java.security.SecureRandom;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

public class CommitPayloadHybridTest {

  // ---- VECTORII DE AUR, masurati pe binarul de DINAINTE de aceasta schimbare -------------------
  private static final String AUR_FARA_PQ =
      "0xf8660703a0000000000000000000000000000000000000000000000000000000000000002a"
          + "b8410101010101010101010101010101010101010101010101010101010101010101"
          + "020202020202020202020202020202020202020202020202020202020202020200";
  private static final String AUR_CU_FALCON =
      "0xf86d0703a0000000000000000000000000000000000000000000000000000000000000002a"
          + "b8410101010101010101010101010101010101010101010101010101010101010101"
          + "020202020202020202020202020202020202020202020202020202020202020200"
          + "c60384deadbeef";
  private static final String AUR_HASH_FARA_PQ =
      "0xe4e36f241e03352338d89a5a0c98a59c5595d034f5a5d10e2316239ee0aecc40";
  private static final String AUR_HASH_CU_FALCON =
      "0x03e71e08f2b72cde0e493edfce8e26529a34b92c3c0daf0ab3591a175aec4b13";

  private static final ConsensusRoundIdentifier ROUND = new ConsensusRoundIdentifier(7L, 3);
  private static final Hash DIGEST = Hash.fromHexStringLenient("0x2a");
  private static final FalconSeal FALCON_AUR =
      new FalconSeal(3, Bytes.fromHexString("0xdeadbeef"));

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  private static SECPSignature ecdsa() {
    return SignatureAlgorithmFactory.getInstance()
        .decodeSignature(
            Bytes.fromHexString(
                "0x"
                    + "0101010101010101010101010101010101010101010101010101010101010101"
                    + "0202020202020202020202020202020202020202020202020202020202020202"
                    + "00"));
  }

  private static CommitPayload prinCodec(final CommitPayload original) {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    original.writeTo(out);
    return CommitPayload.readFrom(new BytesValueRLPInput(out.encoded(), false));
  }

  // ============================================================ 1. LACATUL: flota vie neatinsa

  @Test
  public void aCommitWithoutPqEncodesExactlyAsTheLiveFleetDoes() {
    final CommitPayload p = new CommitPayload(ROUND, DIGEST, ecdsa());
    assertThat(p.encoded().toHexString()).isEqualTo(AUR_FARA_PQ);
    assertThat(p.hashForSignature().toHexString()).isEqualTo(AUR_HASH_FARA_PQ);
  }

  @Test
  public void aFalconOnlyCommitEncodesExactlyAsTheLiveFleetDoes() {
    final CommitPayload p =
        new CommitPayload(ROUND, DIGEST, ecdsa(), Optional.of(FALCON_AUR));
    assertThat(p.encoded().toHexString()).isEqualTo(AUR_CU_FALCON);
    assertThat(p.hashForSignature().toHexString()).isEqualTo(AUR_HASH_CU_FALCON);
  }

  @Test
  public void theGoldenBytesOfTheLiveFleetStillDecode() {
    final CommitPayload p =
        CommitPayload.readFrom(
            new BytesValueRLPInput(Bytes.fromHexString(AUR_CU_FALCON), false));
    assertThat(p.getFalconSeal()).contains(FALCON_AUR);
    assertThat(p.getExtraSeals()).isEmpty();
  }

  // ============================================================ 2. hibridul, cu crypto REALA

  @Test
  public void aRealHybridCertificateSurvivesTheRoundTrip() {
    final SealScheme.GeneratedPair slh = SealSchemes.SLH_DSA_128S.generate(random);
    final byte[] sig =
        SealSchemes.SLH_DSA_128S.sign(slh.privateKey(), DIGEST.getBytes().toArray()).orElseThrow();
    final SchemeSeal extra =
        new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 3, Bytes.wrap(sig));

    final CommitPayload original =
        new CommitPayload(ROUND, DIGEST, ecdsa(), Optional.of(FALCON_AUR), List.of(extra));
    final CommitPayload back = prinCodec(original);

    assertThat(back).isEqualTo(original);
    assertThat(back.getFalconSeal()).contains(FALCON_AUR);
    assertThat(back.getExtraSeals()).hasSize(1);
    // si semnatura chiar se verifica dupa drumul prin codec, cu SCHEMA ei
    assertThat(
            SealSchemes.SLH_DSA_128S.verifyRaw(
                slh.publicRegistryForm(),
                DIGEST.getBytes().toArray(),
                back.getExtraSeals().get(0).getSignature().toArray()))
        .isTrue();
  }

  @Test
  public void twoUnrelatedFamiliesTravelInOneCommitAndEachVerifiesWithItsOwn() {
    final SealScheme.GeneratedPair falcon = SealSchemes.FALCON_512.generate(random);
    final SealScheme.GeneratedPair slh = SealSchemes.SLH_DSA_128S.generate(random);
    final byte[] message = DIGEST.getBytes().toArray();
    final byte[] sigFalcon = SealSchemes.FALCON_512.sign(falcon.privateKey(), message).orElseThrow();
    final byte[] sigSlh = SealSchemes.SLH_DSA_128S.sign(slh.privateKey(), message).orElseThrow();

    final CommitPayload p =
        new CommitPayload(
            ROUND,
            DIGEST,
            ecdsa(),
            Optional.of(new FalconSeal(3, Bytes.wrap(sigFalcon))),
            List.of(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 3, Bytes.wrap(sigSlh))));
    final CommitPayload back = prinCodec(p);

    assertThat(
            SealSchemes.FALCON_512.verifyRaw(
                falcon.publicRegistryForm(),
                message,
                back.getFalconSeal().orElseThrow().getSignature().toArray()))
        .isTrue();
    assertThat(
            SealSchemes.SLH_DSA_128S.verifyRaw(
                slh.publicRegistryForm(),
                message,
                back.getExtraSeals().get(0).getSignature().toArray()))
        .isTrue();
    // the CROSSED CONTROL: each signature is refused by the OTHER scheme, so the hybrid
    // really stands on two legs and not on the same leg twice
    assertThat(SealSchemes.SLH_DSA_128S.verifyRaw(slh.publicRegistryForm(), message, sigFalcon))
        .isFalse();
    assertThat(SealSchemes.FALCON_512.verifyRaw(falcon.publicRegistryForm(), message, sigSlh))
        .isFalse();
  }

  @Test
  public void theEcdsaSignedBytesCoverTheExtras() {
    final SchemeSeal extra =
        new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 3, Bytes.fromHexString("0xabcdef"));
    final CommitPayload faraExtras =
        new CommitPayload(ROUND, DIGEST, ecdsa(), Optional.of(FALCON_AUR));
    final CommitPayload cuExtras =
        new CommitPayload(ROUND, DIGEST, ecdsa(), Optional.of(FALCON_AUR), List.of(extra));
    // if the hash were the same, extras could be added or removed by anyone without
    // breaking the author's signature
    assertThat(cuExtras.hashForSignature()).isNotEqualTo(faraExtras.hashForSignature());
  }

  // ============================================================ 3. refuzurile

  @Test
  public void extrasWithoutAFalconSealAreRefusedAtConstruction() {
    final SchemeSeal extra =
        new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), 3, Bytes.fromHexString("0xabcdef"));
    assertThatThrownBy(
            () -> new CommitPayload(ROUND, DIGEST, ecdsa(), Optional.empty(), List.of(extra)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("require the Falcon seal");
  }

  @Test
  public void falconInTheExtrasIsRefusedSoOneSignatureHasOneHome() {
    final SchemeSeal falconInExtras =
        new SchemeSeal(SealSchemes.FALCON_512.wireId(), 3, Bytes.fromHexString("0xabcdef"));
    assertThatThrownBy(
            () ->
                new CommitPayload(
                    ROUND, DIGEST, ecdsa(), Optional.of(FALCON_AUR), List.of(falconInExtras)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("own slot");
  }

  @Test
  public void anEmptyExtrasElementOnTheWireIsRefused() {
    // doua codificari ale aceleiasi valori nu au voie sa existe: extras gol == extras absent
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(ROUND.getSequenceNumber());
    out.writeIntScalar(ROUND.getRoundNumber());
    out.writeBytes(DIGEST.getBytes());
    out.writeBytes(ecdsa().encodedBytes());
    out.startList();
    out.writeIntScalar(FALCON_AUR.getValidatorIndex());
    out.writeBytes(FALCON_AUR.getSignature());
    out.endList();
    out.writeRaw(PqAnchorV2.encode(List.of()));
    out.endList();

    assertThatThrownBy(
            () -> CommitPayload.readFrom(new BytesValueRLPInput(out.encoded(), false)))
        .isInstanceOf(RLPException.class);
  }

  @Test
  public void aThirdTrailingElementIsRefusedByCanonicality() {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(ROUND.getSequenceNumber());
    out.writeIntScalar(ROUND.getRoundNumber());
    out.writeBytes(DIGEST.getBytes());
    out.writeBytes(ecdsa().encodedBytes());
    out.startList();
    out.writeIntScalar(FALCON_AUR.getValidatorIndex());
    out.writeBytes(FALCON_AUR.getSignature());
    out.endList();
    out.writeRaw(
        PqAnchorV2.encode(
            List.of(
                new SchemeSeal(
                    SealSchemes.SLH_DSA_128S.wireId(), 3, Bytes.fromHexString("0xabcdef")))));
    out.writeBytes(Bytes.fromHexString("0x99")); // al treilea element, nu exista in format
    out.endList();

    assertThatThrownBy(
            () -> CommitPayload.readFrom(new BytesValueRLPInput(out.encoded(), false)))
        .isInstanceOf(RLPException.class);
  }

  @Test
  public void aCorruptedExtrasElementIsAnRlpFailureNotACrash() {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeLongScalar(ROUND.getSequenceNumber());
    out.writeIntScalar(ROUND.getRoundNumber());
    out.writeBytes(DIGEST.getBytes());
    out.writeBytes(ecdsa().encodedBytes());
    out.startList();
    out.writeIntScalar(FALCON_AUR.getValidatorIndex());
    out.writeBytes(FALCON_AUR.getSignature());
    out.endList();
    // un element care NU e un certificat v2: versiune necunoscuta
    final BytesValueRLPOutput bad = new BytesValueRLPOutput();
    bad.startList();
    bad.writeIntScalar(99);
    bad.startList();
    bad.endList();
    bad.endList();
    out.writeRaw(bad.encoded());
    out.endList();

    assertThatThrownBy(
            () -> CommitPayload.readFrom(new BytesValueRLPInput(out.encoded(), false)))
        .isInstanceOf(RLPException.class)
        .hasMessageContaining("AERE HIBRID");
  }
}
