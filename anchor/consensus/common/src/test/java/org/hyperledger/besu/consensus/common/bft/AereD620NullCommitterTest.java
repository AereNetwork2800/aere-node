/*
 * AERE D-620 (2026-11-19), GHSA-pvgm-f647-f7vc and GHSA-2vfg-f2fr-2jrv: a commit seal (or a message signature) that does not
 * recover to a public key gives Util.signatureToAddress == null. Upstream 7af507473 (ported on d620-amonte, in -2j) refuses a
 * null committer in BftCommitSealsValidationRule, AFTER getCommitters; ours translates each committer through
 * AerePqIdentity.author, which from H_id dereferenced the null and threw inside getCommitters, before that check could see it
 * (so the port refused cleanly only below H_id). The second client already refuses both (QbftHeaderValidator, BesuQbftWire).
 *
 * What must hold, each with its negative (the plant puts back the dereference, an internal planting tool): author(null, h) is null
 * at every height; getCommitters over a header carrying a non-recoverable seal yields a null committer, without an exception,
 * below H_id, at H_id and above it. The non-recoverable signature is built as upstream's test support does (4b87df824,
 * NonRecoverableSignature, Apache-2.0): the smallest r whose recovery is empty, with s = 1 and recovery id 0.
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.List;
import java.util.Optional;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;

public class AereD620NullCommitterTest {

  private static final long H_ID = 1500;

  @BeforeEach
  public void armOnTheVector() throws IOException {
    final JsonNode v;
    try (InputStream in = getClass().getResourceAsStream("/aere/registry-v3/ok-epoch-a.json")) {
      assertThat(in).isNotNull();
      v = new ObjectMapper().readTree(in);
    }
    final PqRegistryV3.Registry epoch =
        PqRegistryV3.load(
            v.get("manifest"), v.get("chainId").asLong(),
            List.of("falcon-512", "slh-dsa-sha2-128s"), null, true);
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(epoch.bindHeight(), epoch);
    AerePqIdentity.uninstall();
    assertThat(epoch.bindHeight()).isLessThanOrEqualTo(H_ID);
    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs));
  }

  @AfterEach
  public void disarm() {
    AerePqIdentity.uninstall();
  }

  /*
   * 2026-11-21 (the first two -2k lots, D-668): on our base (Besu 26.4.0) an r that is not the x-coordinate of a curve point (upstream's
   * construction) makes recovery THROW on BOTH backends (native "Could not recover public key", BouncyCastle "Invalid point compression"),
   * where upstream's return an empty Optional. On our base the null author / committer these fixes refuse comes only from BouncyCastle
   * with recovery id 2 or 3 and r >= p - n, so the null probes run on BouncyCastle (nonRecoverable) and put the backend back after; the
   * throwing form is measured on its own (aSealWhoseRIsNotOnTheCurveOnBothBackendsOfOurBase).
   */
  private boolean wasNative;

  @BeforeEach
  public void onTheBouncyCastleBackend() {
    final SignatureAlgorithm algorithm = SignatureAlgorithmFactory.getInstance();
    wasNative = algorithm.isNative();
    algorithm.disableNative();
  }

  @AfterEach
  public void backendBack() {
    if (wasNative) {
      SignatureAlgorithmFactory.getInstance().maybeEnableNative();
    }
  }

  /**
   * The signature OUR BouncyCastle backend recovers to nothing (an empty Optional, hence the null these fixes refuse): r = n - 1, s = 1,
   * recovery id 2, so x = r + n >= p (AbstractSECP256.recoverFromSignature returns null). On our native backend it throws instead.
   */
  private static SECPSignature nonRecoverable() {
    final BigInteger n =
        new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);
    final SECPSignature s = new SECPSignature(n.subtract(BigInteger.ONE), BigInteger.ONE, (byte) 2);
    assertThat(SignatureAlgorithmFactory.getInstance().recoverPublicKeyFromSignature(Bytes32.repeat((byte) 0x11), s))
        .as("BouncyCastle recovers nothing from r = n - 1, recovery id 2")
        .isEmpty();
    return s;
  }

  /**
   * Upstream's construction (NonRecoverableSignature): the smallest r (s = 1, recovery id 0) that is not the x-coordinate of a curve
   * point, FOUND by probing (2026-11-21: r = 1 is on the curve, 8 is a square mod p, so a fixed r = 1 recovers some key); a recovery that
   * throws or recovers nothing marks it, on whichever backend is active (curve membership does not depend on the backend).
   */
  private static SECPSignature notOnTheCurve() {
    final SignatureAlgorithm algorithm = SignatureAlgorithmFactory.getInstance();
    final Bytes32 anyHash = Bytes32.repeat((byte) 0x11);
    for (long r = 1; r < 1000; r++) {
      final SECPSignature candidate = new SECPSignature(BigInteger.valueOf(r), BigInteger.ONE, (byte) 0);
      try {
        if (algorithm.recoverPublicKeyFromSignature(anyHash, candidate).isEmpty()) {
          return candidate;
        }
      } catch (final IllegalArgumentException e) {
        return candidate;
      }
    }
    throw new IllegalStateException("expected an r that is not on the curve within the probe range");
  }

  /**
   * D-668, turned around by an internal planting: an r that is not on the curve made getCommitters THROW on both backends of
   * our base; Util.signatureToAddress now gives null for it, so it is a null committer on both backends, which the pvgm rule refuses.
   */
  @Test
  public void aSealWhoseRIsNotOnTheCurveOnBothBackendsOfOurBase() {
    final SignatureAlgorithm algorithm = SignatureAlgorithmFactory.getInstance();
    final BftExtraData extra =
        new BftExtraData(Bytes.wrap(new byte[32]), List.of(notOnTheCurve()), Optional.empty(), 0, List.of());
    final BftExtraDataCodec codec =
        mock(BftExtraDataCodec.class, withSettings().strictness(Strictness.LENIENT));
    when(codec.decode(any())).thenReturn(extra);
    when(codec.encodeWithoutCommitSeals(any())).thenReturn(Bytes.of(0x80));
    final BlockHeader header = new BlockHeaderTestFixture().number(H_ID + 5).buildHeader();
    assertThat(new BftBlockInterface(codec).getCommitters(header)).as("BouncyCastle").containsExactly((Address) null);
    assumeTrue(algorithm.maybeEnableNative(), "the native backend is not available");
    assertThat(new BftBlockInterface(codec).getCommitters(header)).as("native").containsExactly((Address) null);
  }

  @Test
  public void aSignatureThatDoesNotRecoverAuthorsNothingAtAnyHeight() {
    assertThat(AerePqIdentity.author(null, H_ID - 1)).isNull();
    assertThat(AerePqIdentity.author(null, H_ID)).isNull();
    assertThat(AerePqIdentity.author(null, H_ID + 1000)).isNull();
  }

  @Test
  public void anUnrecoverableCommitSealIsANullCommitterNotAnExceptionOnBothSidesOfHid() {
    final SECPSignature bad = nonRecoverable();
    final BftExtraData extra =
        new BftExtraData(Bytes.wrap(new byte[32]), List.of(bad), Optional.empty(), 0, List.of());
    for (final long h : new long[] {H_ID - 1, H_ID, H_ID + 5}) {
      final BftExtraDataCodec codec =
          mock(BftExtraDataCodec.class, withSettings().strictness(Strictness.LENIENT));
      when(codec.decode(any())).thenReturn(extra);
      when(codec.encodeWithoutCommitSeals(any())).thenReturn(Bytes.of(0x80));
      final BlockHeader header = new BlockHeaderTestFixture().number(h).buildHeader();
      final List<Address> committers = new BftBlockInterface(codec).getCommitters(header);
      assertThat(committers).as("committers at height %d", h).hasSize(1);
      assertThat(committers.get(0)).as("the committer of the unrecoverable seal at height %d", h).isNull();
    }
  }

  /**
   * GHSA-2vfg on our path: a message (or an entry nested in one) at a height in [H_id, H_fin) whose signature does not recover is
   * REFUSED at decode with upstream's reason, not a NullPointerException of author(). Needs BOTH this guard and the 2vfg port
   * (4b87df824, SignedData refuses a null author); they land together on this branch, so the probe is red without either one.
   */
  @Test
  public void aMessageWhoseSignatureDoesNotRecoverIsRefusedAtDecodeOnBothSidesOfHid() {
    final SECPSignature bad = nonRecoverable();
    for (final long h : new long[] {H_ID - 1, H_ID, H_ID + 5}) {
      final org.hyperledger.besu.consensus.common.bft.payload.Payload payload = new HeightPayload(h);
      assertThatThrownBy(() -> org.hyperledger.besu.consensus.common.bft.payload.SignedData.create(payload, bad))
          .as("a message of height %d whose signature does not recover", h)
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining("does not recover to an address");
    }
  }

  /** A payload of one height, as upstream's SignedDataTest has it (round 0). */
  private static final class HeightPayload implements org.hyperledger.besu.consensus.common.bft.payload.Payload {
    private final ConsensusRoundIdentifier round;

    HeightPayload(final long height) {
      this.round = new ConsensusRoundIdentifier(height, 0);
    }

    @Override
    public void writeTo(final org.hyperledger.besu.ethereum.rlp.RLPOutput out) {
      out.startList();
      out.writeLongScalar(round.getSequenceNumber());
      out.writeIntScalar(round.getRoundNumber());
      out.endList();
    }

    @Override
    public int getMessageType() {
      return 0;
    }

    @Override
    public org.hyperledger.besu.datatypes.Hash hashForSignature() {
      return org.hyperledger.besu.datatypes.Hash.hash(encoded());
    }

    @Override
    public ConsensusRoundIdentifier getRoundIdentifier() {
      return round;
    }
  }
}
