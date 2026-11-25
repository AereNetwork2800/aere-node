/*
 * AERE D-668 (2026-11-21): on our base (Besu 26.4.0) secp256k1 recovery THROWS for a signature whose r is in [1, n) but is not the
 * x-coordinate of a curve point, on both backends (native "Could not recover public key", BouncyCastle "Invalid point compression"),
 * where upstream returns empty; the ported refusals of GHSA-pvgm and GHSA-2vfg refuse a NULL. Util.signatureToAddress (consensus only)
 * now gives null for a recovery that fails, so those refusals see it. Each probe runs on BOTH backends and puts the backend back after.
 * Plants (d620k-d668.cfg): the catch in Util.signatureToAddress narrowed to another exception (the null probes and the 2vfg reason fail
 * with the backend's IllegalArgumentException); a valid signature must still recover its author (the control: the catch hides nothing).
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.math.BigInteger;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class AereD668RecoverNullTest {

  private final SignatureAlgorithm algorithm = SignatureAlgorithmFactory.getInstance();
  private boolean wasNative;

  @BeforeEach
  public void remember() {
    wasNative = algorithm.isNative();
  }

  @AfterEach
  public void backendBack() {
    if (wasNative) {
      algorithm.maybeEnableNative();
    } else {
      algorithm.disableNative();
    }
  }

  /**
   * Upstream's construction (4b87df824, NonRecoverableSignature): the smallest r (s = 1, recovery id 0) that is not the x-coordinate of
   * a curve point, found by probing (r = 1 IS on the curve); a recovery that throws or recovers nothing marks it.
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

  /** The same check on BouncyCastle, then on native (skipped, with a reason, when the native library does not load). */
  private void onBothBackends(final Runnable check) {
    algorithm.disableNative();
    check.run();
    assumeTrue(algorithm.maybeEnableNative(), "the native backend is not available");
    check.run();
  }

  @Test
  public void aSignatureWhoseRIsNotOnTheCurveRecoversToNullOnBothBackends() {
    final Hash hash = Hash.hash(Bytes.of(1));
    onBothBackends(() -> assertThat(Util.signatureToAddress(notOnTheCurve(), hash)).isNull());
  }

  @Test
  public void aValidSignatureStillRecoversItsAuthorOnBothBackends() {
    final NodeKey key = NodeKeyUtils.generate();
    final Hash hash = Hash.hash(Bytes.of(2));
    final SECPSignature signature = key.sign(Bytes32.wrap(hash.getBytes()));
    final Address author = Util.publicKeyToAddress(key.getPublicKey());
    onBothBackends(() -> assertThat(Util.signatureToAddress(signature, hash)).isEqualTo(author));
  }

  @Test
  public void aMessageWhoseRIsNotOnTheCurveIsRefusedWithTheReasonOf2vfgOnBothBackends() {
    final Payload payload = new HeightPayload(7);
    onBothBackends(
        () ->
            assertThatThrownBy(() -> SignedData.create(payload, notOnTheCurve()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("does not recover to an address"));
  }

  /** A payload of one height (round 0), as upstream's SignedDataTest has it. */
  private static final class HeightPayload implements Payload {
    private final ConsensusRoundIdentifier round;

    HeightPayload(final long height) {
      this.round = new ConsensusRoundIdentifier(height, 0);
    }

    @Override
    public void writeTo(final RLPOutput out) {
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
    public Hash hashForSignature() {
      return Hash.hash(encoded());
    }

    @Override
    public ConsensusRoundIdentifier getRoundIdentifier() {
      return round;
    }
  }
}
