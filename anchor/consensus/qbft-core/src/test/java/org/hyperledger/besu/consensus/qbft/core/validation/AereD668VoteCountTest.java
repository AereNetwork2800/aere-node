/*
 * AERE D-668 (2026-11-21): a Commit whose commit seal does not recover (r not on the curve) is a null seal creator once
 * Util.signatureToAddress gives null for a failed recovery; AereVoteCounts refuses it with its own reason ("AERE-D668: the commit seal
 * does not recover to an address") instead of a NullPointerException out of the count (before D-668: the backend's
 * IllegalArgumentException). On both backends; the honest commit of the same height still counts (the control).
 * Plant (d620k-d668.cfg): the null guard disabled at run time -> the probe sees the NullPointerException.
 * 2026-11-21 14:5xZ (lot -2k RED 14:58Z): the guard is reached only in the ADDRESS regime (below H_fin), where the author of a Commit is
 * the signer of its envelope. In the finality regime (from H_fin, the regime of 2800 today) the author is derived from the commit seal
 * itself, so a seal that does not recover makes the author unknown and the count refuses it one step earlier ("did not originate from a
 * recognized validator."), never reaching the guard: the first form of this probe installed the finality regime in arm() and so could
 * not express the case it names. Now: the guard's reason below H_fin; from H_fin the same commit refused as from no recognized
 * validator, with no exception, on both backends (the real path on 2800); the honest commit counts in both regimes.
 */
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.math.BigInteger;
import java.util.Collection;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class AereD668VoteCountTest {

  private static final long N = 100L;
  private static final Hash P = Hash.hash(Bytes.of(9));

  private final SignatureAlgorithm algorithm = SignatureAlgorithmFactory.getInstance();
  private boolean wasNative;
  private AereD412Fixture fx;
  private TBlock block;

  @BeforeEach
  public void arm() {
    wasNative = algorithm.isNative();
    AereD412Fixture.uninstallAll();
    fx = new AereD412Fixture(4, true);
    // the ADDRESS regime by default (below H_fin); the tests of the finality regime install it themselves
    block =new TBlock(N, P, Bytes.of(0x0b), 0);
    // as AereRoundBoundCommitTest.below(): the anchor schedule below H_r, where an honest commit counts
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(AereD412Fixture.CHAIN, 50L, Map.of(50L, 0), OptionalInt.empty(), false).withAnchorV2Block(51L));
  }

  @AfterEach
  public void disarm() {
    AereD412Fixture.uninstallAll();
    if (wasNative) {
      algorithm.maybeEnableNative();
    } else {
      algorithm.disableNative();
    }
  }

  private void onBothBackends(final Runnable check) {
    algorithm.disableNative();
    check.run();
    assumeTrue(algorithm.maybeEnableNative(), "the native backend is not available");
    check.run();
  }

  private AereVoteCounts.Target target() {
    return AereVoteCounts.Target.atRound(fx.blockInterface, block, N, 0);
  }

  @Test
  public void aCommitWhoseSealIsNotOnTheCurveIsRefusedWithItsReasonOnBothBackends() {
    // the ADDRESS regime (below H_fin): the author is the envelope's signer, a member, so the count reaches the seal and its guard
    final Collection<Address> set = fx.addresses(0, 1, 2, 3);
    final Commit crafted = craftedCommit();
    onBothBackends(
        () ->
            assertThat(AereVoteCounts.refusal(crafted.getSignedPayload(), set, target(), fx.armed()))
                .hasValueSatisfying(r -> assertThat(r).contains("AERE-D668: the commit seal does not recover to an address")));
  }

  @Test
  public void fromHfinACommitWhoseSealIsNotOnTheCurveIsRefusedAsFromNoRecognizedValidatorOnBothBackends() {
    // the FINALITY regime (from H_fin, 2800 today): the author is derived from the commit seal, which does not recover, so the author is
    // unknown and the count refuses it before the seal step; a refusal, never an exception (before D-668 the recovery threw)
    fx.installFinality();
    final Collection<Address> set = fx.addresses(0, 1, 2, 3);
    final Commit crafted = craftedCommit();
    onBothBackends(
        () ->
            assertThat(AereVoteCounts.refusal(crafted.getSignedPayload(), set, target(), fx.armed()))
                .hasValueSatisfying(r -> assertThat(r).contains("did not originate from a recognized validator")));
  }

  private Commit craftedCommit() {
    // upstream's construction: the smallest r (s = 1, recovery id 0) that is not the x of a curve point, found by probing (r = 1 is
    // on the curve); a recovery that throws or recovers nothing marks it
    SECPSignature found = null;
    for (long r = 1; r < 1000 && found == null; r++) {
      final SECPSignature candidate = new SECPSignature(BigInteger.valueOf(r), BigInteger.ONE, (byte) 0);
      try {
        if (algorithm.recoverPublicKeyFromSignature(Bytes32.repeat((byte) 0x11), candidate).isEmpty()) {
          found = candidate;
        }
      } catch (final IllegalArgumentException e) {
        found = candidate;
      }
    }
    assertThat(found).as("an r that is not on the curve within the probe range").isNotNull();
    return fx.nodes
        .getMessageFactory(0)
        .createCommit(new ConsensusRoundIdentifier(N, 0), block.atRound(0).getHash(), found, Optional.empty());
  }

  @Test
  public void theHonestCommitOfTheSameHeightStillCountsOnBothBackends() {
    // the control, in both regimes: below H_fin (addresses) and from H_fin (ids)
    final Collection<Address> set = fx.addresses(0, 1, 2, 3);
    final Commit honest = fx.honest(0, block, 0);
    onBothBackends(
        () -> assertThat(AereVoteCounts.refusal(honest.getSignedPayload(), set, target(), fx.armed())).isEmpty());
    fx.installFinality();
    final Collection<Address> ids = fx.addresses(0, 1, 2, 3);
    final Commit honestFromHfin = fx.honest(0, block, 0);
    onBothBackends(
        () -> assertThat(AereVoteCounts.refusal(honestFromHfin.getSignedPayload(), ids, target(), fx.armed())).isEmpty());
  }
}
