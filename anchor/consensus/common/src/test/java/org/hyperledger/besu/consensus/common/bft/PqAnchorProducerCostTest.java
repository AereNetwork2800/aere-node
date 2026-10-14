/*
 * AERE, 2026-08-07. THE TWO COST CONTROLS, measured on the PRODUCER, not on the configuration.
 *
 * WHY THIS EXISTS. On 7 August `aere.pq.anchor.maxSeals` and `aere.pq.anchorInterval` were built,
 * and their configuration guards were proven the same day. But the cut in the producer, the code
 * that ACTUALLY stops seals being written past the cap, and that ACTUALLY skips the heights with no
 * anchor, stayed an ASSERTION: there was no producer harness in the tree, and D-148 had just shown
 * what a piece of code that no proof touches costs.
 *
 * This class touches it. It counts the seals written, it does not assume them.
 *
 * THE NEGATIVE CONTROL IS INSIDE, and it is exactly the pair: the same seven seals heard, the same
 * proposer, the same inputs, one single difference, the cap set or not. Without the half with no
 * cap, a proof counting 3 would have passed even if the producer had heard only 3.
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconSigner;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.quality.Strictness;

class PqAnchorProducerCostTest {

  private static final long CHAIN_ID = 220_879L;
  private static final long H = 1_000L;
  private static final long ATTACH = 900L;
  private static final int N = 7;

  @TempDir private Path tmp;

  private final List<FalconPrivateKeyParameters> privateKeys = new ArrayList<>();
  private final List<Address> validators = new ArrayList<>();

  @BeforeEach
  void setUp() throws Exception {
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest = new StringBuilder();
    manifest
        .append("{\"config\":{\"aereFalconRegistry\":{")
        .append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
    for (int i = 0; i < N; i++) {
      privateKeys.add(PqV2Fixture.privateKey(i));
      validators.add(PqV2Fixture.address(i));
      final byte[] row = PqV2Fixture.anchorPreimageRow(i);
      kd.update(row, 0, row.length);
      manifest.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, H));
    }
    manifest.append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x");
    final byte[] anchoredHash = new byte[32];
    kd.doFinal(anchoredHash, 0);
    manifest.append(Bytes.wrap(anchoredHash).toUnprefixedHexString()).append("\"}}}}");

    final Path genesis = tmp.resolve("genesis-registry.json");
    Files.writeString(genesis, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesis.toAbsolutePath().toString());
    System.setProperty("aere.falcon.attachBlock", Long.toString(ATTACH));

    resetFalconSingleton();
    PqSealCache.instance().clear();
  }

  @AfterEach
  void tearDown() throws Exception {
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty("aere.falcon.attachBlock");
    resetFalconSingleton();
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(null);
  }

  // ---------------------------------------------------------------------------------------------
  // THE CAP, measured in both directions on the same seven seals heard.
  // ---------------------------------------------------------------------------------------------

  @Test
  void withNoCapTheProposerWritesEverySealItHeard() {
    PqAnchorProducer.useConfigForTesting(armedConfig(OptionalInt.empty(), OptionalInt.empty()));
    final BlockHeader parent = parentOf(H + 10L);
    hearAllSevenSealsFor(parent);

    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));

    assertThat(produced.getFalconSeals())
        .describedAs(
            "K is a FLOOR: with no cap the proposer writes everything it heard, that is seven, not "
                + "three. This half is what makes the number in the other half mean anything")
        .hasSize(N);
  }

  @Test
  void withTheCapAtThreeTheProposerWritesExactlyThree() {
    PqAnchorProducer.useConfigForTesting(armedConfig(OptionalInt.of(3), OptionalInt.empty()));
    final BlockHeader parent = parentOf(H + 10L);
    hearAllSevenSealsFor(parent);

    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));

    assertThat(produced.getFalconSeals())
        .describedAs("the same seven seals heard, the only difference is the cap")
        .hasSize(3);
  }

  /**
   * A cap larger than what was heard does not invent seals. Without this, a badly chosen cap could
   * look like it "works" merely because the number asked for happens to equal the number heard.
   */
  @Test
  void aCapAboveWhatWasHeardChangesNothing() {
    PqAnchorProducer.useConfigForTesting(armedConfig(OptionalInt.of(20), OptionalInt.empty()));
    final BlockHeader parent = parentOf(H + 10L);
    hearAllSevenSealsFor(parent);

    assertThat(PqAnchorProducer.apply(base(), parent, contextWith(validators)).getFalconSeals())
        .hasSize(N);
  }

  // ---------------------------------------------------------------------------------------------
  // THE INTERVAL, also in both directions, and also on the same seals heard.
  // ---------------------------------------------------------------------------------------------

  @Test
  void atAnAnchorHeightTheProposerWritesACertificate() {
    PqAnchorProducer.useConfigForTesting(armedConfig(OptionalInt.of(3), OptionalInt.of(100)));
    // the parent is H-1, so the block being built is H itself, and H is always an anchor height
    final BlockHeader parent = parentOf(H - 1L);
    hearAllSevenSealsFor(parent);

    assertThat(PqAnchorProducer.apply(base(), parent, contextWith(validators)).getFalconSeals())
        .describedAs("H itself is always an anchor height, whatever the interval is")
        .hasSize(3);
  }

  @Test
  void betweenAnchorsTheProposerWritesNothingEvenThoughItHeardEverything() {
    PqAnchorProducer.useConfigForTesting(armedConfig(OptionalInt.of(3), OptionalInt.of(100)));
    // the parent is H, so the block built is H+1, which is NOT an anchor height at interval 100
    final BlockHeader parent = parentOf(H);
    hearAllSevenSealsFor(parent);

    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));

    assertThat(produced.getFalconSeals())
        .describedAs(
            "seven seals heard and none written, because this height carries no certificate. "
                + "This is where the hundredfold saving comes from")
        .isEmpty();
    assertThat(produced.getVanityData())
        .describedAs("and the digest is not placed where there is nothing to bind")
        .isEqualTo(Bytes32.ZERO);
  }

  /**
   * With no interval, the SAME height does carry a certificate. This is the pair of the proof
   * above.
   */
  @Test
  void thatSameHeightDoesCarryACertificateWhenThereIsNoInterval() {
    PqAnchorProducer.useConfigForTesting(armedConfig(OptionalInt.of(3), OptionalInt.empty()));
    final BlockHeader parent = parentOf(H);
    hearAllSevenSealsFor(parent);

    assertThat(PqAnchorProducer.apply(base(), parent, contextWith(validators)).getFalconSeals())
        .describedAs("the only difference from the proof before is the interval")
        .hasSize(3);
  }

  // ---------------------------------------------------------------------------------------------
  // Helpers.
  // ---------------------------------------------------------------------------------------------

  private static PqAnchorConfig armedConfig(final OptionalInt cap, final OptionalInt interval) {
    return new PqAnchorConfig(
        CHAIN_ID, H, Map.of(H, 3), OptionalInt.empty(), false, cap, interval);
  }

  private static BlockHeader parentOf(final long number) {
    return new BlockHeaderTestFixture().number(number).buildHeader();
  }

  private BftExtraData base() {
    return new BftExtraData(
        Bytes32.ZERO, Collections.emptyList(), Optional.empty(), 0, validators, Collections.emptyList(), java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND);
  }

  private void hearAllSevenSealsFor(final BlockHeader parent) {
    final Bytes32 m =
        PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<FalconSeal> heard = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      heard.add(new FalconSeal(i, Bytes.wrap(falconSign(privateKeys.get(i), m))));
    }
    PqSealCache.instance().record(parent.getNumber(), parent.getHash(), 0, heard);
  }

  private static byte[] falconSign(final FalconPrivateKeyParameters key, final Bytes32 m) {
    final FalconSigner signer = new FalconSigner();
    signer.init(true, key);
    return signer.generateSignature(m.toArray());
  }

  private static ProtocolContext contextWith(final Collection<Address> vs) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(vs);
    when(validatorProvider.getValidatorsAfterBlock(any())).thenReturn(vs);
    final BftContext bftContext =
        mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bftContext.getValidatorProvider()).thenReturn(validatorProvider);
    when(bftContext.as(any())).thenReturn(bftContext);
    return new ProtocolContext.Builder().withConsensusContext(bftContext).build();
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
