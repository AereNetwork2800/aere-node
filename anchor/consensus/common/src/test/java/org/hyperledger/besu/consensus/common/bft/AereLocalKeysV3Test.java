/*
 * AERE AIP-22 stage 3b-ii: probes of the LOCAL keys by height - a node signs, from H_k, with the key of its own row in the v3
 * epoch in force and at that row's index - on two epochs built here with PROBA keys this test holds (the shared vectors carry no
 * private keys): epoch A bound at 1000 (v0, v1, v2 at indices 0, 1, 2, the switch epoch) and epoch B bound at 2000 (v2 MOVED to
 * index 0, v1 ROTATED both keys under its id at index 1 with the rotation signed by its old keys, v0 left, a new v3 at index 2).
 *
 * What must hold, each with its negative: a node finds its row by its key and the index moves with the epoch (a key that no row
 * of the epoch carries finds nothing); the hybrid producer of a rotating node signs with its OLD key up to the rotation epoch and
 * with its NEXT key from it, at the right index, each seal verifying under exactly one of the two keys; a moved node signs at its
 * new index; and a node that lacks its rotated key produces nothing from the rotation epoch (the fact the startup guard refuses on).
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.LongToIntFunction;

import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class AereLocalKeysV3Test {

  private static final List<String> SCHEMES = List.of("falcon-512", "slh-dsa-sha2-128s");
  private static final String SLH = "slh-dsa-sha2-128s";
  private PqRegistryV3Test.Proba v0;
  private PqRegistryV3Test.Proba v1;
  private PqRegistryV3Test.Proba v2;
  private PqRegistryV3Test.Proba v1b;
  private PqRegistryV3Test.Proba v3;

  @BeforeEach
  public void build() {
    v0 = PqRegistryV3Test.proba();
    v1 = PqRegistryV3Test.proba();
    v2 = PqRegistryV3Test.proba();
    v1b = PqRegistryV3Test.proba();
    v3 = PqRegistryV3Test.proba();
    final var d0 = new PqRegistryV3Test.Draft(PqRegistryV3.idOf(v0.falconStd()), PqRegistryV3Test.both(v0), v0);
    final var d1 = new PqRegistryV3Test.Draft(PqRegistryV3.idOf(v1.falconStd()), PqRegistryV3Test.both(v1), v1);
    final var d2 = new PqRegistryV3Test.Draft(PqRegistryV3.idOf(v2.falconStd()), PqRegistryV3Test.both(v2), v2);
    final ObjectNode ma =
        PqRegistryV3Test.manifest(
            1000,
            List.of(
                PqRegistryV3Test.rowJson(1000, 3, 0, d0, true, true),
                PqRegistryV3Test.rowJson(1000, 3, 1, d1, true, false),
                PqRegistryV3Test.rowJson(1000, 3, 2, d2, true, false)));
    final PqRegistryV3.Registry a = PqRegistryV3.load(ma, PqRegistryV3Test.CHAIN, SCHEMES, null, true);
    final var d1b = new PqRegistryV3Test.Draft(d1.id(), PqRegistryV3Test.both(v1b), v1);
    final var d3 = new PqRegistryV3Test.Draft(PqRegistryV3.idOf(v3.falconStd()), PqRegistryV3Test.both(v3), v3);
    final ObjectNode r1b = PqRegistryV3Test.rowJson(2000, 3, 1, d1b, false, false);
    PqRegistryV3Test.rotate(r1b, 2000, 3, 1, List.of(v1.falcon(), v1.slh()));
    final ObjectNode mb =
        PqRegistryV3Test.manifest(
            2000,
            List.of(
                PqRegistryV3Test.rowJson(2000, 3, 0, d2, false, false),
                r1b,
                PqRegistryV3Test.rowJson(2000, 3, 2, d3, false, false)));
    final PqRegistryV3.Registry b = PqRegistryV3.load(mb, PqRegistryV3Test.CHAIN, SCHEMES, a, false);
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(1000L, a);
    epochs.put(2000L, b);
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(1000, epochs, 1000));
  }

  @AfterEach
  public void disarm() {
    AerePqIdentity.uninstall();
  }

  private static byte[] falcon(final PqRegistryV3Test.Proba p) {
    return p.falcon().publicRegistryForm();
  }

  /** The local index a node holding these Falcon keys signs as at a height (what FalconSealSupport.localAt resolves). */
  private static LongToIntFunction indexOf(final PqRegistryV3Test.Proba... keys) {
    return h -> {
      for (final PqRegistryV3Test.Proba k : keys) {
        final Optional<Integer> i = AerePqIdentity.v3IndexOfKey(h, "falcon-512", falcon(k));
        if (i.isPresent()) {
          return i.get();
        }
      }
      return -1;
    };
  }

  private static HybridSealProducer producer(
      final PqRegistryV3Test.Proba base, final List<PqRegistryV3Test.Proba> next, final LongToIntFunction idx) {
    return new HybridSealProducer(
        0L,
        PqSchemeSchedule.parse("0:falcon-512+" + SLH),
        -1,
        Map.of(SLH, base.slh().privateKey()),
        0L,
        next.isEmpty() ? Map.of() : Map.of(SLH, next.stream().map(p -> p.slh().privateKey()).toList()),
        idx);
  }

  private static boolean verifies(final SchemeSeal s, final PqRegistryV3Test.Proba key, final Bytes msg) {
    return SealSchemes.SLH_DSA_128S.verifyRaw(
        key.slh().publicRegistryForm(), msg.toArrayUnsafe(), s.getSignature().toArrayUnsafe());
  }

  @Test
  public void aNodeFindsItsRowByItsKeyAndTheIndexMovesWithTheEpoch() {
    assertThat(AerePqIdentity.v3IndexOfKey(1999, "falcon-512", falcon(v2))).contains(2);
    assertThat(AerePqIdentity.v3IndexOfKey(2000, "falcon-512", falcon(v2))).contains(0);
    assertThat(AerePqIdentity.v3IndexOfKey(1999, "falcon-512", falcon(v1))).contains(1);
    assertThat(AerePqIdentity.v3IndexOfKey(2000, "falcon-512", falcon(v1))).isEmpty();
    assertThat(AerePqIdentity.v3IndexOfKey(2000, "falcon-512", falcon(v1b))).contains(1);
    assertThat(AerePqIdentity.v3IndexOfKey(1999, "falcon-512", falcon(v1b))).isEmpty();
    assertThat(AerePqIdentity.v3IndexOfKey(2000, "falcon-512", falcon(v0))).isEmpty();
  }

  @Test
  public void aRotatingNodeSignsWithItsOldKeyUpToTheRotationEpochAndItsNextKeyFromIt() {
    final HybridSealProducer p = producer(v1, List.of(v1b), indexOf(v1, v1b));
    final Bytes msg = Bytes.wrap("AERE-TEST-COMMIT".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    final List<SchemeSeal> before = p.sealsFor(1999, msg);
    assertThat(before).hasSize(1);
    assertThat(before.get(0).getValidatorIndex()).isEqualTo(1);
    assertThat(verifies(before.get(0), v1, msg)).isTrue();
    assertThat(verifies(before.get(0), v1b, msg)).isFalse();
    final List<SchemeSeal> after = p.sealsFor(2000, msg);
    assertThat(after).hasSize(1);
    assertThat(after.get(0).getValidatorIndex()).isEqualTo(1);
    assertThat(verifies(after.get(0), v1b, msg)).isTrue();
    assertThat(verifies(after.get(0), v1, msg)).isFalse();
  }

  @Test
  public void aMovedNodeSignsAtItsNewIndex() {
    final HybridSealProducer p = producer(v2, List.of(), indexOf(v2));
    final Bytes msg = Bytes.wrap("AERE-TEST-COMMIT".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    assertThat(p.sealsFor(1999, msg).get(0).getValidatorIndex()).isEqualTo(2);
    final List<SchemeSeal> after = p.sealsFor(2000, msg);
    assertThat(after.get(0).getValidatorIndex()).isEqualTo(0);
    assertThat(verifies(after.get(0), v2, msg)).isTrue();
  }

  @Test
  public void aNodeWithoutItsRotatedKeyProducesNothingFromTheRotationEpoch() {
    final HybridSealProducer p = producer(v1, List.of(), indexOf(v1, v1b));
    final Bytes msg = Bytes.wrap("AERE-TEST-COMMIT".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    assertThat(p.sealsFor(1999, msg)).hasSize(1);
    // its Falcon index is resolvable only through v1b, which this node does not hold: nothing, and the guard's basis is empty
    final HybridSealProducer onlyOld = producer(v1, List.of(), indexOf(v1));
    assertThat(onlyOld.sealsFor(2000, msg)).isEmpty();
    assertThat(onlyOld.v3KeyAt(SealSchemes.SLH_DSA_128S, 2000)).isEmpty();
    // holding the rotated Falcon key but not the rotated SLH-DSA key: the row's SLH key has no local match either
    assertThat(p.v3KeyAt(SealSchemes.SLH_DSA_128S, 2000)).isEmpty();
    assertThat(p.sealsFor(2000, msg)).isEmpty();
  }
}
