/* AERE crypto-agility, step 3 proofs. The registry's job is to REFUSE: every acceptance test here
 * is outnumbered by refusal tests, because blocante_armare (2026-08-06) measured what a lenient
 * loader costs: a mistyped comma boots the node DISARMED and nothing shouts. Keys are throwaway
 * pairs generated per run; no real validator key exists anywhere near this file. */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.SecureRandom;
import java.util.Properties;

import org.apache.tuweni.bytes.Bytes;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.junit.jupiter.api.Test;

class HybridSignerRegistryTest {

  private static final String FALCON = "falcon-512";
  private static final String SLHDSA = "slh-dsa-128s";

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();

  /** 3 validators: 0 hybrid (both schemes), 1 falcon-only, 2 hybrid. */
  private Properties sanatos() {
    final Properties p = new Properties();
    p.setProperty("formatVersion", "hybrid-1");
    p.setProperty("chainId", "2800");
    p.setProperty("count", "3");
    for (int i = 0; i < 3; i++) {
      p.setProperty(i + ".addr", "0x" + String.format("%040x", 0xA0 + i));
      p.setProperty(
          i + ".key." + FALCON,
          Bytes.wrap(SealSchemes.FALCON_512.generate(random).publicRegistryForm()).toHexString());
    }
    for (final int i : new int[] {0, 2}) {
      p.setProperty(
          i + ".key." + SLHDSA,
          Bytes.wrap(SealSchemes.SLH_DSA_128S.generate(random).publicRegistryForm()).toHexString());
    }
    return p;
  }

  // ------------------------------------------------------------------ acceptance

  @Test
  void healthyHybridRegistryLoadsWithRightCoverage() {
    final HybridSignerRegistry reg = HybridSignerRegistry.fromProperties(sanatos(), "test");
    assertThat(reg.size()).isEqualTo(3);
    assertThat(reg.chainId()).isEqualTo(2800);
    assertThat(reg.coverage(FALCON)).isEqualTo(3);
    assertThat(reg.coverage(SLHDSA)).isEqualTo(2);
    assertThat(reg.publicKey(0, FALCON)).isPresent();
    assertThat(reg.publicKey(0, SLHDSA)).isPresent();
    assertThat(reg.publicKey(1, SLHDSA)).isEmpty(); // falcon-only validator
    assertThat(reg.publicKey(9, FALCON)).isEmpty(); // absent index
    assertThat(reg.schemesOf(0)).containsExactly(FALCON, SLHDSA); // canonical id order
    assertThat(reg.address(1)).isPresent();
    // keys parse under their scheme and have the measured lengths (896 / 32)
    assertThat(reg.publicKey(0, FALCON).orElseThrow()).hasSize(896);
    assertThat(reg.publicKey(0, SLHDSA).orElseThrow()).hasSize(32);
  }

  // ------------------------------------------------------------------ refusals

  @Test
  void unknownSchemeSuffixRefusesTheWholeRegistryByName() {
    final Properties p = sanatos();
    p.setProperty("1.key.dilithium-notyet", "0x1234");
    assertThatThrownBy(() -> HybridSignerRegistry.fromProperties(p, "test"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("dilithium-notyet");
  }

  @Test
  void wrongKeyLengthForItsSchemeRefuses() {
    final Properties p = sanatos();
    p.setProperty("1.key." + SLHDSA, "0x" + "ab".repeat(31)); // 31, not 32
    assertThatThrownBy(() -> HybridSignerRegistry.fromProperties(p, "test"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("exactly");
  }

  @Test
  void falconKeyInSlhSlotRefuses() {
    // an 896-byte value under the slh-dsa suffix: length check must catch the swap
    final Properties p = sanatos();
    p.setProperty(
        "1.key." + SLHDSA,
        Bytes.wrap(SealSchemes.FALCON_512.generate(random).publicRegistryForm()).toHexString());
    assertThatThrownBy(() -> HybridSignerRegistry.fromProperties(p, "test"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void missingAddressRefuses() {
    final Properties p = sanatos();
    p.remove("1.addr");
    assertThatThrownBy(() -> HybridSignerRegistry.fromProperties(p, "test"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("1.addr");
  }

  @Test
  void holeInTheIndexSequenceRefuses() {
    final Properties p = sanatos();
    p.remove("1.addr");
    p.remove("1.key." + FALCON);
    assertThatThrownBy(() -> HybridSignerRegistry.fromProperties(p, "test"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void entriesBeyondCountRefuse() {
    final Properties p = sanatos();
    p.setProperty("7.addr", "0x" + "cd".repeat(20));
    p.setProperty(
        "7.key." + FALCON,
        Bytes.wrap(SealSchemes.FALCON_512.generate(random).publicRegistryForm()).toHexString());
    assertThatThrownBy(() -> HybridSignerRegistry.fromProperties(p, "test"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("beyond count");
  }

  @Test
  void wrongFormatVersionRefuses() {
    final Properties p = sanatos();
    p.setProperty("formatVersion", "hybrid-9");
    assertThatThrownBy(() -> HybridSignerRegistry.fromProperties(p, "test"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("hybrid-1");
  }

  @Test
  void unrecognisedEntryRefuses() {
    final Properties p = sanatos();
    p.setProperty("1.cheie", "0x1234"); // almost right, but it is neither addr nor key.<scheme>
    assertThatThrownBy(() -> HybridSignerRegistry.fromProperties(p, "test"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("unrecognised");
  }

  // ------------------------------------------------------------------ the canonical hash

  @Test
  void hashIsDeterministicAndMovesWithEveryBoundThing() {
    final Properties p = sanatos();
    final HybridSignerRegistry a = HybridSignerRegistry.fromProperties(p, "a");
    final HybridSignerRegistry b = HybridSignerRegistry.fromProperties(p, "b");
    assertThat(a.canonicalHash()).isEqualTo(b.canonicalHash()); // determinist

    // change ONE key: the hash moves
    final Properties altKey = sanatos();
    altKey.setProperty(
        "2.key." + SLHDSA,
        Bytes.wrap(SealSchemes.SLH_DSA_128S.generate(random).publicRegistryForm()).toHexString());
    assertThat(HybridSignerRegistry.fromProperties(altKey, "c").canonicalHash())
        .isNotEqualTo(a.canonicalHash());

    // remove one scheme from a validator: the hash moves
    final Properties altScheme = sanatos();
    altScheme.remove("2.key." + SLHDSA);
    assertThat(HybridSignerRegistry.fromProperties(altScheme, "d").canonicalHash())
        .isNotEqualTo(a.canonicalHash());

    // alt chainId: hash-ul se misca
    final Properties altChain = sanatos();
    altChain.setProperty("chainId", "2801");
    assertThat(HybridSignerRegistry.fromProperties(altChain, "e").canonicalHash())
        .isNotEqualTo(a.canonicalHash());
  }

  @Test
  void hashDomainCanNeverCollideWithTheFalconOnlyRegistryFamily() {
    // the domain is part of the preimage; if someone aligned it with the old family, a hybrid
    // registry could pass itself off as the genesis-bound v1 registry. The constant is
    // verified here so it cannot drift silently.
    assertThat(HybridSignerRegistry.HASH_DOMAIN).isEqualTo("AERE-PQ-HYBRID-REGISTRY-1");
    assertThat(HybridSignerRegistry.HASH_DOMAIN).isNotEqualTo(PqRegistryHash.DOMAIN_V1);
    assertThat(HybridSignerRegistry.HASH_DOMAIN).isNotEqualTo(PqRegistryHash.DOMAIN_V2);
  }

  // --------------------------------------------- the registry + the v2 certificate, together

  @Test
  void endToEndCertificateVerifiesAgainstRegistryKeysPerScheme() {
    final byte[] message = "commit hash stand-in, 32 bytes!!".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    // build the registry and KEEP the private test handles so I can sign
    final Properties p = new Properties();
    p.setProperty("formatVersion", "hybrid-1");
    p.setProperty("chainId", "2800");
    p.setProperty("count", "2");
    final SealScheme.GeneratedPair f0 = SealSchemes.FALCON_512.generate(random);
    final SealScheme.GeneratedPair s0 = SealSchemes.SLH_DSA_128S.generate(random);
    final SealScheme.GeneratedPair f1 = SealSchemes.FALCON_512.generate(random);
    p.setProperty("0.addr", "0x" + "aa".repeat(20));
    p.setProperty("1.addr", "0x" + "bb".repeat(20));
    p.setProperty("0.key." + FALCON, Bytes.wrap(f0.publicRegistryForm()).toHexString());
    p.setProperty("0.key." + SLHDSA, Bytes.wrap(s0.publicRegistryForm()).toHexString());
    p.setProperty("1.key." + FALCON, Bytes.wrap(f1.publicRegistryForm()).toHexString());
    final HybridSignerRegistry reg = HybridSignerRegistry.fromProperties(p, "test");

    // the hybrid certificate: validator 0 with both schemes, 1 with Falcon only
    final java.util.List<SchemeSeal> cert =
        java.util.List.of(
            new SchemeSeal((byte) 0x01, 0, Bytes.wrap(
                SealSchemes.FALCON_512.sign(f0.privateKey(), message).orElseThrow())),
            new SchemeSeal((byte) 0x02, 0, Bytes.wrap(
                SealSchemes.SLH_DSA_128S.sign(s0.privateKey(), message).orElseThrow())),
            new SchemeSeal((byte) 0x01, 1, Bytes.wrap(
                SealSchemes.FALCON_512.sign(f1.privateKey(), message).orElseThrow())));

    // round-trip through the v2 format, then EACH seal against ITS OWN key from the registry
    for (final SchemeSeal seal : PqAnchorV2.decode(PqAnchorV2.encode(cert))) {
      final SealScheme scheme = SealSchemes.byWireId(seal.getSchemeWireId()).orElseThrow();
      final byte[] key = reg.publicKey(seal.getValidatorIndex(), scheme.id()).orElseThrow();
      assertThat(scheme.verifyRaw(key, message, seal.getSignature().toArray()))
          .as("sigiliul %s contra cheii lui din registru", seal)
          .isTrue();
    }
    // the per-scheme threshold, on the same certificate: 2 Falcon validators, 1 SLH-DSA
    assertThat(PqAnchorV2.distinctValidatorsWith(cert, (byte) 0x01)).isEqualTo(2);
    assertThat(PqAnchorV2.distinctValidatorsWith(cert, (byte) 0x02)).isEqualTo(1);
  }
}
