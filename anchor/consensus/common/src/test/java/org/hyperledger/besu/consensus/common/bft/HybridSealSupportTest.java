/* AERE HYBRID: the PRODUCTION loader's proofs. Each configuration half refuses with its own
 * code; the happy path reaches a producer that really signs, with REAL test keys, and its
 * signature is verified against the public key from the registry loaded off "disk"
 * (a fake ConfigReader: no real file, no global property, zero JVM poisoning). */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.crypto.SecureRandomProvider;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class HybridSealSupportTest {

  private static final long H_HIBRID = 900L;
  private static final int INDEX = 2;

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private SealScheme.GeneratedPair slh;
  private String orar;
  private String registruText;

  /** Cititor fals: proprietati si "fisiere" din memorie. */
  private static final class Cititor implements HybridSealSupport.ConfigReader {
    final Map<String, String> props = new HashMap<>();
    final Map<String, byte[]> files = new HashMap<>();

    @Override
    public String property(final String name) {
      return props.get(name);
    }

    @Override
    public String environment(final String name) {
      return null;
    }

    @Override
    public byte[] file(final String path) throws IOException {
      final byte[] b = files.get(path);
      if (b == null) {
        throw new IOException("nu exista: " + path);
      }
      return b;
    }
  }

  @BeforeEach
  void setup() {
    slh = SealSchemes.SLH_DSA_128S.generate(random);
    orar =
        "0:" + SealSchemes.FALCON_512.id()
            + "," + H_HIBRID + ":" + SealSchemes.FALCON_512.id()
            + "+" + SealSchemes.SLH_DSA_128S.id();
    final StringBuilder r = new StringBuilder();
    r.append("formatVersion=").append(HybridSignerRegistry.FORMAT_VERSION).append('\n');
    r.append("chainId=2800\n");
    r.append("count=").append(INDEX + 1).append('\n');
    for (int i = 0; i <= INDEX; i++) {
      final byte[] pub =
          i == INDEX
              ? slh.publicRegistryForm()
              : SealSchemes.SLH_DSA_128S.generate(random).publicRegistryForm();
      r.append(i).append(".addr=0x").append(String.format("%02x", 0xd0 + i).repeat(20)).append('\n');
      r.append(i).append(".key.").append(SealSchemes.SLH_DSA_128S.id()).append('=')
          .append(Bytes.wrap(pub).toHexString()).append('\n');
    }
    registruText = r.toString();
  }

  private Cititor cuPereche() {
    final Cititor c = new Cititor();
    c.props.put(HybridSealSupport.PROPERTY_SCHEDULE, orar);
    c.props.put(HybridSealSupport.PROPERTY_REGISTRY, "/fals/registru.properties");
    c.files.put("/fals/registru.properties", registruText.getBytes(StandardCharsets.UTF_8));
    return c;
  }

  private void withKey(final Cititor c, final int index, final byte[] sk) {
    c.props.put(
        HybridSealSupport.PROPERTY_KEY_PREFIX + SealSchemes.SLH_DSA_128S.id(),
        "/fals/cheia.properties");
    c.files.put(
        "/fals/cheia.properties",
        ("index=" + index + "\nsk=" + Bytes.wrap(sk).toHexString() + "\n")
            .getBytes(StandardCharsets.UTF_8));
  }

  private byte[] skBytes() {
    return SealSchemes.SLH_DSA_128S.serializePrivateKey(slh.privateKey()).orElseThrow();
  }

  // ------------------------------------------------------------------ dezarmat si refuzuri

  @Test
  void nothingConfiguredMeansTodayByteForByte() {
    final HybridSealSupport s = HybridSealSupport.load(new Cititor());
    assertThat(s.schedule()).isEmpty();
    assertThat(s.registry()).isEmpty();
    assertThat(s.producer().sealsFor(Long.MAX_VALUE - 1, Bytes.of(1))).isEmpty();
  }

  @Test
  void scheduleWithoutRegistryRefusesAsConf03() {
    final Cititor c = new Cititor();
    c.props.put(HybridSealSupport.PROPERTY_SCHEDULE, orar);
    assertThatThrownBy(() -> HybridSealSupport.load(c))
        .hasMessageContaining("AERE-PQC-COMMIT-CONF-03");
  }

  @Test
  void attachWithoutThePairRefusesAsConf04() {
    final Cititor c = new Cititor();
    c.props.put(HybridSealSupport.PROPERTY_ATTACH_BLOCK, "100");
    assertThatThrownBy(() -> HybridSealSupport.load(c))
        .hasMessageContaining("AERE-PQC-HYBRID-CONF-04");
  }

  @Test
  void garbageScheduleRefusesLoudly() {
    final Cititor c = cuPereche();
    c.props.put(HybridSealSupport.PROPERTY_SCHEDULE, "aiurea:schema-inexistenta");
    assertThatThrownBy(() -> HybridSealSupport.load(c))
        .hasMessageContaining("AERE-PQC-HYBRID-CONF-04");
  }

  @Test
  void unreadableRegistryRefusesLoudly() {
    final Cititor c = cuPereche();
    c.files.clear();
    assertThatThrownBy(() -> HybridSealSupport.load(c))
        .hasMessageContaining("AERE-PQC-HYBRID-CONF-04");
  }

  @Test
  void armedEmissionWithoutALocalKeyRefusesAsConf04() {
    final Cititor c = cuPereche();
    c.props.put(HybridSealSupport.PROPERTY_ATTACH_BLOCK, "100");
    assertThatThrownBy(() -> HybridSealSupport.load(c))
        .hasMessageContaining("AERE-PQC-HYBRID-CONF-04")
        .hasMessageContaining("cannot produce");
  }

  @Test
  void aKeyTheRegistryDoesNotVouchForRefusesAsConf05() {
    final Cititor c = cuPereche();
    // my real key, but declared at index 0, where the registry holds a DIFFERENT public key
    withKey(c, 0, skBytes());
    assertThatThrownBy(() -> HybridSealSupport.load(c))
        .hasMessageContaining("AERE-PQC-HYBRID-CONF-05")
        .hasMessageContaining("does NOT verify");
  }

  @Test
  void garbageKeyBytesRefuseAsConf05() {
    final Cititor c = cuPereche();
    withKey(c, INDEX, new byte[] {1, 2, 3});
    assertThatThrownBy(() -> HybridSealSupport.load(c))
        .hasMessageContaining("AERE-PQC-HYBRID-CONF-05");
  }

  // ------------------------------------------------------------------ drumul fericit, cap la cap

  @Test
  void theLoadedProducerSignsAndTheLoadedRegistryVerifiesIt() {
    final Cititor c = cuPereche();
    c.props.put(HybridSealSupport.PROPERTY_ATTACH_BLOCK, "0");
    withKey(c, INDEX, skBytes());

    final HybridSealSupport s = HybridSealSupport.load(c);
    assertThat(s.schedule()).isPresent();
    assertThat(s.registry()).isPresent();

    final Bytes message = Bytes.fromHexString("0x" + "77".repeat(32));
    final List<SchemeSeal> seals = s.producer().sealsFor(H_HIBRID, message);
    assertThat(seals).hasSize(1);
    assertThat(seals.get(0).getValidatorIndex()).isEqualTo(INDEX);

    final byte[] pub =
        s.registry().get().publicKey(INDEX, SealSchemes.SLH_DSA_128S.id()).orElseThrow();
    assertThat(
            SealSchemes.SLH_DSA_128S.verifyRaw(
                pub, message.toArray(), seals.get(0).getSignature().toArray()))
        .isTrue();
  }

  @Test
  void withThePairButNoKeyTheNodeVerifiesButNeverEmits() {
    // exactly the state of a validator that received the binary and the registry but not the
    // key: its enforcement can work, its emission promises nothing
    final HybridSealSupport s = HybridSealSupport.load(cuPereche());
    assertThat(s.schedule()).isPresent();
    assertThat(s.registry()).isPresent();
    assertThat(s.producer().sealsFor(H_HIBRID, Bytes.of(1))).isEmpty();
  }
}
