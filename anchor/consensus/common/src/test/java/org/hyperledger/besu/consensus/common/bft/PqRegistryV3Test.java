/*
 * AERE AIP-22 stage 3: probes of the v3 registry, and the writer of its conformance vectors.
 *
 * TWO MODES. With the environment variable AERE_REG3_VECTORS_OUT set to a directory, the vector
 * writer generates PROBA keys (its helpers are package-visible since 2026-09-23: AereLocalKeysV3Test builds its own epochs with
 * private keys it holds) (Falcon-512, SLH-DSA-SHA2-128s, secp256k1), builds two epochs and one
 * negative vector per refusal code, and writes them as JSON; each negative differs from a valid
 * manifest in ONE field (the lesson of AIP-20: a negative that differs in two places measures which
 * check the validator reaches first, not the one it names), and where a field feeds a signed
 * message the signatures are re-made over the changed field so that only the named rule can fail.
 * Without the variable, every test reads the checked-in vectors from test resources
 * (aere/registry-v3/) and requires the outcome each vector names: "ok" with the stated registry hash
 * and row hashes, or the exact refusal code. The same files are read by the Nethermind port and by
 * the public JS tool, which is what makes them conformance vectors and not just fixtures.
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.ethereum.core.Util;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

public class PqRegistryV3Test {

  private static final ObjectMapper M =
      new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
  private static final String RES = "/aere/registry-v3/";
  private static final List<String> VECTORS =
      List.of(
          "ok-epoch-a", "ok-epoch-b-rotation", "n01-format", "n02-chain", "n03-extra-field",
          "n05-unknown-scheme", "n06-required-scheme", "n07-falcon-header", "n08-pop",
          "n09-id-derivation", "n10-duplicate-id", "n11-duplicate-key", "n12-rotation-one-key",
          "n12b-rotation-wrong-key", "n13-rotation-unchanged", "n14-ecdsa-wrong-key",
          "n14b-ecdsa-missing", "n15-transport", "n16-declared-hash");

  // ------------------------------------------------------------------------------------------
  // The conformance vectors
  // ------------------------------------------------------------------------------------------

  @Test
  public void everyVectorHasTheOutcomeItNames() throws IOException {
    int ok = 0;
    int refused = 0;
    for (final String name : VECTORS) {
      final JsonNode v = vector(name);
      final PqRegistryV3.Registry prev =
          v.hasNonNull("previous")
              ? loadVector(vector(v.get("previous").asText()), null)
              : null;
      final String expect = v.get("expect").asText();
      if ("ok".equals(expect)) {
        final PqRegistryV3.Registry r = loadVector(v, prev);
        assertThat(r.hash().toHexString()).as(name).isEqualTo(v.get("registryHash").asText());
        final ArrayNode rh = (ArrayNode) v.get("rowHashes");
        assertThat(r.rowHashes()).as(name).hasSize(rh.size());
        for (int i = 0; i < rh.size(); i++) {
          assertThat(r.rowHashes().get(i).toHexString()).as(name + " row " + i)
              .isEqualTo(rh.get(i).asText());
        }
        ok++;
      } else {
        final PqRegistryV3.Registry prevF = prev;
        assertThatThrownBy(() -> loadVector(v, prevF))
            .as(name)
            .isInstanceOf(PqRegistryV3.RegistryV3Exception.class)
            .hasMessageStartingWith(expect + ":");
        refused++;
      }
    }
    assertThat(ok).isEqualTo(2);
    assertThat(refused).isEqualTo(VECTORS.size() - 2);
  }

  @Test
  public void merkleProofsVerifyForEveryRowAndNotOneRowPastTheEnd() throws IOException {
    final JsonNode v = vector("ok-epoch-a");
    final PqRegistryV3.Registry r = loadVector(v, null);
    for (int i = 0; i < r.count(); i++) {
      final List<Bytes32> p = PqRegistryV3.merkleProof(r.rowHashes(), i);
      assertThat(PqRegistryV3.verifyMerkleProof(r.rowHashes().get(i), i, r.count(), p, r.root()))
          .as("row " + i)
          .isTrue();
    }
    // three rows: the last leaf is paired with itself, so its path also "proves" index 3 unless the
    // count bound refuses it - that refusal is the whole point of the bound
    final int last = r.count() - 1;
    final List<Bytes32> p = PqRegistryV3.merkleProof(r.rowHashes(), last);
    assertThat(r.count() % 2).isEqualTo(1);
    assertThat(
            PqRegistryV3.verifyMerkleProof(r.rowHashes().get(last), last + 1, r.count(), p, r.root()))
        .isFalse();
    // and a leaf that is not a row never verifies
    assertThat(
            PqRegistryV3.verifyMerkleProof(
                Bytes32.fromHexStringLenient("0x01"), 0, r.count(),
                PqRegistryV3.merkleProof(r.rowHashes(), 0), r.root()))
        .isFalse();
  }

  @Test
  public void theIdIsTheAip20SenderDerivationOfTheFalconKey() throws IOException {
    final JsonNode v = vector("ok-epoch-a");
    final PqRegistryV3.Registry r = loadVector(v, null);
    for (final PqRegistryV3.Row row : r.rows()) {
      final byte[] pk = row.key("falcon-512").orElseThrow().publicKey();
      assertThat(pk).hasSize(897);
      assertThat(pk[0]).isEqualTo((byte) 0x09);
      assertThat(PqRegistryV3.idOf(pk)).isEqualTo(row.id());
    }
  }

  @Test
  public void theRegistryHashCommitsToChainHeightAndCount() throws IOException {
    final JsonNode v = vector("ok-epoch-a");
    final PqRegistryV3.Registry r = loadVector(v, null);
    final Bytes32 h = PqRegistryV3.registryHash(r.chainId(), r.bindHeight(), r.count(), r.root());
    assertThat(h).isEqualTo(r.hash());
    assertThat(PqRegistryV3.registryHash(r.chainId() + 1, r.bindHeight(), r.count(), r.root()))
        .isNotEqualTo(h);
    assertThat(PqRegistryV3.registryHash(r.chainId(), r.bindHeight() + 1, r.count(), r.root()))
        .isNotEqualTo(h);
    assertThat(PqRegistryV3.registryHash(r.chainId(), r.bindHeight(), r.count() + 1, r.root()))
        .isNotEqualTo(h);
  }

  @Test
  public void thePinnedHashIsCompared() throws IOException {
    final JsonNode v = vector("ok-epoch-a");
    final Bytes32 good = Bytes32.fromHexString(v.get("registryHash").asText());
    final PqRegistryV3.Registry r =
        PqRegistryV3.loadPinned(
            v.get("manifest"), v.get("chainId").asLong(), required(v), null,
            v.get("ecdsaRequired").asBoolean(), good);
    assertThat(r.hash()).isEqualTo(good);
    assertThatThrownBy(
            () ->
                PqRegistryV3.loadPinned(
                    v.get("manifest"), v.get("chainId").asLong(), required(v), null,
                    v.get("ecdsaRequired").asBoolean(), Bytes32.ZERO))
        .isInstanceOf(PqRegistryV3.RegistryV3Exception.class)
        .hasMessageStartingWith("AERE-PQC-REG3-16:");
  }

  private static PqRegistryV3.Registry loadVector(final JsonNode v, final PqRegistryV3.Registry prev) {
    return PqRegistryV3.load(
        v.get("manifest"), v.get("chainId").asLong(), required(v), prev,
        v.get("ecdsaRequired").asBoolean());
  }

  private static List<String> required(final JsonNode v) {
    final List<String> out = new ArrayList<>();
    v.get("requiredSchemes").forEach(n -> out.add(n.asText()));
    return out;
  }

  private static JsonNode vector(final String name) throws IOException {
    try (InputStream in = PqRegistryV3Test.class.getResourceAsStream(RES + name + ".json")) {
      assertThat(in).as("vector " + name + " is on the test classpath").isNotNull();
      return M.readTree(in);
    }
  }

  // ------------------------------------------------------------------------------------------
  // The vector writer (runs only with AERE_REG3_VECTORS_OUT)
  // ------------------------------------------------------------------------------------------

  static final long CHAIN = 28001;
  private static final SecureRandom RNG = SecureRandomProvider.createSecureRandom();
  private static final SignatureAlgorithm EC = SignatureAlgorithmFactory.getInstance();

  /** One validator's PROBA keys. */
  record Proba(
      SealScheme.GeneratedPair falcon, SealScheme.GeneratedPair slh, KeyPair ecdsa, byte[] node) {
    byte[] falconStd() {
      final byte[] h = falcon.publicRegistryForm();
      final byte[] s = new byte[897];
      s[0] = 0x09;
      System.arraycopy(h, 0, s, 1, 896);
      return s;
    }

    byte[] address() {
      return Util.publicKeyToAddress(ecdsa.getPublicKey()).getBytes().toArrayUnsafe();
    }
  }

  static Proba proba() {
    final KeyPair node = EC.generateKeyPair();
    return new Proba(
        SealSchemes.FALCON_512.generate(RNG),
        SealSchemes.SLH_DSA_128S.generate(RNG),
        EC.generateKeyPair(),
        Util.publicKeyToAddress(node.getPublicKey()).getBytes().toArrayUnsafe());
  }

  /** A row under construction: keys (scheme id to pair) with the id they are filed under. */
  record Draft(byte[] id, Map<String, SealScheme.GeneratedPair> keys, Proba owner) {}

  static ObjectNode rowJson(
      final long bind, final int count, final int index, final Draft d, final boolean ecdsa,
      final boolean transport) {
    final ObjectNode row = M.createObjectNode();
    row.put("id", hx(d.id()));
    final ObjectNode keys = row.putObject("keys");
    final ObjectNode pop = row.putObject("pop");
    for (final Map.Entry<String, SealScheme.GeneratedPair> e : d.keys().entrySet()) {
      final SealScheme s = SealSchemes.byId(e.getKey()).orElseThrow();
      final byte[] std = standard(s, e.getValue());
      keys.put(e.getKey(), hx(std));
      final Bytes32 msg = PqRegistryV3.popMessage(CHAIN, bind, count, index, d.id(), s.wireId(), std);
      pop.put(e.getKey(), hx(s.sign(e.getValue().privateKey(), msg.toArrayUnsafe()).orElseThrow()));
    }
    if (transport) {
      row.putObject("transport").put("secp256k1Address", hx(d.owner().node()));
    }
    if (ecdsa) {
      claim(row, bind, count, index, d.owner().ecdsa());
    }
    return row;
  }

  /** (Re)computes the ecdsa claim of a row from its current JSON, with the given key. */
  private static void claim(
      final ObjectNode row, final long bind, final int count, final int index, final KeyPair kp) {
    final Bytes32 rh = rowHashOf(row, bind, count, index);
    final Bytes32 d = PqRegistryV3.claimDigest(CHAIN, rh);
    final ObjectNode ec = row.putObject("ecdsa");
    ec.put("addr", hx(Util.publicKeyToAddress(kp.getPublicKey()).getBytes().toArrayUnsafe()));
    ec.put("claim", hx(EC.sign(d, kp).encodedBytes().toArrayUnsafe()));
  }

  /** The row hash of a row as written in JSON (reusing the loader's own parser via a 1-row load
   * is impossible here, so the pre-image is rebuilt from the JSON fields). */
  private static Bytes32 rowHashOf(final ObjectNode row, final long bind, final int count, final int index) {
    final TreeMap<Integer, PqRegistryV3.Key> keys = new TreeMap<>();
    final Iterator<Map.Entry<String, JsonNode>> it = row.get("keys").fields();
    while (it.hasNext()) {
      final Map.Entry<String, JsonNode> e = it.next();
      final SealScheme s = SealSchemes.byId(e.getKey()).orElseThrow();
      keys.put(
          s.wireId() & 0xff,
          new PqRegistryV3.Key(
              s, Bytes.fromHexString(e.getValue().asText()).toArrayUnsafe(),
              Bytes.fromHexString(row.get("pop").get(e.getKey()).asText()).toArrayUnsafe()));
    }
    final byte[] transport =
        row.has("transport")
            ? Bytes.fromHexString(row.get("transport").get("secp256k1Address").asText()).toArrayUnsafe()
            : null;
    final PqRegistryV3.Row r =
        new PqRegistryV3.Row(
            index, Bytes.fromHexString(row.get("id").asText()).toArrayUnsafe(), keys, transport,
            Map.of(), null, null);
    return PqRegistryV3.rowHash(CHAIN, bind, count, r);
  }

  private static byte[] standard(final SealScheme s, final SealScheme.GeneratedPair p) {
    if (s == SealSchemes.FALCON_512) {
      final byte[] h = p.publicRegistryForm();
      final byte[] std = new byte[897];
      std[0] = 0x09;
      System.arraycopy(h, 0, std, 1, 896);
      return std;
    }
    return p.publicRegistryForm();
  }

  static ObjectNode manifest(final long bind, final List<ObjectNode> rows) {
    final ObjectNode m = M.createObjectNode();
    m.put("formatVersion", 3);
    m.put("chainId", CHAIN);
    m.put("bindHeight", bind);
    m.put("count", rows.size());
    for (int i = 0; i < rows.size(); i++) {
      m.set(Integer.toString(i), rows.get(i));
    }
    return m;
  }

  private static ObjectNode wrap(
      final String description, final ObjectNode manifest, final boolean ecdsaRequired,
      final String previous, final String expect) {
    final ObjectNode v = M.createObjectNode();
    v.put("description", description);
    v.put("chainId", CHAIN);
    final ArrayNode req = v.putArray("requiredSchemes");
    req.add("falcon-512");
    req.add("slh-dsa-sha2-128s");
    v.put("ecdsaRequired", ecdsaRequired);
    if (previous == null) {
      v.putNull("previous");
    } else {
      v.put("previous", previous);
    }
    v.put("expect", expect);
    v.set("manifest", manifest);
    return v;
  }

  static Map<String, SealScheme.GeneratedPair> both(final Proba p) {
    final Map<String, SealScheme.GeneratedPair> m = new java.util.LinkedHashMap<>();
    m.put("falcon-512", p.falcon());
    m.put("slh-dsa-sha2-128s", p.slh());
    return m;
  }

  @Test
  @EnabledIfEnvironmentVariable(named = "AERE_REG3_VECTORS_OUT", matches = ".+")
  public void writeTheConformanceVectors() throws IOException {
    final Path out = Path.of(System.getenv("AERE_REG3_VECTORS_OUT"));
    Files.createDirectories(out);
    final Proba v0 = proba();
    final Proba v1 = proba();
    final Proba v2 = proba();
    final Proba v3 = proba();
    final long bindA = 1000;
    final long bindB = 2000;
    final Draft d0 = new Draft(PqRegistryV3.idOf(v0.falconStd()), both(v0), v0);
    final Draft d1 = new Draft(PqRegistryV3.idOf(v1.falconStd()), both(v1), v1);
    final Draft d2 = new Draft(PqRegistryV3.idOf(v2.falconStd()), both(v2), v2);

    // epoch A: three rows, the switch epoch (ecdsa on every row), transport on row 0
    final List<ObjectNode> a = new ArrayList<>();
    a.add(rowJson(bindA, 3, 0, d0, true, true));
    a.add(rowJson(bindA, 3, 1, d1, true, false));
    a.add(rowJson(bindA, 3, 2, d2, true, false));
    final ObjectNode ma = manifest(bindA, a);
    final ObjectNode okA = wrap("epoch A: 3 rows, falcon-512 + slh-dsa-sha2-128s, the switch epoch", ma, true, null, "ok");
    final PqRegistryV3.Registry ra = PqRegistryV3.load(ma, CHAIN, List.of("falcon-512", "slh-dsa-sha2-128s"), null, true);
    addHashes(okA, ra);
    write(out, "ok-epoch-a", okA);

    // epoch B: row 1 ROTATES both keys (keeps its id), row 2 unchanged, a new validator joins, v0 leaves
    final Proba v1b = proba();
    final Draft d1b = new Draft(d1.id(), both(v1b), v1);
    final Draft d3 = new Draft(PqRegistryV3.idOf(v3.falconStd()), both(v3), v3);
    final List<ObjectNode> b = new ArrayList<>();
    b.add(rowJson(bindB, 3, 0, d2, false, false));
    final ObjectNode r1b = rowJson(bindB, 3, 1, d1b, false, false);
    rotate(r1b, bindB, 3, 1, List.of(v1.falcon(), v1.slh()));
    b.add(r1b);
    b.add(rowJson(bindB, 3, 2, d3, false, false));
    final ObjectNode mb = manifest(bindB, b);
    final ObjectNode okB = wrap("epoch B after A: index 1 rotates both keys under its id, index 0 unchanged (moved), a new id joins", mb, false, "ok-epoch-a", "ok");
    final PqRegistryV3.Registry rb = PqRegistryV3.load(mb, CHAIN, List.of("falcon-512", "slh-dsa-sha2-128s"), ra, false);
    addHashes(okB, rb);
    write(out, "ok-epoch-b-rotation", okB);

    // negatives on epoch A, one field each
    ObjectNode m = ma.deepCopy();
    m.put("formatVersion", 2);
    write(out, "n01-format", wrap("formatVersion 2", m, true, null, "AERE-PQC-REG3-01"));
    m = ma.deepCopy();
    m.put("chainId", 2800);
    write(out, "n02-chain", wrap("chainId of another chain", m, true, null, "AERE-PQC-REG3-02"));
    m = ma.deepCopy();
    m.put("3", M.createObjectNode());
    write(out, "n03-extra-field", wrap("a row \"3\" beyond count 3", m, true, null, "AERE-PQC-REG3-03"));
    m = ma.deepCopy();
    ((ObjectNode) m.get("1").get("keys")).put("ml-dsa-65", "0x00");
    ((ObjectNode) m.get("1").get("pop")).put("ml-dsa-65", "0x00");
    write(out, "n05-unknown-scheme", wrap("a key of a scheme this build does not know", m, true, null, "AERE-PQC-REG3-05"));
    // n06: row 2 without its SLH-DSA key; pop and claim re-made so only the missing scheme can fail
    {
      final Map<String, SealScheme.GeneratedPair> onlyF = new java.util.LinkedHashMap<>();
      onlyF.put("falcon-512", v2.falcon());
      final List<ObjectNode> x = new ArrayList<>(a);
      x.set(2, rowJson(bindA, 3, 2, new Draft(d2.id(), onlyF, v2), true, false));
      write(out, "n06-required-scheme", wrap("row 2 carries no slh-dsa key", manifest(bindA, x), true, null, "AERE-PQC-REG3-06"));
    }
    m = ma.deepCopy();
    final String fk = m.get("0").get("keys").get("falcon-512").asText();
    ((ObjectNode) m.get("0").get("keys")).put("falcon-512", "0x0a" + fk.substring(4));
    write(out, "n07-falcon-header", wrap("row 0 falcon key with header 0x0a instead of 0x09", m, true, null, "AERE-PQC-REG3-07"));
    m = ma.deepCopy();
    ((ObjectNode) m.get("1").get("pop")).put("falcon-512", m.get("0").get("pop").get("falcon-512").asText());
    write(out, "n08-pop", wrap("row 1 carries row 0's falcon possession proof", m, true, null, "AERE-PQC-REG3-08"));
    // n09: row 1 filed under an id that is not its derivation; every proof re-made over that id
    {
      final byte[] wrongId = new byte[20];
      RNG.nextBytes(wrongId);
      final List<ObjectNode> x = new ArrayList<>(a);
      x.set(1, rowJson(bindA, 3, 1, new Draft(wrongId, both(v1), v1), true, false));
      write(out, "n09-id-derivation", wrap("row 1 id is not keccak(0x50||0x20||falcon)[12:]", manifest(bindA, x), true, null, "AERE-PQC-REG3-09"));
    }
    // n10: row 2 filed under row 1's id; proofs re-made
    {
      final List<ObjectNode> x = new ArrayList<>(a);
      x.set(2, rowJson(bindA, 3, 2, new Draft(d1.id(), both(v2), v2), true, false));
      write(out, "n10-duplicate-id", wrap("row 2 carries row 1's id", manifest(bindA, x), true, null, "AERE-PQC-REG3-10"));
    }
    // n11: row 2 carries row 1's SLH-DSA key (its proof made by that key, over row 2)
    {
      final Map<String, SealScheme.GeneratedPair> k = new java.util.LinkedHashMap<>();
      k.put("falcon-512", v2.falcon());
      k.put("slh-dsa-sha2-128s", v1.slh());
      final List<ObjectNode> x = new ArrayList<>(a);
      x.set(2, rowJson(bindA, 3, 2, new Draft(d2.id(), k, v2), true, false));
      write(out, "n11-duplicate-key", wrap("row 2 carries row 1's slh-dsa key", manifest(bindA, x), true, null, "AERE-PQC-REG3-11"));
    }
    // n15: transport of 19 bytes (claim re-made over the row as written is impossible: the loader
    // refuses the field before hashing, which is the point)
    m = ma.deepCopy();
    ((ObjectNode) m.get("0").get("transport")).put("secp256k1Address", "0x" + "11".repeat(19));
    write(out, "n15-transport", wrap("row 0 transport is 19 bytes", m, true, null, "AERE-PQC-REG3-15"));
    // n14: row 1's claim made by row 2's classical key; n14b: row 1 without the link in the switch epoch
    {
      final ObjectNode x1 = a.get(1).deepCopy();
      claim(x1, bindA, 3, 1, v2.ecdsa());
      ((ObjectNode) x1.get("ecdsa")).put("addr", hx(v1.address()));
      final List<ObjectNode> x = new ArrayList<>(a);
      x.set(1, x1);
      write(out, "n14-ecdsa-wrong-key", wrap("row 1 claim signed by another validator's key", manifest(bindA, x), true, null, "AERE-PQC-REG3-14"));
      final ObjectNode y1 = a.get(1).deepCopy();
      y1.remove("ecdsa");
      final List<ObjectNode> y = new ArrayList<>(a);
      y.set(1, y1);
      write(out, "n14b-ecdsa-missing", wrap("row 1 has no ecdsa link in the switch epoch", manifest(bindA, y), true, null, "AERE-PQC-REG3-14"));
    }
    m = ma.deepCopy();
    m.put("registryHash", "0x" + "00".repeat(32));
    write(out, "n16-declared-hash", wrap("the file declares a registry hash it does not have", m, true, null, "AERE-PQC-REG3-16"));

    // negatives on epoch B
    {
      final ObjectNode x1 = rowJson(bindB, 3, 1, d1b, false, false);
      rotate(x1, bindB, 3, 1, List.of(v1.falcon()));
      final List<ObjectNode> x = new ArrayList<>(b);
      x.set(1, x1);
      write(out, "n12-rotation-one-key", wrap("index 1 rotates with the old falcon key only (slh missing)", manifest(bindB, x), false, "ok-epoch-a", "AERE-PQC-REG3-12"));
      final ObjectNode z1 = rowJson(bindB, 3, 1, d1b, false, false);
      rotate(z1, bindB, 3, 1, List.of(v3.falcon(), v1.slh()));
      final List<ObjectNode> z = new ArrayList<>(b);
      z.set(1, z1);
      write(out, "n12b-rotation-wrong-key", wrap("index 1 rotation's falcon signature is by another validator's key", manifest(bindB, z), false, "ok-epoch-a", "AERE-PQC-REG3-12"));
      final ObjectNode u0 = rowJson(bindB, 3, 0, d2, false, false);
      rotate(u0, bindB, 3, 0, List.of(v2.falcon(), v2.slh()));
      final List<ObjectNode> u = new ArrayList<>(b);
      u.set(0, u0);
      write(out, "n13-rotation-unchanged", wrap("index 0 did not change its keys and carries a rotation", manifest(bindB, u), false, "ok-epoch-a", "AERE-PQC-REG3-13"));
    }
  }

  /** Adds rotation signatures over the row's current hash, one per given old key, in scheme order. */
  static void rotate(
      final ObjectNode row, final long bind, final int count, final int index,
      final List<SealScheme.GeneratedPair> oldKeys) {
    final Bytes32 msg = PqRegistryV3.rotateMessage(rowHashOf(row, bind, count, index));
    final ObjectNode rot = row.putObject("rotation");
    final String[] names = {"falcon-512", "slh-dsa-sha2-128s"};
    for (int i = 0; i < oldKeys.size(); i++) {
      final SealScheme s = SealSchemes.byId(names[i]).orElseThrow();
      rot.put(names[i], hx(s.sign(oldKeys.get(i).privateKey(), msg.toArrayUnsafe()).orElseThrow()));
    }
  }

  private static void addHashes(final ObjectNode v, final PqRegistryV3.Registry r) {
    v.put("registryHash", r.hash().toHexString());
    v.put("root", r.root().toHexString());
    final ArrayNode rh = v.putArray("rowHashes");
    r.rowHashes().forEach(h -> rh.add(h.toHexString()));
    final ObjectNode proofs = v.putObject("merkleProofs");
    for (int i = 0; i < r.count(); i++) {
      final ArrayNode p = proofs.putArray(Integer.toString(i));
      PqRegistryV3.merkleProof(r.rowHashes(), i).forEach(h -> p.add(h.toHexString()));
    }
    final ArrayNode ids = v.putArray("ids");
    r.rows().forEach(row -> ids.add(hx(row.id())));
  }

  private static void write(final Path dir, final String name, final JsonNode v) throws IOException {
    Files.writeString(dir.resolve(name + ".json"), M.writeValueAsString(v) + "\n", StandardCharsets.UTF_8);
  }

  private static String hx(final byte[] b) {
    final StringBuilder sb = new StringBuilder("0x");
    for (final byte x : b) {
      sb.append(String.format(Locale.ROOT, "%02x", x & 0xff));
    }
    return sb.toString();
  }
}
