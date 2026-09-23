/*
 * AERE AIP-22 stage 3: the tool that makes a registry v3 epoch FROM THE KEYS ALREADY ON THE VALIDATORS.
 *
 * Two commands, and the split is the security property:
 *
 *   row       runs ON THE HOST that holds a validator's keys. It reads that validator's Falcon-512 key
 *             file (the same "index, f, g, F, pk" properties the node loads through aere.falcon.key),
 *             its SLH-DSA-SHA2-128s key file (the same "index, sk" the hybrid loader reads) and its ECDSA
 *             validator key (a file holding the 32-byte hex), and prints ONE row: the id derived from the
 *             Falcon key, both public keys in their standard encodings, a proof of possession by each, and
 *             the ecdsa link signed by the validator key. It prints no private key, nor any part of one.
 *   assemble  runs anywhere (the laptop): it takes the rows, builds the manifest, LOADS it through the
 *             strict loader (every proof and claim is verified again) and prints the manifest and its
 *             registry hash - the value the chain pins.
 *
 * Nothing leaves a host but signatures and public keys, which is what "no new key material and nothing
 * out of the vault" means for this ceremony (AIP-22 section 3.2, the plan's stage 3).
 *
 *   java -cp '<besu lib>/*' org.hyperledger.besu.consensus.common.bft.tools.PqRegistryV3Tool row \
 *     --chain-id 28001 --bind H --count N --index i --falcon-key F --slh-key S --slh-pub HEX \
 *     --ecdsa-key-file K [--transport]
 *   java -cp '<besu lib>/*' ...PqRegistryV3Tool assemble --chain-id 28001 --bind H --count N \
 *     --required falcon-512,slh-dsa-sha2-128s row0.json row1.json ...
 */
package org.hyperledger.besu.consensus.common.bft.tools;

import org.hyperledger.besu.consensus.common.bft.FalconSealScheme;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.crypto.SECPPrivateKey;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.ethereum.core.Util;

import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.pqc.crypto.falcon.FalconParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;

/** The registry v3 ceremony tool. */
public final class PqRegistryV3Tool {

  private static final ObjectMapper M = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

  private PqRegistryV3Tool() {}

  /**
   * Entry point.
   *
   * @param args the command and its options
   * @throws IOException on unreadable input
   */
  public static void main(final String[] args) throws IOException {
    if (args.length == 0) {
      usage();
      System.exit(2);
    }
    final Map<String, String> o = new HashMap<>();
    final List<String> files = new ArrayList<>();
    for (int i = 1; i < args.length; i++) {
      if (args[i].startsWith("--")) {
        if (args[i].equals("--transport")) {
          o.put("transport", "1");
        } else if (i + 1 < args.length) {
          o.put(args[i].substring(2), args[++i]);
        } else {
          usage();
          System.exit(2);
        }
      } else {
        files.add(args[i]);
      }
    }
    switch (args[0]) {
      case "keygen" -> keygen(o);
      case "row" -> row(o);
      case "assemble" -> assemble(o, files);
      default -> {
        usage();
        System.exit(2);
      }
    }
  }

  /**
   * AIP-22 stage 3b: a NEW key pair for a validator, generated ON THE HOST that will hold it (a rotation). Writes the Falcon-512
   * key file (index, f, g, F, pk - the format aere.falcon.key and aere.falcon.keys.next read) and the SLH-DSA-SHA2-128s key file
   * (index, alg, sk, pk - the format the hybrid loaders read), owner-only, refusing to overwrite anything; prints only the public
   * keys.
   */
  private static void keygen(final Map<String, String> o) throws IOException {
    final int index = Integer.parseInt(need(o, "index"));
    final Path fOut = Path.of(need(o, "out-falcon"));
    final Path sOut = Path.of(need(o, "out-slh"));
    if (Files.exists(fOut) || Files.exists(sOut)) {
      throw new IllegalStateException("refusing to overwrite an existing key file");
    }
    final java.security.SecureRandom rng =
        org.hyperledger.besu.crypto.SecureRandomProvider.createSecureRandom();
    final org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator g =
        new org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator();
    g.init(new org.bouncycastle.pqc.crypto.falcon.FalconKeyGenerationParameters(rng, FalconParameters.falcon_512));
    final FalconPrivateKeyParameters fk = (FalconPrivateKeyParameters) g.generateKeyPair().getPrivate();
    final SealScheme slh = SealSchemes.SLH_DSA_128S;
    final SealScheme.GeneratedPair sp = slh.generate(rng);
    final byte[] slhSk = slh.serializePrivateKey(sp.privateKey()).orElseThrow();
    final String falconFile =
        "index=" + index + "\nf=" + hx(fk.getSpolyf()).substring(2) + "\ng=" + hx(fk.getG()).substring(2)
            + "\nF=" + hx(fk.getSpolyF()).substring(2) + "\npk=" + hx(fk.getPublicKey()).substring(2) + "\n";
    final String slhFile =
        "index=" + index + "\nalg=slh-dsa-sha2-128s\nsk=" + hx(slhSk).substring(2) + "\npk="
            + hx(sp.publicRegistryForm()).substring(2) + "\n";
    final java.nio.file.attribute.FileAttribute<?> ownerOnly =
        java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
            java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
    Files.writeString(Files.createFile(fOut, ownerOnly), falconFile, StandardCharsets.UTF_8);
    Files.writeString(Files.createFile(sOut, ownerOnly), slhFile, StandardCharsets.UTF_8);
    final ObjectNode out = M.createObjectNode();
    out.put("index", index);
    out.put("falconPk", hx(fk.getPublicKey()));
    out.put("slhPub", hx(sp.publicRegistryForm()));
    System.out.println(M.writeValueAsString(out));
  }

  private static void row(final Map<String, String> o) throws IOException {
    final long chain = Long.parseLong(need(o, "chain-id"));
    final long bind = Long.parseLong(need(o, "bind"));
    final int count = Integer.parseInt(need(o, "count"));
    final int index = Integer.parseInt(need(o, "index"));
    // Falcon: the node's own key file; the index inside must be the index asked for
    final Properties fp = new Properties();
    fp.load(new StringReader(Files.readString(Path.of(need(o, "falcon-key")), StandardCharsets.UTF_8)));
    if (Integer.parseInt(fp.getProperty("index").trim()) != index) {
      throw new IllegalArgumentException("the Falcon key file is for index " + fp.getProperty("index"));
    }
    final byte[] h = hex(fp.getProperty("pk"));
    final FalconPrivateKeyParameters fsk =
        new FalconPrivateKeyParameters(
            FalconParameters.falcon_512, hex(fp.getProperty("f")), hex(fp.getProperty("g")),
            hex(fp.getProperty("F")), h);
    final byte[] falconStd = new byte[PqRegistryV3.FALCON_512_PK_LENGTH];
    falconStd[0] = PqRegistryV3.FALCON_512_PK_HEADER;
    System.arraycopy(h, 0, falconStd, 1, h.length);
    // AIP-22 stage 3b: a ROTATED row keeps the id of its first registration (--id); a new row's id is its Falcon key's derivation
    final byte[] id = o.containsKey("id") ? hex(o.get("id")) : PqRegistryV3.idOf(falconStd);
    final byte[] falconPop =
        falconSign(fsk, PqRegistryV3.popMessage(chain, bind, count, index, id, SealSchemes.FALCON_512.wireId(), falconStd));
    // SLH-DSA: the hybrid key file; the public key is given (it is the registry's), and the private key
    // must sign a probe that verifies under it before anything is printed
    final Properties sp = new Properties();
    sp.load(new StringReader(Files.readString(Path.of(need(o, "slh-key")), StandardCharsets.UTF_8)));
    if (Integer.parseInt(sp.getProperty("index").trim()) != index) {
      throw new IllegalArgumentException("the SLH-DSA key file is for index " + sp.getProperty("index"));
    }
    final SealScheme slh = SealSchemes.SLH_DSA_128S;
    final SealScheme.PrivateHandle ssk =
        slh.parsePrivateKey(hex(sp.getProperty("sk"))).orElseThrow(
            () -> new IllegalArgumentException("the SLH-DSA key does not parse"));
    final byte[] slhPub = hex(need(o, "slh-pub"));
    final byte[] slhPop =
        slh.sign(ssk, PqRegistryV3.popMessage(chain, bind, count, index, id, slh.wireId(), slhPub).toArrayUnsafe())
            .orElseThrow();
    if (!slh.verifyRaw(slhPub, PqRegistryV3.popMessage(chain, bind, count, index, id, slh.wireId(), slhPub).toArrayUnsafe(), slhPop)) {
      throw new IllegalStateException("the SLH-DSA key file does not match the public key given; refusing");
    }
    // the ECDSA validator key: signs the link from its address to the row
    final SignatureAlgorithm ec = SignatureAlgorithmFactory.getInstance();
    final String ecHex = Files.readString(Path.of(need(o, "ecdsa-key-file")), StandardCharsets.UTF_8).trim();
    final SECPPrivateKey ecsk = ec.createPrivateKey(Bytes32.fromHexString(ecHex));
    final KeyPair kp = ec.createKeyPair(ecsk);
    final byte[] addr = Util.publicKeyToAddress(kp.getPublicKey()).getBytes().toArrayUnsafe();
    final TreeMap<Integer, PqRegistryV3.Key> keys = new TreeMap<>();
    keys.put(SealSchemes.FALCON_512.wireId() & 0xff, new PqRegistryV3.Key(SealSchemes.FALCON_512, falconStd, falconPop));
    keys.put(slh.wireId() & 0xff, new PqRegistryV3.Key(slh, slhPub, slhPop));
    final byte[] transport = o.containsKey("transport") ? addr : null;
    final Bytes32 rh =
        PqRegistryV3.rowHash(chain, bind, count, new PqRegistryV3.Row(index, id, keys, transport, Map.of(), null, null));
    final byte[] claim = ec.sign(PqRegistryV3.claimDigest(chain, rh), kp).encodedBytes().toArrayUnsafe();
    final ObjectNode row = M.createObjectNode();
    row.put("id", hx(id));
    row.putObject("keys").put("falcon-512", hx(falconStd)).put("slh-dsa-sha2-128s", hx(slhPub));
    row.putObject("pop").put("falcon-512", hx(falconPop)).put("slh-dsa-sha2-128s", hx(slhPop));
    if (transport != null) {
      row.putObject("transport").put("secp256k1Address", hx(transport));
    }
    row.putObject("ecdsa").put("addr", hx(addr)).put("claim", hx(claim));
    // AIP-22 stage 3b: a rotation - EACH old key of the row signs the new row's hash (AERE-PQ-ROTATE-3); the loader requires
    // one signature per scheme the previous epoch bound, by exactly that previous key
    if (o.containsKey("old-falcon-key") || o.containsKey("old-slh-key")) {
      final Bytes32 rot = PqRegistryV3.rotateMessage(rh);
      final Properties of = new Properties();
      of.load(new StringReader(Files.readString(Path.of(need(o, "old-falcon-key")), StandardCharsets.UTF_8)));
      final FalconPrivateKeyParameters oldF =
          new FalconPrivateKeyParameters(
              FalconParameters.falcon_512, hex(of.getProperty("f")), hex(of.getProperty("g")),
              hex(of.getProperty("F")), hex(of.getProperty("pk")));
      final Properties os = new Properties();
      os.load(new StringReader(Files.readString(Path.of(need(o, "old-slh-key")), StandardCharsets.UTF_8)));
      final SealScheme.PrivateHandle oldS =
          slh.parsePrivateKey(hex(os.getProperty("sk"))).orElseThrow(
              () -> new IllegalArgumentException("the old SLH-DSA key does not parse"));
      row.putObject("rotation")
          .put("falcon-512", hx(falconSign(oldF, rot)))
          .put("slh-dsa-sha2-128s", hx(slh.sign(oldS, rot.toArrayUnsafe()).orElseThrow()));
    }
    final ObjectNode out = M.createObjectNode();
    out.put("index", index);
    out.set("row", row);
    System.out.println(M.writeValueAsString(out));
  }

  private static void assemble(final Map<String, String> o, final List<String> files) throws IOException {
    final long chain = Long.parseLong(need(o, "chain-id"));
    final long bind = Long.parseLong(need(o, "bind"));
    final int count = Integer.parseInt(need(o, "count"));
    final List<String> required = Arrays.asList(o.getOrDefault("required", "falcon-512").split(","));
    final ObjectNode m = M.createObjectNode();
    m.put("formatVersion", PqRegistryV3.FORMAT_VERSION);
    m.put("chainId", chain);
    m.put("bindHeight", bind);
    m.put("count", count);
    for (final String f : files) {
      final JsonNode r = M.readTree(Files.readString(Path.of(f), StandardCharsets.UTF_8));
      m.set(Integer.toString(r.get("index").asInt()), r.get("row"));
    }
    // AIP-22 stage 3b: an epoch after the switch epoch is loaded AGAINST the one before it (--previous), so every rotation it
    // carries is verified; the switch epoch itself (no --previous) must carry every ecdsa link
    PqRegistryV3.Registry previous = null;
    if (o.containsKey("previous")) {
      final JsonNode pj = M.readTree(Files.readString(Path.of(o.get("previous")), StandardCharsets.UTF_8));
      previous = PqRegistryV3.load(pj, chain, required, null, true);
    }
    final PqRegistryV3.Registry reg = PqRegistryV3.load(m, chain, required, previous, previous == null);
    m.put("registryHash", reg.hash().toHexString());
    System.out.println(M.writeValueAsString(m));
    System.err.println("registryHash " + reg.hash().toHexString() + " (" + count + " rows, bound at " + bind + ")");
  }

  private static byte[] falconSign(final FalconPrivateKeyParameters sk, final Bytes32 message) {
    return ((FalconSealScheme) SealSchemes.FALCON_512)
        .signWithParams(sk, message.toArrayUnsafe())
        .orElseThrow(() -> new IllegalStateException("the Falcon key did not sign"));
  }

  private static String need(final Map<String, String> o, final String k) {
    final String v = o.get(k);
    if (v == null) {
      throw new IllegalArgumentException("missing --" + k);
    }
    return v;
  }

  private static byte[] hex(final String s) {
    return Bytes.fromHexStringLenient(s.trim()).toArrayUnsafe();
  }

  private static String hx(final byte[] b) {
    final StringBuilder sb = new StringBuilder("0x");
    for (final byte x : b) {
      sb.append(String.format(Locale.ROOT, "%02x", x & 0xff));
    }
    return sb.toString();
  }

  private static void usage() {
    System.err.println("usage: PqRegistryV3Tool row|assemble ... (see the class comment)");
  }
}
