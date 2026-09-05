/*
 * AERE crypto-agility, step 3: the hybrid signer registry.
 *
 * WHY. The live registry format holds ONE Falcon key per validator index (896-byte h, plus the
 * 20-byte address). The founder-approved hybrid (2026-08-07, option 3) needs a registry that can
 * hold a key PER SCHEME per validator, so a certificate can carry Falcon and SLH-DSA seals from
 * the same validator and each can be checked against its own key.
 *
 * FORMAT (properties):
 *     formatVersion=hybrid-1
 *     chainId=<decimal>
 *     count=<decimal>
 *     <i>.addr=<20-byte hex>                     mandatory for every index 0..count-1
 *     <i>.key.<schemeId>=<hex>                   at least one per index; schemeId from SealSchemes
 *
 * STRICTNESS, learned the expensive way (blocante_armare 2026-08-06: "a mistyped comma boots
 * the node DISARMED"): every deviation REFUSES the whole registry loudly - unknown scheme suffix,
 * wrong key length for its scheme, a hole in the index sequence, a count that disagrees, a
 * missing address, duplicate keys. A registry that loads "partially" is a node that validates
 * differently from its peers without knowing it.
 *
 * NO REAL KEYS. This class never generates anything. Real hybrid validator keys require the
 * founder-approved ceremony; tests feed it throwaway pairs from SealScheme.generate.
 */
package org.hyperledger.besu.consensus.common.bft;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.NavigableMap;
import java.util.Properties;
import java.util.TreeMap;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.hyperledger.besu.crypto.Hash;

/** The scheme-aware validator key registry for the hybrid certificate. Immutable once loaded. */
public final class HybridSignerRegistry {

  /** The exact format marker this loader accepts. */
  public static final String FORMAT_VERSION = "hybrid-1";

  /** Canonical-hash domain. Distinct from AERE-PQ-REGISTRY-1/-2 (the Falcon-only registry hash
   * family in PqRegistryHash), so a hybrid registry hash can never be mistaken for a v1/v2 one. */
  public static final String HASH_DOMAIN = "AERE-PQ-HYBRID-REGISTRY-1";

  private final long chainId;
  // index -> (schemeId -> key bytes); TreeMap so iteration is canonical by index
  private final NavigableMap<Integer, Map<String, byte[]>> keys;
  private final Map<Integer, byte[]> addresses;

  private HybridSignerRegistry(
      final long chainId,
      final NavigableMap<Integer, Map<String, byte[]>> keys,
      final Map<Integer, byte[]> addresses) {
    this.chainId = chainId;
    this.keys = keys;
    this.addresses = addresses;
  }

  /** Load from a properties file on disk. Refuses loudly, never partially. */
  public static HybridSignerRegistry load(final Path file) throws IOException {
    final Properties p = new Properties();
    try (InputStream in = Files.newInputStream(file)) {
      p.load(in);
    }
    return fromProperties(p, file.toString());
  }

  /** Load from already-parsed properties. {@code source} names the origin for error messages. */
  public static HybridSignerRegistry fromProperties(final Properties p, final String source) {
    final String format = p.getProperty("formatVersion");
    if (!FORMAT_VERSION.equals(format)) {
      throw new IllegalArgumentException(
          "AERE PQ HIBRID: " + source + " declares formatVersion=" + format
              + ", this loader accepts only " + FORMAT_VERSION);
    }
    final long chainId = parseLong(p.getProperty("chainId"), "chainId", source);
    final int count = (int) parseLong(p.getProperty("count"), "count", source);
    if (count <= 0 || count > 1024) {
      throw new IllegalArgumentException(
          "AERE PQ HIBRID: " + source + " has count=" + count + ", outside (0, 1024]");
    }

    final NavigableMap<Integer, Map<String, byte[]>> keys = new TreeMap<>();
    final Map<Integer, byte[]> addresses = new HashMap<>();

    for (final String name : p.stringPropertyNames()) {
      if (name.equals("formatVersion") || name.equals("chainId") || name.equals("count")) {
        continue;
      }
      final int dot = name.indexOf('.');
      if (dot <= 0) {
        throw new IllegalArgumentException(
            "AERE PQ HIBRID: " + source + " carries unrecognised entry '" + name + "'");
      }
      final int index = parseIndex(name.substring(0, dot), name, source);
      final String rest = name.substring(dot + 1);
      final byte[] value = decodeHex(p.getProperty(name), name, source);

      if (rest.equals("addr")) {
        if (value.length != 20) {
          throw new IllegalArgumentException(
              "AERE PQ HIBRID: " + source + " entry '" + name + "' is " + value.length
                  + " bytes, an address must be exactly 20");
        }
        if (addresses.put(index, value) != null) {
          throw new IllegalArgumentException(
              "AERE PQ HIBRID: " + source + " repeats address for index " + index);
        }
      } else if (rest.startsWith("key.")) {
        final String schemeId = rest.substring("key.".length());
        final SealScheme scheme =
            SealSchemes.byId(schemeId)
                .orElseThrow(
                    () ->
                        new IllegalArgumentException(
                            "AERE PQ HIBRID: " + source + " entry '" + name
                                + "' names UNKNOWN scheme '" + schemeId
                                + "' - refusing the whole registry, an unknown scheme must be loud"));
        if (value.length != scheme.publicKeyLength()) {
          throw new IllegalArgumentException(
              "AERE PQ HIBRID: " + source + " entry '" + name + "' is " + value.length
                  + " bytes, scheme " + schemeId + " keys are exactly "
                  + scheme.publicKeyLength());
        }
        if (scheme.parsePublicKey(value).isEmpty()) {
          throw new IllegalArgumentException(
              "AERE PQ HIBRID: " + source + " entry '" + name
                  + "' does not parse as a " + schemeId + " public key");
        }
        final Map<String, byte[]> perScheme = keys.computeIfAbsent(index, i -> new TreeMap<>());
        if (perScheme.put(schemeId, value) != null) {
          throw new IllegalArgumentException(
              "AERE PQ HIBRID: " + source + " repeats key for index " + index
                  + " scheme " + schemeId);
        }
      } else {
        throw new IllegalArgumentException(
            "AERE PQ HIBRID: " + source + " carries unrecognised entry '" + name + "'");
      }
    }

    // completeness: every index 0..count-1 present, with an address and at least one key
    for (int i = 0; i < count; i++) {
      if (!addresses.containsKey(i)) {
        throw new IllegalArgumentException(
            "AERE PQ HIBRID: " + source + " is missing " + i + ".addr (count says " + count + ")");
      }
      if (!keys.containsKey(i) || keys.get(i).isEmpty()) {
        throw new IllegalArgumentException(
            "AERE PQ HIBRID: " + source + " has no key at all for index " + i);
      }
    }
    if (addresses.size() != count || keys.size() != count) {
      throw new IllegalArgumentException(
          "AERE PQ HIBRID: " + source + " carries entries beyond count=" + count
              + " (addresses " + addresses.size() + ", key rows " + keys.size() + ")");
    }

    return new HybridSignerRegistry(chainId, keys, addresses);
  }

  /** The chain this registry binds to. */
  public long chainId() {
    return chainId;
  }

  /** How many validator indices the registry holds. */
  public int size() {
    return keys.size();
  }

  /** The key of {@code index} under {@code schemeId}, if that validator has one. */
  public Optional<byte[]> publicKey(final int index, final String schemeId) {
    final Map<String, byte[]> perScheme = keys.get(index);
    if (perScheme == null) {
      return Optional.empty();
    }
    final byte[] exact = perScheme.get(schemeId);
    if (exact != null) {
      return Optional.of(exact.clone());
    }
    // D-325 (2026-09-03): a registry written with an ALIAS of a scheme id ("slh-dsa-128s") answers a
    // lookup by the canonical id ("slh-dsa-sha2-128s") and the other way round. Stored names are
    // kept as written so the registry's canonical hash does not move under a file that did not.
    final String wanted = canonicalId(schemeId);
    for (final Map.Entry<String, byte[]> e : perScheme.entrySet()) {
      if (canonicalId(e.getKey()).equals(wanted)) {
        return Optional.of(e.getValue().clone());
      }
    }
    return Optional.empty();
  }

  private static String canonicalId(final String schemeId) {
    return SealSchemes.byId(schemeId).map(SealScheme::id).orElse(schemeId);
  }

  /** The 20-byte address bound to {@code index}, or empty. */
  public Optional<byte[]> address(final int index) {
    return Optional.ofNullable(addresses.get(index)).map(byte[]::clone);
  }

  /** How many indices hold a key under {@code schemeId}. The arming gate for a scheme asks this:
   * arming a K-of-N threshold under a scheme with coverage below K would be a chain stop. */
  public int coverage(final String schemeId) {
    final String wanted = canonicalId(schemeId);
    return (int)
        keys.values().stream()
            .filter(m -> m.keySet().stream().anyMatch(k -> canonicalId(k).equals(wanted)))
            .count();
  }

  /** The canonical hash: domain || chainId || count || per index asc: index, addr, schemeCount,
   * then per scheme in id order: idLen, idBytes, keyLen, key. Length-prefixed throughout, keccak
   * over the whole, same discipline as PqRegistryHash. */
  public Bytes32 canonicalHash() {
    final java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
    writeAll(out, HASH_DOMAIN.getBytes(StandardCharsets.US_ASCII));
    writeAll(out, uint64be(chainId));
    writeAll(out, uint32be(keys.size()));
    for (final Map.Entry<Integer, Map<String, byte[]>> row : keys.entrySet()) {
      writeAll(out, uint32be(row.getKey()));
      writeAll(out, addresses.get(row.getKey()));
      writeAll(out, uint32be(row.getValue().size()));
      for (final Map.Entry<String, byte[]> k : row.getValue().entrySet()) {
        final byte[] id = k.getKey().getBytes(StandardCharsets.US_ASCII);
        writeAll(out, uint32be(id.length));
        writeAll(out, id);
        writeAll(out, uint32be(k.getValue().length));
        writeAll(out, k.getValue());
      }
    }
    return Hash.keccak256(Bytes.wrap(out.toByteArray()));
  }

  /** The schemes present for {@code index}, in canonical id order. */
  public List<String> schemesOf(final int index) {
    final Map<String, byte[]> perScheme = keys.get(index);
    return perScheme == null ? List.of() : new ArrayList<>(perScheme.keySet());
  }

  // ------------------------------------------------------------------------------- helpers

  private static long parseLong(final String raw, final String field, final String source) {
    if (raw == null || raw.isBlank()) {
      throw new IllegalArgumentException("AERE PQ HIBRID: " + source + " is missing " + field);
    }
    try {
      return Long.parseLong(raw.trim());
    } catch (final NumberFormatException e) {
      throw new IllegalArgumentException(
          "AERE PQ HIBRID: " + source + " field " + field + " is not a number: '" + raw + "'");
    }
  }

  private static int parseIndex(final String raw, final String entry, final String source) {
    try {
      final int i = Integer.parseInt(raw);
      if (i < 0) {
        throw new NumberFormatException("negative");
      }
      return i;
    } catch (final NumberFormatException e) {
      throw new IllegalArgumentException(
          "AERE PQ HIBRID: " + source + " entry '" + entry + "' has a bad index '" + raw + "'");
    }
  }

  private static byte[] decodeHex(final String raw, final String entry, final String source) {
    if (raw == null || raw.isBlank()) {
      throw new IllegalArgumentException(
          "AERE PQ HIBRID: " + source + " entry '" + entry + "' is empty");
    }
    try {
      return Bytes.fromHexStringLenient(raw.trim()).toArray();
    } catch (final RuntimeException e) {
      throw new IllegalArgumentException(
          "AERE PQ HIBRID: " + source + " entry '" + entry + "' is not hex: " + e.getMessage());
    }
  }

  private static void writeAll(final java.io.ByteArrayOutputStream out, final byte[] b) {
    out.write(b, 0, b.length);
  }

  private static byte[] uint32be(final long v) {
    return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
  }

  private static byte[] uint64be(final long v) {
    final byte[] b = new byte[8];
    for (int i = 0; i < 8; i++) {
      b[i] = (byte) (v >>> (8 * (7 - i)));
    }
    return b;
  }
}
