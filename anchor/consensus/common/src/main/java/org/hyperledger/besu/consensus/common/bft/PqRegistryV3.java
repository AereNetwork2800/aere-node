/*
 * AERE AIP-22 stage 3: the validator registry v3 (post-quantum identity).
 *
 * WHAT IT IS. One registry epoch as a JSON manifest: rows keyed "0".."count-1" plus formatVersion 3,
 * chainId, bindHeight and count at top level. Each row names a validator by a 20-byte `id` derived
 * from its Falcon-512 key (AIP-22 section 3.1, the AIP-20 sender derivation with alg id 0x20):
 *
 *   id = keccak256(0x50 || 0x20 || falcon512_public_key_897)[12:32]
 *
 * and binds to it one public key per seal scheme, each with a proof of possession. The id is taken
 * at the first registration and KEPT through key rotations: a later epoch may change a row's keys
 * only with a rotation signature by EVERY key the previous epoch bound to that id. The `ecdsa`
 * field ({addr, claim}) is the verifiable link from a classical validator address to the id, and is
 * required in the epoch that performs the switch at H_id. `transport` names the RLPx node key a
 * validator's client uses, for the peer-forwarding predicate (AIP-22 section 3.4).
 *
 * THE CANONICAL FORMS, pinned here and in the conformance vectors (AIP-22 section 3.2 names them;
 * this class is where their bytes are fixed, and the Nethermind port and the public JS tool must
 * produce the same bytes from the same vector files):
 *
 *   row pre-image  = "AERE-PQ-ROW-3" || u8(3) || u64be(chainId) || u64be(bindHeight) || u32be(count)
 *                    || u32be(index) || id(20) || u8(nKeys)
 *                    || for each key in ascending wire id: u8(wireId) || u32be(len pk) || pk
 *                                                          || u32be(len pop) || pop
 *                    || u8(hasTransport) [|| transport(20)]
 *   row hash       = keccak256(row pre-image)            (rotation and ecdsa are NOT in it)
 *   Merkle root    = binary tree over the row hashes in index order; node = keccak256(0x01 || l || r);
 *                    an odd node at any level is paired with itself; one row: the root is its hash
 *   registry hash  = keccak256("AERE-PQ-REGISTRY-3" || u64be(chainId) || u64be(bindHeight)
 *                    || u32be(count) || root)
 *   pop message    = keccak256("AERE-PQ-POP-3" || u8(3) || u64be(chainId) || u64be(bindHeight)
 *                    || u32be(count) || u32be(index) || id(20) || u8(wireId) || u32be(len pk) || pk)
 *   rotate message = keccak256("AERE-PQ-ROTATE-3" || new row hash)
 *   claim digest   = keccak256(0x19 || 0x00 || context || new row hash), context = the low 20 bytes
 *                    of keccak256("AERE-PQ-CLAIM-1" || u64be(chainId)), the EIP-191 envelope of v2
 *
 * The public key in the pre-images is the STANDARD encoding: Falcon-512 897 bytes (header 0x09 +
 * the 896-byte h polynomial the v1/v2 registries store), SLH-DSA-SHA2-128s 32 bytes. Every field
 * of the pop message earns its place for the reason given in PqRegistryBinding (domain tag against
 * seal replay, key in the message against Falcon's missing exclusive ownership, chainId, index,
 * bindHeight and count against lifting and truncation); the wire id keeps one scheme's proof from
 * standing in for another's. The Merkle node tag 0x01 keeps an inner node from ever being read as
 * a row hash, and the count bound into the registry hash keeps a duplicated odd leaf from making a
 * tree of count+1 rows hash like one of count.
 *
 * LOADING IS STRICT, as for v1/v2: an ambiguous or incomplete file REFUSES with a named code, never
 * hashes. Refusal codes AERE-PQC-REG3-01..16, listed at {@link Code}.
 *
 * WHAT IT DOES NOT DO (stated): it does not wire the ids into QBFT (the set translation at H_id,
 * message authorship, coinbase, votes and peer forwarding are later parts of stage 3), and it
 * does not pin the registry hash on chain (the anchor-contract slot or genesis pqRegistryHash
 * does that, as today; {@link #loadPinned} compares against the pinned value).
 */
package org.hyperledger.besu.consensus.common.bft;

import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.digests.KeccakDigest;

/** The v3 validator registry: canonical forms, strict loader, Merkle membership. */
public final class PqRegistryV3 {

  /** Format version of this registry. */
  public static final int FORMAT_VERSION = 3;

  /** Domain tag of the row pre-image. */
  public static final String DOMAIN_ROW = "AERE-PQ-ROW-3";

  /** Domain tag of the registry hash. */
  public static final String DOMAIN_REGISTRY = "AERE-PQ-REGISTRY-3";

  /** Domain tag of the proof-of-possession message. */
  public static final String DOMAIN_POP = "AERE-PQ-POP-3";

  /** Domain tag of the rotation message. */
  public static final String DOMAIN_ROTATE = "AERE-PQ-ROTATE-3";

  /** Tag byte of an inner Merkle node. */
  public static final byte MERKLE_NODE_TAG = 0x01;

  /** First byte of the id pre-image: the AIP-20 transaction type. */
  public static final byte ID_TX_TYPE = 0x50;

  /** Second byte of the id pre-image: the algorithm id AIP-20 reserves for Falcon-512. */
  public static final byte ID_ALG_FALCON_512 = 0x20;

  /** Header byte of the standard Falcon-512 public key encoding. */
  public static final byte FALCON_512_PK_HEADER = 0x09;

  /** Standard Falcon-512 public key length (header + 896-byte h). */
  public static final int FALCON_512_PK_LENGTH = 897;

  private static final int ECDSA_SIGNATURE_LENGTH = 65;

  /** The named refusals of the strict loader. */
  public enum Code {
    /** formatVersion missing or not 3. */
    REG3_01_FORMAT("AERE-PQC-REG3-01"),
    /** chainId missing or not the node's chain. */
    REG3_02_CHAIN("AERE-PQC-REG3-02"),
    /** count missing, rows not exactly "0".."count-1", or an unknown top-level or row field. */
    REG3_03_SHAPE("AERE-PQC-REG3-03"),
    /** id missing, not hex, or not 20 bytes. */
    REG3_04_ID("AERE-PQC-REG3-04"),
    /** a key names a scheme this build does not know. */
    REG3_05_UNKNOWN_SCHEME("AERE-PQC-REG3-05"),
    /** a scheme the schedule requires has no key on a row. */
    REG3_06_REQUIRED_SCHEME("AERE-PQC-REG3-06"),
    /** a public key is not in its scheme's standard encoding. */
    REG3_07_KEY_ENCODING("AERE-PQC-REG3-07"),
    /** a proof of possession is missing or does not verify. */
    REG3_08_POP("AERE-PQC-REG3-08"),
    /** a NEW id is not the derivation of the row's Falcon-512 key. */
    REG3_09_ID_DERIVATION("AERE-PQC-REG3-09"),
    /** two rows carry the same id. */
    REG3_10_DUPLICATE_ID("AERE-PQC-REG3-10"),
    /** two rows carry the same public key. */
    REG3_11_DUPLICATE_KEY("AERE-PQC-REG3-11"),
    /** a changed row lacks a verifying rotation signature by every previous key of its id. */
    REG3_12_ROTATION_MISSING("AERE-PQC-REG3-12"),
    /** a rotation is present where none belongs (unchanged row, or a new id). */
    REG3_13_ROTATION_UNEXPECTED("AERE-PQC-REG3-13"),
    /** the ecdsa link is required and missing, does not recover to its address, or repeats one. */
    REG3_14_ECDSA("AERE-PQC-REG3-14"),
    /** transport is malformed. */
    REG3_15_TRANSPORT("AERE-PQC-REG3-15"),
    /** the computed registry hash is not the pinned (or the file's own declared) hash. */
    REG3_16_HASH("AERE-PQC-REG3-16");

    private final String text;

    Code(final String text) {
      this.text = text;
    }

    /**
     * The refusal code as printed.
     *
     * @return e.g. AERE-PQC-REG3-08
     */
    public String text() {
      return text;
    }
  }

  /** A refusal of the strict loader, carrying its named code. */
  public static final class RegistryV3Exception extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** The named refusal. */
    private final transient Code code;

    /**
     * A refusal.
     *
     * @param code the named code
     * @param message what was wrong, in words
     */
    public RegistryV3Exception(final Code code, final String message) {
      super(code.text() + ": " + message);
      this.code = code;
    }

    /**
     * The named code.
     *
     * @return the code
     */
    public Code code() {
      return code;
    }
  }

  /**
   * One key of a row.
   *
   * @param scheme the seal scheme
   * @param publicKey the standard encoding (Falcon-512 897 bytes, SLH-DSA-SHA2-128s 32 bytes)
   * @param pop the proof of possession by that key
   */
  public record Key(SealScheme scheme, byte[] publicKey, byte[] pop) {}

  /**
   * One row.
   *
   * @param index the row index
   * @param id the 20-byte validator id
   * @param keys the keys by wire id, ascending
   * @param transport the RLPx node-key address, or null
   * @param rotation scheme id to rotation signature (by the previous epoch's key of that scheme)
   * @param ecdsaAddress the classical validator address, or null
   * @param ecdsaClaim the EIP-191 claim by that address over the row hash, or null
   */
  public record Row(
      int index,
      byte[] id,
      TreeMap<Integer, Key> keys,
      byte[] transport,
      Map<String, byte[]> rotation,
      byte[] ecdsaAddress,
      byte[] ecdsaClaim) {

    /**
     * The key of a scheme on this row.
     *
     * @param schemeId e.g. "falcon-512"
     * @return the key, if the row carries one
     */
    public Optional<Key> key(final String schemeId) {
      for (final Key k : keys.values()) {
        if (k.scheme().id().equals(schemeId)) {
          return Optional.of(k);
        }
      }
      return Optional.empty();
    }
  }

  /**
   * A loaded, verified epoch.
   *
   * @param chainId the chain
   * @param bindHeight the activation height of this epoch
   * @param count the number of rows
   * @param rows the rows in index order
   * @param rowHashes the row hashes in index order
   * @param root the Merkle root over the row hashes
   * @param hash the registry hash (what the chain pins)
   */
  public record Registry(
      long chainId,
      long bindHeight,
      int count,
      List<Row> rows,
      List<Bytes32> rowHashes,
      Bytes32 root,
      Bytes32 hash) {

    /**
     * The row of an id.
     *
     * @param id the 20-byte id
     * @return the row, if the id is registered in this epoch
     */
    public Optional<Row> rowOf(final byte[] id) {
      for (final Row r : rows) {
        if (Arrays.equals(r.id(), id)) {
          return Optional.of(r);
        }
      }
      return Optional.empty();
    }

    /**
     * The row whose ecdsa link names this classical address.
     *
     * @param address the 20-byte address
     * @return the row, if one links it
     */
    public Optional<Row> rowOfEcdsa(final byte[] address) {
      for (final Row r : rows) {
        if (r.ecdsaAddress() != null && Arrays.equals(r.ecdsaAddress(), address)) {
          return Optional.of(r);
        }
      }
      return Optional.empty();
    }
  }

  private PqRegistryV3() {}

  // =============================================================================================
  // Canonical forms
  // =============================================================================================

  /**
   * The validator id of a Falcon-512 key (AIP-22 section 3.1).
   *
   * @param falconStandard897 the 897-byte standard encoding
   * @return the 20-byte id
   */
  public static byte[] idOf(final byte[] falconStandard897) {
    final byte[] in = new byte[2 + falconStandard897.length];
    in[0] = ID_TX_TYPE;
    in[1] = ID_ALG_FALCON_512;
    System.arraycopy(falconStandard897, 0, in, 2, falconStandard897.length);
    return Arrays.copyOfRange(keccak(in), 12, 32);
  }

  /**
   * The message a row key signs to prove possession.
   *
   * @param chainId the chain
   * @param bindHeight the epoch's activation height
   * @param count the number of rows
   * @param index the row index
   * @param id the row id
   * @param wireId the scheme wire id
   * @param publicKey the standard encoding of the key
   * @return the 32-byte message
   */
  public static Bytes32 popMessage(
      final long chainId,
      final long bindHeight,
      final int count,
      final int index,
      final byte[] id,
      final byte wireId,
      final byte[] publicKey) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeAll(out, DOMAIN_POP.getBytes(StandardCharsets.US_ASCII));
    out.write(FORMAT_VERSION);
    writeAll(out, uint64be(chainId));
    writeAll(out, uint64be(bindHeight));
    writeAll(out, uint32be(count));
    writeAll(out, uint32be(index));
    writeAll(out, id);
    out.write(wireId);
    writeAll(out, uint32be(publicKey.length));
    writeAll(out, publicKey);
    return Bytes32.wrap(keccak(out.toByteArray()));
  }

  /**
   * The canonical pre-image of a row (without rotation and ecdsa).
   *
   * @param chainId the chain
   * @param bindHeight the epoch's activation height
   * @param count the number of rows
   * @param row the row
   * @return the pre-image
   */
  public static byte[] rowPreimage(
      final long chainId, final long bindHeight, final int count, final Row row) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeAll(out, DOMAIN_ROW.getBytes(StandardCharsets.US_ASCII));
    out.write(FORMAT_VERSION);
    writeAll(out, uint64be(chainId));
    writeAll(out, uint64be(bindHeight));
    writeAll(out, uint32be(count));
    writeAll(out, uint32be(row.index()));
    writeAll(out, row.id());
    out.write(row.keys().size());
    for (final Map.Entry<Integer, Key> e : row.keys().entrySet()) {
      out.write(e.getKey());
      writeAll(out, uint32be(e.getValue().publicKey().length));
      writeAll(out, e.getValue().publicKey());
      writeAll(out, uint32be(e.getValue().pop().length));
      writeAll(out, e.getValue().pop());
    }
    if (row.transport() == null) {
      out.write(0);
    } else {
      out.write(1);
      writeAll(out, row.transport());
    }
    return out.toByteArray();
  }

  /**
   * The row hash.
   *
   * @param chainId the chain
   * @param bindHeight the epoch's activation height
   * @param count the number of rows
   * @param row the row
   * @return keccak256 of the row pre-image
   */
  public static Bytes32 rowHash(
      final long chainId, final long bindHeight, final int count, final Row row) {
    return Bytes32.wrap(keccak(rowPreimage(chainId, bindHeight, count, row)));
  }

  /**
   * The Merkle root over row hashes in index order.
   *
   * @param leaves the row hashes
   * @return the root
   */
  public static Bytes32 merkleRoot(final List<Bytes32> leaves) {
    if (leaves.isEmpty()) {
      throw new IllegalArgumentException("a registry has at least one row");
    }
    List<Bytes32> level = leaves;
    while (level.size() > 1) {
      final List<Bytes32> next = new ArrayList<>();
      for (int i = 0; i < level.size(); i += 2) {
        final Bytes32 l = level.get(i);
        final Bytes32 r = i + 1 < level.size() ? level.get(i + 1) : l;
        next.add(node(l, r));
      }
      level = next;
    }
    return level.get(0);
  }

  /**
   * The sibling path of one leaf, bottom-up.
   *
   * @param leaves the row hashes
   * @param index the leaf index
   * @return the siblings from the leaf level up
   */
  public static List<Bytes32> merkleProof(final List<Bytes32> leaves, final int index) {
    if (index < 0 || index >= leaves.size()) {
      throw new IllegalArgumentException("index " + index + " is not a row of " + leaves.size());
    }
    final List<Bytes32> proof = new ArrayList<>();
    List<Bytes32> level = leaves;
    int i = index;
    while (level.size() > 1) {
      final int sib = (i % 2 == 0) ? i + 1 : i - 1;
      proof.add(sib < level.size() ? level.get(sib) : level.get(i));
      final List<Bytes32> next = new ArrayList<>();
      for (int j = 0; j < level.size(); j += 2) {
        final Bytes32 l = level.get(j);
        final Bytes32 r = j + 1 < level.size() ? level.get(j + 1) : l;
        next.add(node(l, r));
      }
      level = next;
      i /= 2;
    }
    return proof;
  }

  /**
   * Checks a membership proof. The index MUST be below count: with the odd leaf paired with
   * itself, a path for index == count would otherwise verify against a count-row tree.
   *
   * @param leaf the row hash
   * @param index the claimed index
   * @param count the number of rows
   * @param proof the siblings, bottom-up
   * @param root the root
   * @return whether the leaf is row {@code index} of the tree with that root
   */
  public static boolean verifyMerkleProof(
      final Bytes32 leaf,
      final int index,
      final int count,
      final List<Bytes32> proof,
      final Bytes32 root) {
    if (index < 0 || index >= count || count < 1) {
      return false;
    }
    int depth = 0;
    for (int n = count; n > 1; n = (n + 1) / 2) {
      depth++;
    }
    if (proof.size() != depth) {
      return false;
    }
    Bytes32 acc = leaf;
    int i = index;
    for (final Bytes32 sib : proof) {
      acc = (i % 2 == 0) ? node(acc, sib) : node(sib, acc);
      i /= 2;
    }
    return acc.equals(root);
  }

  /**
   * The registry hash the chain pins.
   *
   * @param chainId the chain
   * @param bindHeight the epoch's activation height
   * @param count the number of rows
   * @param root the Merkle root
   * @return the hash
   */
  public static Bytes32 registryHash(
      final long chainId, final long bindHeight, final int count, final Bytes32 root) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeAll(out, DOMAIN_REGISTRY.getBytes(StandardCharsets.US_ASCII));
    writeAll(out, uint64be(chainId));
    writeAll(out, uint64be(bindHeight));
    writeAll(out, uint32be(count));
    writeAll(out, root.toArrayUnsafe());
    return Bytes32.wrap(keccak(out.toByteArray()));
  }

  /**
   * The message every previous key of an id signs to authorise a changed row.
   *
   * @param newRowHash the hash of the new row
   * @return the 32-byte message
   */
  public static Bytes32 rotateMessage(final Bytes32 newRowHash) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeAll(out, DOMAIN_ROTATE.getBytes(StandardCharsets.US_ASCII));
    writeAll(out, newRowHash.toArrayUnsafe());
    return Bytes32.wrap(keccak(out.toByteArray()));
  }

  /**
   * The digest the classical validator key signs to link its address to the row.
   *
   * @param chainId the chain
   * @param rowHash the row hash
   * @return the EIP-191 version-0 digest
   */
  public static Bytes32 claimDigest(final long chainId, final Bytes32 rowHash) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(0x19);
    out.write(0x00);
    writeAll(out, PqRegistryBinding.claimContext(chainId));
    writeAll(out, rowHash.toArrayUnsafe());
    return Bytes32.wrap(keccak(out.toByteArray()));
  }

  // =============================================================================================
  // The strict loader
  // =============================================================================================

  /**
   * Loads and verifies an epoch and compares its hash with the pinned one.
   *
   * @param json the manifest
   * @param chainId the node's chain
   * @param requiredSchemes the scheme ids every row must carry
   * @param previous the previous v3 epoch (for rotations), or null for the first
   * @param ecdsaRequired whether every row must carry the ecdsa link (the switch epoch)
   * @param pinnedHash the hash the chain pins
   * @return the verified epoch
   */
  public static Registry loadPinned(
      final JsonNode json,
      final long chainId,
      final List<String> requiredSchemes,
      final Registry previous,
      final boolean ecdsaRequired,
      final Bytes32 pinnedHash) {
    final Registry r = load(json, chainId, requiredSchemes, previous, ecdsaRequired);
    if (!r.hash().equals(pinnedHash)) {
      throw new RegistryV3Exception(
          Code.REG3_16_HASH,
          "the registry hashes to " + r.hash() + ", the chain pins " + pinnedHash + "; refusing");
    }
    return r;
  }

  /**
   * Loads and verifies an epoch (every proof, every uniqueness rule, every rotation).
   *
   * @param json the manifest
   * @param chainId the node's chain
   * @param requiredSchemes the scheme ids every row must carry
   * @param previous the previous v3 epoch (for rotations), or null for the first
   * @param ecdsaRequired whether every row must carry the ecdsa link
   * @return the verified epoch
   */
  public static Registry load(
      final JsonNode json,
      final long chainId,
      final List<String> requiredSchemes,
      final Registry previous,
      final boolean ecdsaRequired) {
    if (json == null || !json.isObject()) {
      throw new RegistryV3Exception(Code.REG3_03_SHAPE, "the manifest is not a JSON object");
    }
    if (!json.has("formatVersion") || json.get("formatVersion").asInt(-1) != FORMAT_VERSION
        || !json.get("formatVersion").isIntegralNumber()) {
      throw new RegistryV3Exception(Code.REG3_01_FORMAT, "formatVersion must be the number 3");
    }
    if (!json.has("chainId") || !json.get("chainId").isIntegralNumber()
        || json.get("chainId").asLong() != chainId) {
      throw new RegistryV3Exception(
          Code.REG3_02_CHAIN, "chainId must be the number " + chainId + " (this node's chain)");
    }
    if (!json.has("bindHeight") || !json.get("bindHeight").isIntegralNumber()
        || json.get("bindHeight").asLong() < 0) {
      throw new RegistryV3Exception(Code.REG3_03_SHAPE, "bindHeight must be a number >= 0");
    }
    if (!json.has("count") || !json.get("count").isIntegralNumber()
        || json.get("count").asInt() < 1) {
      throw new RegistryV3Exception(Code.REG3_03_SHAPE, "count must be a number >= 1");
    }
    final long bindHeight = json.get("bindHeight").asLong();
    final int count = json.get("count").asInt();
    final Set<String> allowedTop = new HashSet<>();
    Collections.addAll(allowedTop, "formatVersion", "chainId", "bindHeight", "count", "registryHash");
    for (int i = 0; i < count; i++) {
      allowedTop.add(Integer.toString(i));
    }
    final Iterator<String> names = json.fieldNames();
    while (names.hasNext()) {
      final String n = names.next();
      if (!allowedTop.contains(n)) {
        throw new RegistryV3Exception(
            Code.REG3_03_SHAPE,
            "unexpected top-level field '" + n + "' (rows are exactly \"0\"..\"" + (count - 1)
                + "\")");
      }
    }
    final List<Row> rows = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      final JsonNode e = json.get(Integer.toString(i));
      if (e == null || !e.isObject()) {
        throw new RegistryV3Exception(Code.REG3_03_SHAPE, "row " + i + " is missing");
      }
      rows.add(parseRow(i, e));
    }
    // required schemes, key encodings, possession proofs
    for (final Row row : rows) {
      for (final String s : requiredSchemes) {
        if (row.key(s).isEmpty()) {
          throw new RegistryV3Exception(
              Code.REG3_06_REQUIRED_SCHEME, "row " + row.index() + " has no " + s + " key");
        }
      }
      if (row.key(SealSchemes.FALCON_512.id()).isEmpty()) {
        throw new RegistryV3Exception(
            Code.REG3_06_REQUIRED_SCHEME,
            "row " + row.index() + " has no falcon-512 key; the id is derived from it");
      }
      for (final Key k : row.keys().values()) {
        final byte[] registryForm = registryForm(row.index(), k);
        final Bytes32 msg =
            popMessage(
                chainId, bindHeight, count, row.index(), row.id(), k.scheme().wireId(),
                k.publicKey());
        if (k.pop() == null || k.pop().length == 0
            || !k.scheme().verifyRaw(registryForm, msg.toArrayUnsafe(), k.pop())) {
          throw new RegistryV3Exception(
              Code.REG3_08_POP,
              "row " + row.index() + " " + k.scheme().id()
                  + ": the proof of possession does not verify for chainId=" + chainId
                  + " bindHeight=" + bindHeight + " count=" + count + " index=" + row.index());
        }
      }
    }
    // uniqueness of ids and of every public key
    final Set<Bytes> ids = new HashSet<>();
    final Set<Bytes> keys = new HashSet<>();
    for (final Row row : rows) {
      if (!ids.add(Bytes.wrap(row.id()))) {
        throw new RegistryV3Exception(
            Code.REG3_10_DUPLICATE_ID, "id 0x" + hex(row.id()) + " appears on two rows");
      }
      for (final Key k : row.keys().values()) {
        if (!keys.add(Bytes.wrap(k.publicKey()))) {
          throw new RegistryV3Exception(
              Code.REG3_11_DUPLICATE_KEY,
              "row " + row.index() + " " + k.scheme().id() + ": the key appears on another row");
        }
      }
    }
    // row hashes, then ids and rotations against the previous epoch
    final List<Bytes32> hashes = new ArrayList<>();
    for (final Row row : rows) {
      hashes.add(rowHash(chainId, bindHeight, count, row));
    }
    for (final Row row : rows) {
      final Optional<Row> prev = previous == null ? Optional.empty() : previous.rowOf(row.id());
      if (prev.isEmpty()) {
        final byte[] derived = idOf(row.key(SealSchemes.FALCON_512.id()).orElseThrow().publicKey());
        if (!Arrays.equals(derived, row.id())) {
          throw new RegistryV3Exception(
              Code.REG3_09_ID_DERIVATION,
              "row " + row.index() + ": a new id must be keccak256(0x50||0x20||falcon)[12:32] = 0x"
                  + hex(derived) + ", the row says 0x" + hex(row.id()));
        }
        if (!row.rotation().isEmpty()) {
          throw new RegistryV3Exception(
              Code.REG3_13_ROTATION_UNEXPECTED,
              "row " + row.index() + " is a new id and carries a rotation");
        }
        continue;
      }
      final boolean changed = !sameKeys(prev.get(), row);
      if (!changed) {
        if (!row.rotation().isEmpty()) {
          throw new RegistryV3Exception(
              Code.REG3_13_ROTATION_UNEXPECTED,
              "row " + row.index() + " did not change its keys and carries a rotation");
        }
        continue;
      }
      final Bytes32 rot = rotateMessage(hashes.get(row.index()));
      for (final Key old : prev.get().keys().values()) {
        final byte[] sig = row.rotation().get(old.scheme().id());
        if (sig == null
            || !old.scheme()
                .verifyRaw(registryForm(prev.get().index(), old), rot.toArrayUnsafe(), sig)) {
          throw new RegistryV3Exception(
              Code.REG3_12_ROTATION_MISSING,
              "row " + row.index() + " changed its keys; the previous " + old.scheme().id()
                  + " key of id 0x" + hex(row.id()) + " did not sign the new row (every previous"
                  + " key must)");
        }
      }
      if (row.rotation().size() != prev.get().keys().size()) {
        throw new RegistryV3Exception(
            Code.REG3_13_ROTATION_UNEXPECTED,
            "row " + row.index() + " carries a rotation signature for a scheme the previous row"
                + " did not bind");
      }
    }
    // the ecdsa link
    final Set<Bytes> ecdsa = new HashSet<>();
    for (final Row row : rows) {
      if (row.ecdsaAddress() == null) {
        if (ecdsaRequired) {
          throw new RegistryV3Exception(
              Code.REG3_14_ECDSA,
              "row " + row.index() + " has no ecdsa link; this epoch performs the switch and"
                  + " every row must carry one");
        }
        continue;
      }
      final Address rec = recover(claimDigest(chainId, hashes.get(row.index())), row.ecdsaClaim());
      if (rec == null || !Arrays.equals(rec.getBytes().toArrayUnsafe(), row.ecdsaAddress())) {
        throw new RegistryV3Exception(
            Code.REG3_14_ECDSA,
            "row " + row.index() + ": the ecdsa claim does not recover to 0x"
                + hex(row.ecdsaAddress()));
      }
      if (!ecdsa.add(Bytes.wrap(row.ecdsaAddress()))) {
        throw new RegistryV3Exception(
            Code.REG3_14_ECDSA, "row " + row.index() + ": the ecdsa address appears on two rows");
      }
    }
    final Bytes32 root = merkleRoot(hashes);
    final Bytes32 hash = registryHash(chainId, bindHeight, count, root);
    if (json.has("registryHash")) {
      final Bytes32 declared = parseBytes32(json.get("registryHash"), "registryHash");
      if (!declared.equals(hash)) {
        throw new RegistryV3Exception(
            Code.REG3_16_HASH,
            "the file declares registryHash " + declared + " and hashes to " + hash);
      }
    }
    return new Registry(
        chainId,
        bindHeight,
        count,
        Collections.unmodifiableList(rows),
        Collections.unmodifiableList(hashes),
        root,
        hash);
  }

  // =============================================================================================
  // Parsing
  // =============================================================================================

  private static Row parseRow(final int index, final JsonNode e) {
    final Set<String> allowed = Set.of("id", "keys", "pop", "rotation", "ecdsa", "transport");
    final Iterator<String> fields = e.fieldNames();
    while (fields.hasNext()) {
      final String f = fields.next();
      if (!allowed.contains(f)) {
        throw new RegistryV3Exception(
            Code.REG3_03_SHAPE, "row " + index + " has an unknown field '" + f + "'");
      }
    }
    final byte[] id = parseHex(e.get("id"), 20, Code.REG3_04_ID, "row " + index + " id");
    final JsonNode keysNode = e.get("keys");
    final JsonNode popNode = e.get("pop");
    if (keysNode == null || !keysNode.isObject() || keysNode.size() == 0) {
      throw new RegistryV3Exception(Code.REG3_03_SHAPE, "row " + index + " has no keys");
    }
    if (popNode == null || !popNode.isObject()) {
      throw new RegistryV3Exception(Code.REG3_08_POP, "row " + index + " has no pop object");
    }
    final TreeMap<Integer, Key> keys = new TreeMap<>();
    final Iterator<Map.Entry<String, JsonNode>> it = keysNode.fields();
    while (it.hasNext()) {
      final Map.Entry<String, JsonNode> k = it.next();
      final SealScheme scheme =
          SealSchemes.byId(k.getKey())
              .orElseThrow(
                  () ->
                      new RegistryV3Exception(
                          Code.REG3_05_UNKNOWN_SCHEME,
                          "row " + index + " names the unknown scheme '" + k.getKey() + "'"));
      final int len =
          scheme == SealSchemes.FALCON_512 ? FALCON_512_PK_LENGTH : scheme.publicKeyLength();
      final byte[] pk =
          parseHex(k.getValue(), len, Code.REG3_07_KEY_ENCODING, "row " + index + " " + k.getKey());
      if (scheme == SealSchemes.FALCON_512 && pk[0] != FALCON_512_PK_HEADER) {
        throw new RegistryV3Exception(
            Code.REG3_07_KEY_ENCODING,
            "row " + index + " falcon-512: the standard encoding starts with 0x09");
      }
      final JsonNode p = popNode.get(k.getKey());
      if (p == null) {
        throw new RegistryV3Exception(
            Code.REG3_08_POP, "row " + index + " " + k.getKey() + " has no proof of possession");
      }
      final byte[] pop = parseHex(p, -1, Code.REG3_08_POP, "row " + index + " pop " + k.getKey());
      keys.put(scheme.wireId() & 0xff, new Key(scheme, pk, pop));
    }
    if (popNode.size() != keysNode.size()) {
      throw new RegistryV3Exception(
          Code.REG3_08_POP, "row " + index + " carries a proof for a scheme it has no key for");
    }
    byte[] transport = null;
    final JsonNode t = e.get("transport");
    if (t != null) {
      if (!t.isObject() || t.size() != 1 || !t.has("secp256k1Address")) {
        throw new RegistryV3Exception(
            Code.REG3_15_TRANSPORT, "row " + index + " transport must be {secp256k1Address}");
      }
      transport =
          parseHex(t.get("secp256k1Address"), 20, Code.REG3_15_TRANSPORT, "row " + index + " transport");
    }
    final Map<String, byte[]> rotation = new LinkedHashMap<>();
    final JsonNode rot = e.get("rotation");
    if (rot != null) {
      if (!rot.isObject() || rot.size() == 0) {
        throw new RegistryV3Exception(
            Code.REG3_13_ROTATION_UNEXPECTED, "row " + index + " rotation must be a non-empty map");
      }
      final Iterator<Map.Entry<String, JsonNode>> ri = rot.fields();
      while (ri.hasNext()) {
        final Map.Entry<String, JsonNode> r = ri.next();
        if (SealSchemes.byId(r.getKey()).isEmpty()) {
          throw new RegistryV3Exception(
              Code.REG3_05_UNKNOWN_SCHEME,
              "row " + index + " rotation names the unknown scheme '" + r.getKey() + "'");
        }
        rotation.put(
            r.getKey(),
            parseHex(r.getValue(), -1, Code.REG3_12_ROTATION_MISSING, "row " + index + " rotation"));
      }
    }
    byte[] ecdsaAddress = null;
    byte[] ecdsaClaim = null;
    final JsonNode ec = e.get("ecdsa");
    if (ec != null) {
      if (!ec.isObject() || ec.size() != 2 || !ec.has("addr") || !ec.has("claim")) {
        throw new RegistryV3Exception(
            Code.REG3_14_ECDSA, "row " + index + " ecdsa must be {addr, claim}");
      }
      ecdsaAddress = parseHex(ec.get("addr"), 20, Code.REG3_14_ECDSA, "row " + index + " ecdsa.addr");
      ecdsaClaim =
          parseHex(
              ec.get("claim"), ECDSA_SIGNATURE_LENGTH, Code.REG3_14_ECDSA, "row " + index + " claim");
    }
    return new Row(index, id, keys, transport, rotation, ecdsaAddress, ecdsaClaim);
  }

  /** The form a scheme's parser takes: Falcon without the header byte, others as stored. */
  private static byte[] registryForm(final int index, final Key k) {
    if (k.scheme() == SealSchemes.FALCON_512) {
      if (k.publicKey().length != FALCON_512_PK_LENGTH) {
        throw new RegistryV3Exception(
            Code.REG3_07_KEY_ENCODING, "row " + index + " falcon-512 key is not 897 bytes");
      }
      return Arrays.copyOfRange(k.publicKey(), 1, FALCON_512_PK_LENGTH);
    }
    return k.publicKey();
  }

  private static boolean sameKeys(final Row a, final Row b) {
    if (a.keys().size() != b.keys().size()) {
      return false;
    }
    for (final Map.Entry<Integer, Key> e : a.keys().entrySet()) {
      final Key other = b.keys().get(e.getKey());
      if (other == null || !Arrays.equals(other.publicKey(), e.getValue().publicKey())) {
        return false;
      }
    }
    return true;
  }

  private static Address recover(final Bytes32 digest, final byte[] signature) {
    if (signature == null || signature.length != ECDSA_SIGNATURE_LENGTH) {
      return null;
    }
    try {
      final SECPSignature s =
          SignatureAlgorithmFactory.getInstance().decodeSignature(Bytes.wrap(signature));
      return Util.signatureToAddress(s, Hash.wrap(digest));
    } catch (final RuntimeException ex) {
      return null;
    }
  }

  private static byte[] parseHex(
      final JsonNode n, final int len, final Code code, final String what) {
    if (n == null || !n.isTextual()) {
      throw new RegistryV3Exception(code, what + " must be a 0x-prefixed hex string");
    }
    final String s = n.asText();
    if (!s.startsWith("0x") || (s.length() % 2) != 0 || !s.substring(2).matches("[0-9a-f]*")) {
      throw new RegistryV3Exception(code, what + " is not lowercase 0x-hex of even length");
    }
    final byte[] b = Bytes.fromHexString(s).toArrayUnsafe();
    if (len >= 0 && b.length != len) {
      throw new RegistryV3Exception(code, what + " is " + b.length + " bytes, expected " + len);
    }
    return b;
  }

  private static Bytes32 parseBytes32(final JsonNode n, final String what) {
    return Bytes32.wrap(parseHex(n, 32, Code.REG3_16_HASH, what));
  }

  private static Bytes32 node(final Bytes32 l, final Bytes32 r) {
    final byte[] in = new byte[65];
    in[0] = MERKLE_NODE_TAG;
    System.arraycopy(l.toArrayUnsafe(), 0, in, 1, 32);
    System.arraycopy(r.toArrayUnsafe(), 0, in, 33, 32);
    return Bytes32.wrap(keccak(in));
  }

  private static void writeAll(final ByteArrayOutputStream out, final byte[] b) {
    out.write(b, 0, b.length);
  }

  private static byte[] uint32be(final int v) {
    return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
  }

  private static byte[] uint64be(final long v) {
    final byte[] b = new byte[8];
    for (int i = 0; i < 8; i++) {
      b[i] = (byte) (v >>> (56 - 8 * i));
    }
    return b;
  }

  private static byte[] keccak(final byte[] input) {
    final KeccakDigest d = new KeccakDigest(256);
    d.update(input, 0, input.length);
    final byte[] out = new byte[32];
    d.doFinal(out, 0);
    return out;
  }

  private static String hex(final byte[] b) {
    final StringBuilder sb = new StringBuilder(b.length * 2);
    for (final byte x : b) {
      sb.append(String.format(Locale.ROOT, "%02x", x & 0xff));
    }
    return sb.toString();
  }
}
