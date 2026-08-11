/*
 * Copyright contributors to Besu.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.consensus.common.bft;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Properties;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.base.Splitter;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE GENESIS BINDING: bind the Falcon validator-index-to-public-key REGISTRY to consensus.
 *
 * <p>THE DEFECT THIS EXISTS TO CLOSE. Measured by reading {@code FalconSealSupport}: the registry
 * that answers "which Falcon public key is validator index i" can be loaded from a plain local
 * properties FILE named by {@code aere.falcon.registry} / {@code AERE_FALCON_REGISTRY}. Nothing ties
 * that file to the chain. Two nodes handed two different files disagree about who index i is, so the
 * SAME certificate verifies on one node and fails on the other. That is a network split with no
 * attacker in it at all: an operator copying the wrong file is enough. The genesis-anchored and
 * late-anchor sources do check a hash, but their failure mode is to leave the registry EMPTY and log
 * an error, and the process still STARTS - so a node can run for a long time believing it is a
 * verifying validator while it can verify nothing.
 *
 * <p>THE FIX. A canonical hash of the registry, {@code pqRegistryHash}, is fixed in the genesis
 * configuration and bound to HEIGHT. At startup a node computes the canonical hash of whatever
 * registry it actually loaded and compares it with the hash the schedule makes active at its chain
 * head. On a mismatch the node REFUSES TO START, and the refusal states what it found and what it
 * expected, entry by entry, so an operator can find the wrong file in one read instead of diffing
 * seven nodes by hand.
 *
 * <p>WHY HEIGHT-BOUND. Chain 2800 has roughly 11.8 million blocks that were produced with no
 * registry binding at all. A schedule whose first entry is at height H leaves every height below H
 * completely unenforced, so nothing existing is invalidated, and a later entry expresses a key
 * rotation. This is the same shape as every other fork gate in this codebase: the gate is on the
 * block NUMBER, never on content.
 *
 * <p>WHAT THIS CLASS DOES NOT DO, stated plainly so nobody relies on absent protection:
 *
 * <ul>
 *   <li>The guard runs at STARTUP. It cannot stop a node that is already running when a scheduled
 *       rotation height arrives underneath it. {@link #requiredHashAt(Schedule, long)} and {@link
 *       #matchesAt} are public precisely so a per-block header rule can enforce the same binding on
 *       the consensus path once such a rule exists. No such rule exists today.
 *   <li>It does not check that the registry is the RIGHT one in any sense other than "it hashes to
 *       the value the chain's genesis says it must". The genesis value is a root of trust exactly
 *       like the genesis hash itself.
 *   <li>It says nothing about whether any validator actually holds the private key matching its
 *       registered public key.
 * </ul>
 */
public final class PqRegistryHash {

  private static final Logger LOG = LoggerFactory.getLogger(PqRegistryHash.class);

  /** Domain tag of the canonical v1 pre-image. Any change here is a new format and a new height. */
  public static final String DOMAIN_V1 = "AERE-PQ-REGISTRY-1";

  /**
   * Domain tag of the canonical v2 pre-image: the same registry PLUS the row binding proofs. A
   * separate tag, and not a flag inside v1, so that a v1 file and a v2 file can never hash equal and
   * a downgrade that strips the proofs cannot satisfy a schedule entry that was written for v2.
   */
  public static final String DOMAIN_V2 = "AERE-PQ-REGISTRY-2";

  /**
   * Expected length of the Falcon-512 public key as THIS registry format stores it: the raw {@code
   * h} polynomial, 512 coefficients at 14 bits, i.e. 896 bytes. MEASURED: every entry of
   * {@code opt/aere-pqc/falcon-registry.properties} is 896 bytes. The 897 figure that appears in
   * some notes is the standard encoding, which prepends a one-byte header; that header is NOT in
   * these files, and {@code FalconSealSupport} feeds the bytes straight into
   * {@code new FalconPublicKeyParameters(falcon_512, h)}, which also wants the bare {@code h}.
   *
   * <p>Used only for a diagnostic warning. It never rejects, because the canonical form is
   * length-prefixed and is correct for any length.
   */
  private static final int FALCON_512_PK_LENGTH = 896;

  /** Max registry entries printed in a refusal message before it is elided. */
  private static final int MAX_ENTRIES_IN_REPORT = 64;

  private PqRegistryHash() {}

  // ===================================================================================
  // Registry model
  // ===================================================================================

  /** Where a loaded registry came from. Part of every diagnostic, because it decides trust. */
  public enum SourceKind {
    /** {@code aere.falcon.registry}: a plain local properties file. No binding of its own. */
    LEGACY_PROPERTIES,
    /** {@code aere.falcon.manifest}: the address-bound JSON manifest of the late-anchor path. */
    MANIFEST_JSON,
    /** {@code aere.falcon.genesis}: the {@code config.aereFalconRegistry} manifest in genesis. */
    GENESIS_MANIFEST,
    /** No registry configured at all. */
    NONE
  }

  /** One registry row: a validator index, its Falcon public key, and optionally its address. */
  public static final class Entry {
    private final int index;
    private final byte[] address; // 20 bytes, or null when the source is not address-bound
    private final byte[] publicKey;
    private final byte[] possessionProof; // row binding proof, or null in a v1 registry
    private final byte[] claimProof; // row binding proof, or null in a v1 registry

    Entry(final int index, final byte[] address, final byte[] publicKey) {
      this(index, address, publicKey, null, null);
    }

    Entry(
        final int index,
        final byte[] address,
        final byte[] publicKey,
        final byte[] possessionProof,
        final byte[] claimProof) {
      this.index = index;
      this.address = address;
      this.publicKey = publicKey;
      this.possessionProof = possessionProof;
      this.claimProof = claimProof;
    }

    /**
     * The validator index this row binds.
     *
     * @return the index
     */
    public int index() {
      return index;
    }

    /**
     * The bound validator address, or null when the source carries public keys only.
     *
     * @return 20 address bytes, or null
     */
    public byte[] address() {
      return address == null ? null : address.clone();
    }

    /**
     * The Falcon-512 public key bytes.
     *
     * @return the public key
     */
    public byte[] publicKey() {
      return publicKey.clone();
    }

    /**
     * ROW BINDING. The Falcon signature by this row's own key over the binding pre-image, proving somebody
     * holds the matching secret.
     *
     * @return the possession proof, or null in a v1 registry
     */
    public byte[] possessionProof() {
      return possessionProof == null ? null : possessionProof.clone();
    }

    /**
     * ROW BINDING. The ECDSA signature by this row's own VALIDATOR key over the binding pre-image.
     * This is the half a registry writer cannot forge, and therefore the half that closes both
     * rebinding a row to another validator's address and swapping two rows.
     *
     * @return the claim proof, or null in a v1 registry
     */
    public byte[] claimProof() {
      return claimProof == null ? null : claimProof.clone();
    }
  }

  /**
   * A loaded registry in canonical order, with the provenance needed to explain a refusal.
   *
   * <p>Loading is STRICT and fail-closed. A registry whose shape is ambiguous has no well defined
   * hash, and hashing an ambiguous object would produce a number that looks authoritative and means
   * nothing. Every loader therefore rejects rather than guesses: {@code count} must be present,
   * indices must be exactly {@code 0..count-1} with no gap and no extra, address binding must be
   * all-or-nothing, and hex must be even-length and strictly hexadecimal.
   */
  public static final class Registry {
    private final SourceKind kind;
    private final String sourcePath;
    private final List<Entry> entries; // ascending index, contiguous from 0
    private final boolean addressBound;
    private final boolean proofBound; // every row carries both binding proofs
    private final long declaredChainId; // the chainId the proofs were signed over
    private final long bindHeight; // the activation height the proofs were signed over

    Registry(
        final SourceKind kind,
        final String sourcePath,
        final List<Entry> entries,
        final boolean addressBound) {
      this(kind, sourcePath, entries, addressBound, false, -1L, -1L);
    }

    Registry(
        final SourceKind kind,
        final String sourcePath,
        final List<Entry> entries,
        final boolean addressBound,
        final boolean proofBound,
        final long declaredChainId,
        final long bindHeight) {
      this.kind = kind;
      this.sourcePath = sourcePath;
      this.entries = entries;
      this.addressBound = addressBound;
      this.proofBound = proofBound;
      this.declaredChainId = declaredChainId;
      this.bindHeight = bindHeight;
    }

    /**
     * Where this registry was loaded from.
     *
     * @return the source kind
     */
    public SourceKind kind() {
      return kind;
    }

    /**
     * The file this registry was read from.
     *
     * @return the path as configured, or "(none)"
     */
    public String sourcePath() {
      return sourcePath == null ? "(none)" : sourcePath;
    }

    /**
     * Number of registry rows.
     *
     * @return the entry count
     */
    public int count() {
      return entries.size();
    }

    /**
     * The rows, ascending by index.
     *
     * @return an unmodifiable list
     */
    public List<Entry> entries() {
      return List.copyOf(entries);
    }

    /**
     * Whether every row carries a validator address.
     *
     * @return true iff address-bound
     */
    public boolean addressBound() {
      return addressBound;
    }

    /**
     * ROW BINDING. Whether every row carries a verified Falcon possession proof and a verified validator
     * claim. False for every registry written before 2026-08-06.
     *
     * @return true iff proof-bound
     */
    public boolean proofBound() {
      return proofBound;
    }

    /**
     * ROW BINDING. The chain id the binding proofs were signed over, as the FILE declares it. Cross-checked
     * against the node's real chain id by {@link #verifyOrAbort}: a registry lifted from the scratch
     * chain carries proofs that verify perfectly among themselves and belong to another chain.
     *
     * @return the declared chain id, or -1 when not proof-bound
     */
    public long declaredChainId() {
      return declaredChainId;
    }

    /**
     * ROW BINDING. The pqRegistryHash schedule height the binding proofs were signed over, so a row
     * retired at one rotation cannot be replayed into a later registry.
     *
     * @return the bind height, or -1 when not proof-bound
     */
    public long bindHeight() {
      return bindHeight;
    }
  }

  // ===================================================================================
  // Canonical encodings
  // ===================================================================================

  /**
   * The canonical v1 pre-image: domain-separated, length-prefixed, chain-bound.
   *
   * <pre>
   *   "AERE-PQ-REGISTRY-1"          18 bytes, ASCII
   *   uint64be(chainId)              8 bytes
   *   uint32be(count)                4 bytes
   *   for i in 0..count-1:
   *       uint32be(i)                4 bytes
   *       uint8(addressBound?1:0)    1 byte
   *       address                   20 bytes, only when address-bound
   *       uint32be(len(publicKey))   4 bytes
   *       publicKey                 len bytes
   * </pre>
   *
   * <p>Three properties this buys, and each one is the answer to a specific way the older
   * concatenation form could be argued with:
   *
   * <ul>
   *   <li>LENGTH PREFIXES. The legacy form concatenates raw keys with no separator. It is
   *       unambiguous only because Falcon-512 public keys happen to be a fixed 897 bytes. "Happens
   *       to be" is not a proof, and a future parameter set or a truncated key would silently make
   *       two different registries hash the same. With a length prefix in front of every variable
   *       field that argument cannot be made at all.
   *   <li>THE INDEX IS IN THE PRE-IMAGE. Not just the order. A registry that permutes two rows
   *       hashes differently even under a hash function that ignored order.
   *   <li>chainId IS IN THE PRE-IMAGE. The scratch chain 442807 runs the same binaries and can run
   *       the same Falcon keys; without chainId a registry lifted from there would hash equal here.
   * </ul>
   *
   * @param registry the loaded registry
   * @param chainId the chain id this registry is being bound to
   * @return the pre-image bytes
   */
  public static byte[] canonicalPreimageV1(final Registry registry, final long chainId) {
    final java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
    writeAll(out, DOMAIN_V1.getBytes(StandardCharsets.US_ASCII));
    writeAll(out, uint64be(chainId));
    writeAll(out, uint32be(registry.count()));
    for (final Entry e : registry.entries) {
      writeAll(out, uint32be(e.index));
      out.write(registry.addressBound ? 1 : 0);
      if (registry.addressBound) {
        writeAll(out, e.address);
      }
      writeAll(out, uint32be(e.publicKey.length));
      writeAll(out, e.publicKey);
    }
    return out.toByteArray();
  }

  /**
   * keccak256 of the canonical v1 pre-image, as 64-hex with no {@code 0x}.
   *
   * @param registry the loaded registry
   * @param chainId the chain id this registry is bound to
   * @return the canonical hash, lower-case, unprefixed
   */
  public static String hashV1(final Registry registry, final long chainId) {
    return keccakHex(canonicalPreimageV1(registry, chainId));
  }

  /**
   * ROW BINDING. The canonical v2 pre-image: everything v1 commits to, plus the activation height and the
   * two binding proofs of every row.
   *
   * <pre>
   *   "AERE-PQ-REGISTRY-2"          18 bytes, ASCII
   *   uint64be(chainId)              8 bytes
   *   uint64be(bindHeight)           8 bytes
   *   uint32be(count)                4 bytes
   *   for i in 0..count-1:
   *       uint32be(i)                4 bytes
   *       uint8(1)                   1 byte, address binding is mandatory in v2
   *       address                   20 bytes
   *       uint32be(len(publicKey))   4 bytes
   *       publicKey                 len bytes
   *       uint32be(len(possession))  4 bytes
   *       possession                len bytes
   *       uint32be(len(claim))       4 bytes
   *       claim                     len bytes
   * </pre>
   *
   * <p>WHY THE PROOFS ARE INSIDE THE HASH and not merely checked at load. The hash is the value that
   * genesis anchors and, at arming, that the immutable anchor contract pins. If the proofs sat
   * outside it, they would be advisory: a node could be handed the same registry with the proof
   * fields deleted, it would hash the same, satisfy the schedule, and load without ever verifying
   * anything. With them inside, stripping a proof is a different registry with a different hash and
   * the existing genesis-binding guard refuses it. That is also why v2 has its OWN domain tag: a v1 file cannot
   * collide with a v2 schedule entry, so a format downgrade is refused by machinery that already
   * exists rather than by a new rule that could be forgotten.
   *
   * @param registry the loaded registry, which must be proof-bound
   * @param chainId the chain id this registry is being bound to
   * @return the pre-image bytes
   */
  public static byte[] canonicalPreimageV2(final Registry registry, final long chainId) {
    final java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
    writeAll(out, DOMAIN_V2.getBytes(StandardCharsets.US_ASCII));
    writeAll(out, uint64be(chainId));
    writeAll(out, uint64be(registry.bindHeight()));
    writeAll(out, uint32be(registry.count()));
    for (final Entry e : registry.entries) {
      writeAll(out, uint32be(e.index));
      out.write(1);
      writeAll(out, e.address);
      writeAll(out, uint32be(e.publicKey.length));
      writeAll(out, e.publicKey);
      writeAll(out, uint32be(e.possessionProof.length));
      writeAll(out, e.possessionProof);
      writeAll(out, uint32be(e.claimProof.length));
      writeAll(out, e.claimProof);
    }
    return out.toByteArray();
  }

  /**
   * ROW BINDING. keccak256 of the canonical v2 pre-image, as 64-hex with no {@code 0x}.
   *
   * @param registry the loaded registry, which must be proof-bound
   * @param chainId the chain id this registry is bound to
   * @return the canonical v2 hash, lower-case, unprefixed
   */
  public static String hashV2(final Registry registry, final long chainId) {
    return keccakHex(canonicalPreimageV2(registry, chainId));
  }

  /**
   * ROW BINDING. The canonical hash OF THIS REGISTRY: v2 when it carries binding proofs, v1 when it does
   * not. Every comparison against a schedule entry goes through here, so a proof-bound registry is
   * compared as v2 everywhere and a legacy one keeps exactly the number it had before this change.
   *
   * @param registry the loaded registry
   * @param chainId the chain id this registry is bound to
   * @return the canonical hash for this registry's format
   */
  public static String hashFor(final Registry registry, final long chainId) {
    return registry.proofBound() ? hashV2(registry, chainId) : hashV1(registry, chainId);
  }

  /**
   * ROW BINDING. The ARMING precondition: refuse to arm the anchor over a registry whose rows are not
   * bound to their validator addresses by signatures.
   *
   * <p>The shape is deliberately the same as {@code AERE-PQC-REG-ARM-01}, which already refuses to
   * arm over a registry with no validator addresses at all, and for the same reason: arming is the
   * last moment at which the registry format can still be changed. The anchor contract is immutable
   * once written, so a fleet armed over unbound rows carries that defect for the life of the chain.
   *
   * <p>WIRED 2026-08-06. It is called from {@code
   * FalconSealSupport.requireRegistryBindingProofsOrAbort()}, in the constructor, immediately after
   * {@code armingReadinessDiagnostic()} raises AERE-PQC-REG-ARM-01, and only when this node is armed
   * (a configured {@code aere.falcon.forkBlock}, or an active certificate anchor). Until 2026-08-06
   * this javadoc read "NOT WIRED YET", and while that was true a v1 registry with no proofs loaded
   * on an armed node exactly as before.
   *
   * @param registry the registry the fleet is about to arm over
   * @throws RegistryConfigException when the registry carries no binding proofs
   */
  public static void requireBindingsOrThrow(final Registry registry) {
    if (registry != null && registry.proofBound()) {
      return;
    }
    throw new RegistryConfigException(
        "AERE-PQC-REG-ARM-02",
        "AERE PQC ROW-BINDING: REFUSING TO ARM (fail-closed) over the registry "
            + (registry == null ? "(none)" : "'" + registry.sourcePath() + "'")
            + ", which carries NO binding proofs. Nothing in such a registry connects a Falcon "
            + "public key to the validator address on the same row, so whoever writes the file "
            + "decides who a seal is credited to, and one key placed at two indices satisfies the "
            + "quorum threshold on its own. Measured on the real verification path 2026-08-06: a "
            + "registry with two rows' keys swapped, carrying no duplicate key and no duplicate "
            + "address, produced an ACCEPTED header. WHAT TO DO: rebuild the registry in the v2 "
            + "format, where every row carries a Falcon possession proof and an ECDSA claim signed "
            + "by that validator's own consensus key, and set config.pqRegistryHash to its v2 hash.");
  }

  /**
   * keccak256 of the LEGACY pre-image, byte-for-byte what {@code FalconSealSupport.parseManifest}
   * already computes: the concatenation, in ascending index order, of {@code address||publicKey}
   * when address-bound and {@code publicKey} alone otherwise.
   *
   * <p>Kept so that a {@code pqRegistryHash} can be cross-checked against the manifest hash already
   * committed in the genesis {@code alloc} anchor slot, and so an operator can tell which of the two
   * numbers they are holding. It is NOT the value {@code pqRegistryHash} is compared against: it has
   * no domain tag, no chain binding and no length prefixes.
   *
   * @param registry the loaded registry
   * @return the legacy hash, lower-case, unprefixed
   */
  public static String hashV0Legacy(final Registry registry) {
    final java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
    for (final Entry e : registry.entries) {
      if (registry.addressBound) {
        writeAll(out, e.address);
      }
      writeAll(out, e.publicKey);
    }
    return keccakHex(out.toByteArray());
  }

  /**
   * A short, safe fingerprint of one row: the first 8 hex of {@code keccak256(address||publicKey)}.
   *
   * <p>This is the field that turns a refusal into a five-second diagnosis. Two operators comparing
   * refusal messages from two nodes see immediately WHICH index differs, without moving any key
   * material and without either of them having to trust the other's file.
   *
   * @param registry the loaded registry
   * @param index the row index
   * @return an 8-hex fingerprint, or "(absent)" when the index is not present
   */
  public static String fingerprint(final Registry registry, final int index) {
    for (final Entry e : registry.entries) {
      if (e.index == index) {
        final java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        if (e.address != null) {
          writeAll(out, e.address);
        }
        writeAll(out, e.publicKey);
        return keccakHex(out.toByteArray()).substring(0, 8);
      }
    }
    return "(absent)";
  }

  // ===================================================================================
  // Loaders. All STRICT, all fail-closed.
  // ===================================================================================

  /**
   * Load the LEGACY properties registry: {@code count=N} plus rows {@code i=<pk hex>}, and
   * optionally {@code i.addr=<20-byte hex>} to make it address-bound.
   *
   * <p>Comments, blank lines, line order and surrounding whitespace do not affect the canonical
   * hash: the hash is computed over the DECODED registry, not the file bytes. That is deliberate.
   * Hashing the file bytes would make a node refuse to start because somebody added a comment, and a
   * guard that fires on nothing real is a guard operators learn to switch off.
   *
   * @param path the properties file
   * @return the loaded registry
   * @throws RegistryConfigException on any ambiguity
   */
  public static Registry loadPropertiesRegistry(final Path path) {
    final Properties p = new Properties();
    try (InputStream in = Files.newInputStream(path)) {
      p.load(in);
    } catch (final IOException e) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-01",
          "AERE PQC GENESIS-BINDING: cannot read the Falcon registry file '"
              + path
              + "': "
              + e
              + ". Refusing to continue (fail-closed): a node that cannot read its registry cannot "
              + "verify a single Falcon seal, and starting it anyway would put an unverifying node "
              + "into the validator set while it reports itself healthy.");
    }

    final String countRaw = p.getProperty("count");
    if (countRaw == null) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-02",
          "AERE PQC GENESIS-BINDING: the Falcon registry '"
              + path
              + "' has no 'count' property. Refusing to continue (fail-closed): without a declared "
              + "count there is no way to tell a complete registry from one that lost its last "
              + "lines in transit, and both would hash to something that looks valid. Add "
              + "'count=<number of validators>'.");
    }
    final int count = parsePositiveInt(countRaw, "count", path.toString());

    // AERE ROW BINDING. Header fields of the v2 format. A v1 node reading a v2 file does NOT silently
    // ignore these: parseIndexOrThrow refuses an unrecognised key, so an old binary handed a bound
    // registry REFUSES rather than loading it with the proofs dropped. That is the correct
    // direction of failure and it is why the fields are plain top-level names.
    final long declaredChainId = parseOptionalLong(p.getProperty("chainId"), "chainId", path.toString());
    final long bindHeight = parseOptionalLong(p.getProperty("bindHeight"), "bindHeight", path.toString());
    final int formatVersion =
        (int) parseOptionalLong(p.getProperty("formatVersion"), "formatVersion", path.toString());

    final TreeMap<Integer, byte[]> pks = new TreeMap<>();
    final TreeMap<Integer, byte[]> addrs = new TreeMap<>();
    final TreeMap<Integer, byte[]> pops = new TreeMap<>();
    final TreeMap<Integer, byte[]> claims = new TreeMap<>();
    for (final String name : p.stringPropertyNames()) {
      if ("count".equals(name)
          || "chainId".equals(name)
          || "bindHeight".equals(name)
          || "formatVersion".equals(name)) {
        continue;
      }
      final String key = name.trim();
      if (key.endsWith(".pop")) {
        final int i =
            parseIndexOrThrow(key.substring(0, key.length() - ".pop".length()), path.toString());
        pops.put(i, strictHex(p.getProperty(name).trim(), "entry " + i + ".pop", path.toString()));
      } else if (key.endsWith(".claim")) {
        final int i =
            parseIndexOrThrow(key.substring(0, key.length() - ".claim".length()), path.toString());
        claims.put(
            i, strictHex(p.getProperty(name).trim(), "entry " + i + ".claim", path.toString()));
      } else if (key.endsWith(".addr")) {
        final int i =
            parseIndexOrThrow(key.substring(0, key.length() - ".addr".length()), path.toString());
        final byte[] a = strictHex(p.getProperty(name).trim(), "entry " + i + ".addr", path.toString());
        if (a.length != 20) {
          throw new RegistryConfigException(
              "AERE-PQC-REG-LOAD-03",
              "AERE PQC GENESIS-BINDING: registry '"
                  + path
                  + "' entry "
                  + i
                  + ".addr is "
                  + a.length
                  + " bytes, expected exactly 20. Refusing to continue (fail-closed).");
        }
        addrs.put(i, a);
      } else {
        final int i = parseIndexOrThrow(key, path.toString());
        pks.put(i, strictHex(p.getProperty(name).trim(), "entry " + i, path.toString()));
      }
    }
    return assemble(
        SourceKind.LEGACY_PROPERTIES,
        path.toString(),
        count,
        pks,
        addrs,
        pops,
        claims,
        declaredChainId,
        bindHeight,
        formatVersion);
  }

  /**
   * Load an address-bound JSON manifest: {@code {"count": N, "0": {"addr": "0x..", "pk": ".."},
   * ...}}, or the legacy bare-string form {@code {"count": N, "0": "<pk hex>", ...}}.
   *
   * @param path the manifest file
   * @return the loaded registry
   * @throws RegistryConfigException on any ambiguity
   */
  public static Registry loadManifestJson(final Path path) {
    return fromManifestNode(readJson(path), SourceKind.MANIFEST_JSON, path.toString());
  }

  /**
   * Load the manifest embedded in a genesis file at {@code config.aereFalconRegistry}.
   *
   * @param genesisPath the genesis file
   * @return the loaded registry
   * @throws RegistryConfigException on any ambiguity
   */
  public static Registry loadGenesisManifest(final Path genesisPath) {
    final JsonNode cfg = readJson(genesisPath).path("config").path("aereFalconRegistry");
    if (cfg.isMissingNode()) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-04",
          "AERE PQC GENESIS-BINDING: genesis '"
              + genesisPath
              + "' has no config.aereFalconRegistry manifest. Refusing to continue (fail-closed).");
    }
    return fromManifestNode(cfg, SourceKind.GENESIS_MANIFEST, genesisPath.toString());
  }

  /**
   * Sniff the file and load it with the right loader: a genesis file if it has
   * {@code config.aereFalconRegistry}, a bare manifest if it is JSON, otherwise properties.
   *
   * @param path any registry file
   * @return the loaded registry
   */
  public static Registry loadAuto(final Path path) {
    final byte[] raw;
    try {
      raw = Files.readAllBytes(path);
    } catch (final IOException e) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-01",
          "AERE PQC GENESIS-BINDING: cannot read '" + path + "': " + e + ". Refusing to continue (fail-closed).");
    }
    int i = 0;
    while (i < raw.length && Character.isWhitespace((char) (raw[i] & 0xff))) {
      i++;
    }
    if (i < raw.length && raw[i] == '{') {
      final JsonNode root = readJson(path);
      if (!root.path("config").path("aereFalconRegistry").isMissingNode()) {
        return loadGenesisManifest(path);
      }
      return fromManifestNode(root, SourceKind.MANIFEST_JSON, path.toString());
    }
    return loadPropertiesRegistry(path);
  }

  private static Registry fromManifestNode(
      final JsonNode cfg, final SourceKind kind, final String source) {
    if (cfg == null || cfg.isMissingNode() || !cfg.has("count")) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-05",
          "AERE PQC GENESIS-BINDING: manifest '" + source + "' has no 'count'. Refusing (fail-closed).");
    }
    final int count = parsePositiveInt(cfg.get("count").asText(), "count", source);

    // Every numeric field present must be inside 0..count-1.
    //
    // FOUND BY THE PLANTED-FAILURE HARNESS, case L1, in the first run of this code: without this
    // check a manifest that declares count=6 while carrying 7 rows loaded happily as a 6-row
    // registry, because the loop below only ever asks for indices 0..count-1 and never looks at
    // what else is in the file. That is precisely the failure this whole class exists to prevent -
    // a registry that is quietly not the file the operator thinks it is - reintroduced one level
    // down. Two nodes with the same file but different 'count' would have hashed differently.
    final List<String> strays = new ArrayList<>();
    final java.util.Iterator<String> names = cfg.fieldNames();
    while (names.hasNext()) {
      final String n = names.next();
      if ("count".equals(n)
          || "chainId".equals(n)
          || "bindHeight".equals(n)
          || "formatVersion".equals(n)) {
        continue;
      }
      final int idx;
      try {
        idx = Integer.parseInt(n.trim());
      } catch (final NumberFormatException e) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-LOAD-18",
            "AERE PQC GENESIS-BINDING: manifest '"
                + source
                + "' has the unrecognised field '"
                + n
                + "'. Every field must be 'count' or a validator index. Refusing (fail-closed).");
      }
      if (idx < 0 || idx >= count) {
        strays.add(n);
      }
    }
    if (!strays.isEmpty()) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-09",
          "AERE PQC GENESIS-BINDING: manifest '"
              + source
              + "' declares count="
              + count
              + " but also carries entr"
              + (strays.size() == 1 ? "y " : "ies ")
              + strays
              + ", outside 0.."
              + (count - 1)
              + ". Refusing (fail-closed): those rows would have been SILENTLY DROPPED and the "
              + "remainder would still have hashed to a perfectly valid-looking value.");
    }

    final long declaredChainId =
        cfg.has("chainId") ? parseOptionalLong(cfg.get("chainId").asText(), "chainId", source) : -1L;
    final long bindHeight =
        cfg.has("bindHeight")
            ? parseOptionalLong(cfg.get("bindHeight").asText(), "bindHeight", source)
            : -1L;
    final int formatVersion =
        cfg.has("formatVersion")
            ? (int) parseOptionalLong(cfg.get("formatVersion").asText(), "formatVersion", source)
            : -1;

    final TreeMap<Integer, byte[]> pks = new TreeMap<>();
    final TreeMap<Integer, byte[]> addrs = new TreeMap<>();
    final TreeMap<Integer, byte[]> pops = new TreeMap<>();
    final TreeMap<Integer, byte[]> claims = new TreeMap<>();
    for (int i = 0; i < count; i++) {
      final JsonNode e = cfg.get(Integer.toString(i));
      if (e == null) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-LOAD-06",
            "AERE PQC GENESIS-BINDING: manifest '"
                + source
                + "' declares count="
                + count
                + " but has no entry '"
                + i
                + "'. Refusing (fail-closed).");
      }
      if (e.isObject()) {
        final JsonNode a = e.get("addr");
        final JsonNode k = e.get("pk");
        if (a == null || !a.isTextual() || k == null || !k.isTextual()) {
          throw new RegistryConfigException(
              "AERE-PQC-REG-LOAD-07",
              "AERE PQC GENESIS-BINDING: manifest '"
                  + source
                  + "' entry "
                  + i
                  + " is an object but lacks textual 'addr' and 'pk'. Refusing (fail-closed).");
        }
        final byte[] addr = strictHex(a.asText().trim(), "entry " + i + ".addr", source);
        if (addr.length != 20) {
          throw new RegistryConfigException(
              "AERE-PQC-REG-LOAD-03",
              "AERE PQC GENESIS-BINDING: manifest '"
                  + source
                  + "' entry "
                  + i
                  + " addr is "
                  + addr.length
                  + " bytes, expected 20. Refusing (fail-closed).");
        }
        addrs.put(i, addr);
        pks.put(i, strictHex(k.asText().trim(), "entry " + i + ".pk", source));
        final JsonNode pop = e.get("pop");
        final JsonNode claim = e.get("claim");
        if (pop != null && pop.isTextual()) {
          pops.put(i, strictHex(pop.asText().trim(), "entry " + i + ".pop", source));
        }
        if (claim != null && claim.isTextual()) {
          claims.put(i, strictHex(claim.asText().trim(), "entry " + i + ".claim", source));
        }
      } else if (e.isTextual()) {
        pks.put(i, strictHex(e.asText().trim(), "entry " + i, source));
      } else {
        throw new RegistryConfigException(
            "AERE-PQC-REG-LOAD-08",
            "AERE PQC GENESIS-BINDING: manifest '"
                + source
                + "' entry "
                + i
                + " is neither an object nor a hex string. Refusing (fail-closed).");
      }
    }
    return assemble(
        kind, source, count, pks, addrs, pops, claims, declaredChainId, bindHeight, formatVersion);
  }

  /**
   * MEASURED 2026-08-02, on the first build of this class INSIDE Besu. These two parameters were
   * declared {@code TreeMap}. Besu compiles with Error Prone's {@code NonApiType} check and {@code
   * -Werror}, so a concrete collection type in a method signature is a build FAILURE, not a style
   * note. This file had been type-checked standalone with {@code javac -Xlint:all} and reported
   * clean; that is a weaker statement than it sounds, and the difference is the whole reason the
   * wiring had to be compiled in the real tree before this could be called closed. {@code
   * NavigableMap} keeps the guarantee the code actually relies on, which is ascending key order.
   */
  private static Registry assemble(
      final SourceKind kind,
      final String source,
      final int count,
      final java.util.NavigableMap<Integer, byte[]> pks,
      final java.util.NavigableMap<Integer, byte[]> addrs,
      final java.util.NavigableMap<Integer, byte[]> pops,
      final java.util.NavigableMap<Integer, byte[]> claims,
      final long declaredChainId,
      final long bindHeight,
      final int declaredFormatVersion) {

    if (pks.size() != count) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-09",
          "AERE PQC GENESIS-BINDING: registry '"
              + source
              + "' declares count="
              + count
              + " but carries "
              + pks.size()
              + " public-key entr"
              + (pks.size() == 1 ? "y" : "ies")
              + " (indices present: "
              + pks.keySet()
              + "). Refusing (fail-closed): a registry whose declared size and real size disagree "
              + "has no canonical form, so any hash of it would be meaningless.");
    }
    for (int i = 0; i < count; i++) {
      if (!pks.containsKey(i)) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-LOAD-10",
            "AERE PQC GENESIS-BINDING: registry '"
                + source
                + "' is missing index "
                + i
                + "; indices must be exactly 0.."
                + (count - 1)
                + " with no gap. Indices present: "
                + pks.keySet()
                + ". Refusing (fail-closed).");
      }
      if (pks.get(i).length == 0) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-LOAD-11",
            "AERE PQC GENESIS-BINDING: registry '" + source + "' index " + i + " has an EMPTY public key. "
                + "Refusing (fail-closed).");
      }
    }
    final boolean bound;
    if (addrs.isEmpty()) {
      bound = false;
    } else if (addrs.size() == count) {
      bound = true;
      for (int i = 0; i < count; i++) {
        if (!addrs.containsKey(i)) {
          throw new RegistryConfigException(
              "AERE-PQC-REG-LOAD-12",
              "AERE PQC GENESIS-BINDING: registry '"
                  + source
                  + "' binds addresses for "
                  + addrs.keySet()
                  + " but not for index "
                  + i
                  + ". Address binding must be all or nothing. Refusing (fail-closed).");
        }
      }
    } else {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-12",
          "AERE PQC GENESIS-BINDING: registry '"
              + source
              + "' is MIXED: "
              + addrs.size()
              + " of "
              + count
              + " entries carry a validator address. Address binding must be all or nothing, "
              + "otherwise the eligible-signer set is not well defined. Refusing (fail-closed).");
    }

    // ===============================================================================
    // AERE ROW BINDING (2026-08-06). UNIQUENESS. Nothing here needs a signature, and it is the half that
    // makes the THRESHOLD real again.
    //
    // MEASURED on the real verification path: a registry carrying ONE public key at TWO indices was
    // loaded without a word, and two seals produced by a SINGLE Falcon private key - distinct
    // signatures, because Falcon is randomised - were credited to two different validator addresses
    // and satisfied a threshold of K=2. At K=3 one key holder alone would produce a certificate the
    // chain calls a quorum. With distinct keys at every index, K verifying seals at K distinct
    // indices are necessarily K distinct key holders again.
    //
    // Duplicate ADDRESSES are refused here too. Today they are already caught one layer up, by the
    // `counted` set in PqAnchorSealsRule, but that is an availability trap rather than a defence:
    // one address duplicated by mistake stops the chain instead of falsifying it, and it stops it at
    // the activation height rather than at the moment the bad file was written. Refusing at load
    // turns a fleet-wide halt into a node that will not start and says why.
    final java.util.Map<String, Integer> seenPk = new java.util.HashMap<>();
    for (int i = 0; i < count; i++) {
      final String fp = keccakHex(pks.get(i));
      final Integer first = seenPk.putIfAbsent(fp, i);
      if (first != null) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-LOAD-19",
            "AERE PQC ROW-BINDING: registry '"
                + source
                + "' carries the SAME Falcon public key at index "
                + first
                + " and index "
                + i
                + " (key digest "
                + fp.substring(0, 16)
                + "). Refusing (fail-closed): the anchor threshold counts DISTINCT INDICES, so one "
                + "key holder sitting at two indices produces two seals that satisfy a threshold of "
                + "two on their own. The threshold would stop meaning 'K validators attested' and "
                + "start meaning 'K rows attested', which is not a quorum of anything.");
      }
    }
    if (bound) {
      final java.util.Map<String, Integer> seenAddr = new java.util.HashMap<>();
      for (int i = 0; i < count; i++) {
        final String a = hex(addrs.get(i));
        final Integer first = seenAddr.putIfAbsent(a, i);
        if (first != null) {
          throw new RegistryConfigException(
              "AERE-PQC-REG-LOAD-20",
              "AERE PQC ROW-BINDING: registry '"
                  + source
                  + "' binds the SAME validator address 0x"
                  + a
                  + " at index "
                  + first
                  + " and index "
                  + i
                  + ". Refusing (fail-closed): the seals rule counts each address once, so the "
                  + "second index can never contribute and the fleet silently loses a signer - "
                  + "measured as a REJECTED header at threshold K=2 with two honest signers.");
        }
      }
    }

    // AERE ROW BINDING. FORMAT COHERENCE. Binding proofs are all-or-nothing, exactly like address binding,
    // and for the same reason: one unproven row counts toward the threshold like a proven one.
    final boolean anyProof = !pops.isEmpty() || !claims.isEmpty();
    final boolean proofBound;
    if (anyProof || declaredFormatVersion == PqRegistryBinding.FORMAT_VERSION) {
      if (pops.size() != count || claims.size() != count) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-LOAD-21",
            "AERE PQC ROW-BINDING: registry '"
                + source
                + "' declares count="
                + count
                + " but carries "
                + pops.size()
                + " possession proof(s) and "
                + claims.size()
                + " validator claim(s). Binding must be ALL OR NOTHING. Refusing (fail-closed): a "
                + "registry that is bound for some rows and unbound for others has exactly the "
                + "security of its unbound rows, while looking bound.");
      }
      if (declaredChainId < 0 || bindHeight < 0) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-LOAD-22",
            "AERE PQC ROW-BINDING: registry '"
                + source
                + "' carries binding proofs but does not declare both 'chainId' and 'bindHeight'. "
                + "Both are inside the signed message, so without them the proofs cannot even be "
                + "checked, let alone trusted. Refusing (fail-closed).");
      }
      proofBound = true;
    } else {
      proofBound = false;
    }

    final List<Entry> entries = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      entries.add(
          new Entry(
              i,
              bound ? addrs.get(i) : null,
              pks.get(i),
              proofBound ? pops.get(i) : null,
              proofBound ? claims.get(i) : null));
      if (pks.get(i).length != FALCON_512_PK_LENGTH) {
        LOG.warn(
            "AERE PQC GENESIS-BINDING: registry '{}' index {} carries a {}-byte public key; Falcon-512 public "
                + "keys are {} bytes. The registry is NOT rejected for this (the canonical form is "
                + "length-prefixed and handles any length), but it is almost certainly the wrong "
                + "file or a truncated copy.",
            source,
            i,
            pks.get(i).length,
            FALCON_512_PK_LENGTH);
      }
    }
    final Registry assembled =
        new Registry(kind, source, entries, bound, proofBound, declaredChainId, bindHeight);
    // AERE ROW BINDING. THE VERIFICATION ITSELF, on the single path every loader funnels through, so it
    // runs at every restart on every node and not only once at the ceremony. Fail-closed, and O(N)
    // per process start with zero cost per block.
    PqRegistryBinding.verifyOrThrow(assembled);
    if (!proofBound) {
      LOG.warn(
          "AERE PQC ROW-BINDING: registry '{}' ({} rows) carries NO binding proofs. Nothing in it "
              + "connects a Falcon public key to the validator address on the same row, so whoever "
              + "wrote this file decided who every seal is credited to. Measured 2026-08-06 on the "
              + "real verification path: swapping two rows produces an ACCEPTED header with no "
              + "duplicate key and no duplicate address. This is the row-binding defect, and it "
              + "is not closed on this node.",
          source,
          count);
    }
    return assembled;
  }

  // ===================================================================================
  // The height-bound schedule
  // ===================================================================================

  /** One scheduled binding: from {@code block} onwards the registry must hash to {@code hash}. */
  public static final class ScheduleEntry {
    private final long block;
    private final String hash; // 64-hex, lower-case, no 0x

    ScheduleEntry(final long block, final String hash) {
      this.block = block;
      this.hash = hash;
    }

    /**
     * First height at which this binding applies.
     *
     * @return the block number
     */
    public long block() {
      return block;
    }

    /**
     * The required canonical registry hash.
     *
     * @return 64-hex, lower-case, no 0x prefix
     */
    public String hash() {
      return hash;
    }

    @Override
    public String toString() {
      return "{block=" + block + ", hash=0x" + hash + "}";
    }
  }

  /** The parsed {@code config.pqRegistryHash} schedule; possibly empty, meaning NOT ENFORCED. */
  public static final class Schedule {
    private final List<ScheduleEntry> entries; // strictly increasing block
    private final String source;

    Schedule(final List<ScheduleEntry> entries, final String source) {
      this.entries = entries;
      this.source = source;
    }

    /**
     * Whether any binding is configured at all.
     *
     * @return true iff at least one schedule entry exists
     */
    public boolean enforced() {
      return !entries.isEmpty();
    }

    /**
     * The schedule entries, ascending by block.
     *
     * @return an unmodifiable list
     */
    public List<ScheduleEntry> entries() {
      return List.copyOf(entries);
    }

    /**
     * Where the schedule was read from.
     *
     * @return a human-readable source description
     */
    public String source() {
      return source;
    }

    @Override
    public String toString() {
      return entries.toString();
    }
  }

  /** An empty schedule: nothing is enforced. Preserves today's behaviour exactly. */
  public static Schedule emptySchedule() {
    return new Schedule(List.of(), "(none)");
  }

  /**
   * Parse {@code config.pqRegistryHash} from a genesis file.
   *
   * <p>Two accepted shapes:
   *
   * <pre>
   *   "pqRegistryHash": "0x&lt;64 hex&gt;"                       -- bound from block 0
   *   "pqRegistryHash": [ {"block": H,  "hash": "0x.."},
   *                       {"block": H2, "hash": "0x.."} ]   -- height-bound, with rotation
   * </pre>
   *
   * <p>ABSENT means NOT ENFORCED, which is the only choice that leaves the 11.8 million existing
   * blocks and every existing test network untouched. Absence is logged loudly, once, because a
   * guard everybody believes is on and is not is worse than no guard.
   *
   * @param genesisPath the genesis file
   * @return the parsed schedule, possibly empty
   * @throws RegistryConfigException when the value is present but malformed
   */
  public static Schedule loadScheduleFromGenesis(final Path genesisPath) {
    final JsonNode config = readJson(genesisPath).path("config");
    return parseSchedule(config.get("pqRegistryHash"), genesisPath + " config.pqRegistryHash");
  }

  /**
   * Parse a {@code pqRegistryHash} JSON value into a schedule.
   *
   * @param node the value, or null when absent
   * @param source human-readable provenance for diagnostics
   * @return the schedule, empty when the node is null or JSON null
   * @throws RegistryConfigException when present but malformed
   */
  public static Schedule parseSchedule(final JsonNode node, final String source) {
    if (node == null || node.isNull() || node.isMissingNode()) {
      return new Schedule(List.of(), source + " (ABSENT)");
    }
    final List<ScheduleEntry> out = new ArrayList<>();
    if (node.isTextual()) {
      out.add(new ScheduleEntry(0L, normHash(node.asText().trim(), source)));
    } else if (node.isArray()) {
      if (node.isEmpty()) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-SCHED-01",
            "AERE PQC GENESIS-BINDING: "
                + source
                + " is an EMPTY array. Refusing to start (fail-closed): an empty schedule is not "
                + "the same statement as an absent one, and guessing which was meant is exactly how "
                + "a guard ends up switched off without anybody deciding to switch it off. Either "
                + "remove the key entirely, or give it at least one {block, hash} entry.");
      }
      long previous = Long.MIN_VALUE;
      for (final JsonNode e : node) {
        if (!e.isObject() || !e.has("block") || !e.has("hash")) {
          throw new RegistryConfigException(
              "AERE-PQC-REG-SCHED-02",
              "AERE PQC GENESIS-BINDING: "
                  + source
                  + " entry "
                  + e
                  + " is not an object with 'block' and 'hash'. Refusing to start (fail-closed).");
        }
        final long block = e.get("block").asLong(-1L);
        if (block < 0) {
          throw new RegistryConfigException(
              "AERE-PQC-REG-SCHED-03",
              "AERE PQC GENESIS-BINDING: "
                  + source
                  + " has a negative or unparseable block in "
                  + e
                  + ". Refusing to start (fail-closed).");
        }
        if (block <= previous) {
          throw new RegistryConfigException(
              "AERE-PQC-REG-SCHED-04",
              "AERE PQC GENESIS-BINDING: "
                  + source
                  + " blocks are not STRICTLY INCREASING ("
                  + previous
                  + " then "
                  + block
                  + "). Refusing to start (fail-closed): with a repeated or out-of-order height "
                  + "two nodes reading the same file could pick different active entries, which is "
                  + "the very split this binding exists to prevent.");
        }
        previous = block;
        out.add(new ScheduleEntry(block, normHash(e.get("hash").asText(), source)));
      }
    } else {
      throw new RegistryConfigException(
          "AERE-PQC-REG-SCHED-05",
          "AERE PQC GENESIS-BINDING: "
              + source
              + " must be a 0x-prefixed 32-byte hash or an array of {block, hash}; found "
              + node.getNodeType()
              + ". Refusing to start (fail-closed).");
    }
    return new Schedule(out, source);
  }

  /**
   * The registry hash required at a given height, or empty when no binding is active there.
   *
   * <p>Public because the startup guard is not the only place this belongs: a per-block header rule
   * enforcing the same binding on the consensus path would call exactly this.
   *
   * @param schedule the parsed schedule
   * @param blockNumber the height
   * @return the active entry, or empty
   */
  public static Optional<ScheduleEntry> requiredHashAt(
      final Schedule schedule, final long blockNumber) {
    ScheduleEntry active = null;
    for (final ScheduleEntry e : schedule.entries) {
      if (e.block <= blockNumber) {
        active = e;
      } else {
        break;
      }
    }
    return Optional.ofNullable(active);
  }

  /** The first scheduled entry strictly after the given height, or empty. */
  private static Optional<ScheduleEntry> nextAfter(final Schedule schedule, final long blockNumber) {
    for (final ScheduleEntry e : schedule.entries) {
      if (e.block > blockNumber) {
        return Optional.of(e);
      }
    }
    return Optional.empty();
  }

  /**
   * Whether the given registry satisfies the binding active at a height. Never throws.
   *
   * @param schedule the parsed schedule
   * @param registry the loaded registry, may be null
   * @param blockNumber the height
   * @param chainId the chain id
   * @return true iff no binding is active there, or the registry hashes to the required value
   */
  public static boolean matchesAt(
      final Schedule schedule,
      final Registry registry,
      final long blockNumber,
      final long chainId) {
    final Optional<ScheduleEntry> req = requiredHashAt(schedule, blockNumber);
    if (req.isEmpty()) {
      return true;
    }
    if (registry == null) {
      return false;
    }
    return hashFor(registry, chainId).equalsIgnoreCase(req.get().hash);
  }

  // ===================================================================================
  // HEIGHT SCHEDULE: the whole scheduled history, not only the entry in force at the head
  // ===================================================================================

  /**
   * HEIGHT SCHEDULE. The registries a node holds, indexed by the SCHEDULE ENTRY each one satisfies.
   *
   * <p>THE DEFECT THIS EXISTS TO CLOSE, measured and not assumed. {@code config.pqRegistryHash} is a
   * schedule, and a second entry is how a key rotation or a revocation is expressed. Enforcement,
   * however, took exactly ONE loaded registry: {@link #matchesAt(Schedule, Registry, long, long)}
   * resolves the entry active at a height and compares it against that single registry. After one
   * rotation at H2 there are two intervals with two different required hashes, and one file can
   * satisfy at most one of them. Measured on the real classes in {@code PqRegistryRotationTest}:
   * a node holding the pre-rotation registry was refused at {12100000, 12100001}, a node holding the
   * post-rotation registry was refused at {12000000, 12000001, 12099999}, and there was no third
   * choice.
   *
   * <p>That is not confined to the rotation moment. {@code PqRegistryBindingRule} is DETACHED, so it
   * runs on the header-download path, and {@code PqAnchorSyncModeGuard} refuses to start an armed
   * node in anything but FULL sync. Every node acquiring history therefore validates the interval
   * before the rotation AND has to reach the head. Using the rotation mechanism once made the chain
   * permanently unjoinable, which means the mechanism was expressible and was not usable.
   *
   * <p>THE SHAPE OF THE REPAIR, and where it was learned. Cosmos ADR-016 keeps a rotation HISTORY
   * mapping height to the consensus key in force there, precisely so that blocks signed under an
   * older key stay verifiable, and bounds that history by the unbonding period. We keep the same
   * mapping and we do NOT bound it: chain 2800 has no unbonding period and a node syncing from
   * genesis must verify every block ever produced, so every entry ever scheduled stays loadable
   * forever. Besu's own answer to the same class of question, the genesis {@code transitions} list,
   * has the same shape: the value in force at a height is fixed by the height, lives in a document
   * every node already holds byte-identically, and is never re-read from mutable state.
   *
   * <p>A set that does not cover every scheduled entry is NOT silently degraded. {@link
   * #uncoveredEntryBlocks()} names exactly which heights have no registry, so the startup guard can
   * refuse with the missing heights in hand instead of the operator discovering them one header at
   * a time.
   */
  public static final class RegistrySet {
    private final List<Registry> loaded;
    private final List<Long> entryBlocks; // ascending, one per COVERED schedule entry
    private final List<Registry> entryRegistries; // parallel to entryBlocks
    private final List<Long> uncovered; // schedule entry blocks with no matching registry
    private final List<Misbound> misbound; // signed height did not match the scheduled one

    RegistrySet(
        final List<Registry> loaded,
        final List<Long> entryBlocks,
        final List<Registry> entryRegistries,
        final List<Long> uncovered) {
      this(loaded, entryBlocks, entryRegistries, uncovered, List.of());
    }

    RegistrySet(
        final List<Registry> loaded,
        final List<Long> entryBlocks,
        final List<Registry> entryRegistries,
        final List<Long> uncovered,
        final List<Misbound> misbound) {
      this.loaded = loaded;
      this.entryBlocks = entryBlocks;
      this.entryRegistries = entryRegistries;
      this.uncovered = uncovered;
      this.misbound = misbound;
    }

    /**
     * Every registry this node was given, in the order it was given them.
     *
     * @return an unmodifiable list
     */
    public List<Registry> loaded() {
      return List.copyOf(loaded);
    }

    /**
     * The registry this node SIGNS with, i.e. the first one it was given. Every other held file is
     * history: loadable so that old blocks stay verifiable, never the one this node writes under.
     *
     * @return the primary registry, or null when this node holds none
     */
    public Registry primary() {
      return loaded.isEmpty() ? null : loaded.get(0);
    }

    /**
     * SIGNED-HEIGHT CHECK. The schedule entries a held registry reproduces BY HASH and yet was not signed for.
     *
     * @return an unmodifiable list, empty when every covered entry is coherently signed
     */
    public List<Misbound> misbound() {
      return List.copyOf(misbound);
    }

    /**
     * The scheduled heights this node CAN answer for.
     *
     * @return an unmodifiable ascending list
     */
    public List<Long> coveredEntryBlocks() {
      return List.copyOf(entryBlocks);
    }

    /**
     * How many registries this node holds.
     *
     * @return the count
     */
    public int count() {
      return loaded.size();
    }

    /**
     * The scheduled heights for which this node holds NO registry at all.
     *
     * @return an unmodifiable ascending list, empty when the whole schedule is covered
     */
    public List<Long> uncoveredEntryBlocks() {
      return List.copyOf(uncovered);
    }

    /**
     * Whether this node can satisfy every entry the schedule contains.
     *
     * @return true iff nothing is uncovered
     */
    public boolean coversWholeSchedule() {
      return uncovered.isEmpty();
    }

    /** The registry bound to a schedule entry, or null when that entry is uncovered. */
    Registry forEntryBlock(final long entryBlock) {
      for (int i = 0; i < entryBlocks.size(); i++) {
        if (entryBlocks.get(i).longValue() == entryBlock) {
          return entryRegistries.get(i);
        }
      }
      return null;
    }

    @Override
    public String toString() {
      return "RegistrySet{held="
          + loaded.size()
          + ", covered="
          + entryBlocks
          + ", uncovered="
          + uncovered
          + '}';
    }
  }

  /**
   * HEIGHT SCHEDULE. Bind a set of loaded registries to the schedule by canonical hash.
   *
   * <p>The binding is by HASH and never by order or by file name: a registry covers the entry whose
   * required hash it reproduces, and nothing else makes it cover anything. An operator therefore
   * cannot mis-assign a file, only fail to supply one, and that failure is named.
   *
   * @param schedule the parsed schedule
   * @param registries every registry this node holds; nulls are ignored
   * @param chainId the chain id, part of the canonical pre-image
   * @return the height-resolved set
   */
  public static RegistrySet buildSet(
      final Schedule schedule, final List<Registry> registries, final long chainId) {
    final List<Registry> held = new ArrayList<>();
    for (final Registry r : registries) {
      if (r != null) {
        held.add(r);
      }
    }
    final List<Long> blocks = new ArrayList<>();
    final List<Registry> mapped = new ArrayList<>();
    final List<Long> uncovered = new ArrayList<>();
    final List<Misbound> misbound = new ArrayList<>();
    for (final ScheduleEntry e : schedule.entries) {
      Registry match = null;
      for (final Registry r : held) {
        if (!hashFor(r, chainId).equalsIgnoreCase(e.hash)) {
          continue;
        }
        // AERE SIGNED-HEIGHT CHECK (2026-08-06). THE LINK THAT WAS NEVER DRAWN. Both numbers have been in this
        // lexical scope since the height schedule was written and they were never put on the same expression.
        //
        // bindHeight is the height every row's possession proof and every row's validator claim
        // were SIGNED OVER (PqRegistryBinding.bindingPreimage). e.block is the height from which
        // genesis puts this registry IN FORCE. They are supposed to be the same number, and the
        // hash cannot notice when they are not: bindHeight is INSIDE the v2 pre-image, so a file
        // signed for 40 and scheduled from 70 reproduces its own hash perfectly. Measured
        // 2026-08-06 on a network of seven: all 7 started, the chain ran to head 95, agreement was
        // 7 of 7, zero errors and zero refusals - and the offline tool, on the same files, said RED.
        // The node and the tool disagreed and nothing put them face to face.
        //
        // WHAT THAT BUYS AN OPERATOR WHO IS NOT SUPPOSED TO HAVE IT: moving the activation day
        // costs 14 fresh signatures if this is checked, and ZERO if it is not. The seven
        // validators' agreement on a height is only an agreement if something refuses the heights
        // they did not sign.
        if (r.proofBound() && r.bindHeight() != e.block) {
          misbound.add(new Misbound(e.block, e.hash, r.sourcePath(), r.bindHeight()));
          continue;
        }
        match = r;
        break;
      }
      if (match == null) {
        uncovered.add(e.block);
      } else {
        blocks.add(e.block);
        mapped.add(match);
      }
    }
    return new RegistrySet(held, blocks, mapped, uncovered, misbound);
  }

  /**
   * SIGNED-HEIGHT CHECK. One schedule entry whose required hash a held registry reproduces, and whose height that
   * registry's binding proofs were not signed over.
   *
   * @param entryBlock the height genesis puts the registry in force from
   * @param entryHash the hash genesis requires there
   * @param registryPath the file that reproduces that hash
   * @param signedHeight the height the file's proofs were actually signed over
   */
  public record Misbound(
      long entryBlock, String entryHash, String registryPath, long signedHeight) {}

  /**
   * HEIGHT SCHEDULE. Load every registry named and bind the result to the schedule.
   *
   * @param schedule the parsed schedule
   * @param paths the registry files this node holds
   * @param chainId the chain id
   * @return the height-resolved set
   * @throws RegistryConfigException when any file is unreadable or ambiguous
   */
  public static RegistrySet loadSet(
      final Schedule schedule, final List<Path> paths, final long chainId) {
    final List<Registry> registries = new ArrayList<>();
    for (final Path p : paths) {
      registries.add(loadAuto(p));
    }
    return buildSet(schedule, registries, chainId);
  }

  /**
   * HEIGHT SCHEDULE. Split a comma-separated list of registry paths. Blank elements are dropped; a null or
   * blank list gives an empty result rather than a path named "".
   *
   * @param raw the configured value, may be null
   * @return the paths, in the order written
   */
  public static List<Path> parseRegistryPaths(final String raw) {
    final List<Path> out = new ArrayList<>();
    if (raw == null || raw.isBlank()) {
      return out;
    }
    for (final String piece : Splitter.on(',').split(raw)) {
      final String trimmed = piece.trim();
      if (!trimmed.isEmpty()) {
        out.add(Path.of(trimmed));
      }
    }
    return out;
  }

  /**
   * HEIGHT SCHEDULE. The registry in force at a height: the one bound to the schedule entry active there.
   *
   * <p>This is the function Falcon verification needs. A certificate in a block at height h was
   * produced under the key set the chain required at h, so it must be checked against that key set
   * and not against whatever the node happens to hold for the head.
   *
   * @param schedule the parsed schedule
   * @param set the registries this node holds, may be null
   * @param blockNumber the height
   * @return the registry in force there, or empty when no binding is active or none is held
   */
  public static Optional<Registry> registryAt(
      final Schedule schedule, final RegistrySet set, final long blockNumber) {
    final Optional<ScheduleEntry> required = requiredHashAt(schedule, blockNumber);
    if (required.isEmpty() || set == null) {
      return Optional.empty();
    }
    return Optional.ofNullable(set.forEntryBlock(required.get().block));
  }

  /**
   * HEIGHT SCHEDULE. Whether the registries this node holds satisfy the binding active at a height.
   *
   * <p>The hash is RECOMPUTED here rather than trusted from the binding built earlier, so that this
   * answer is a positive proof about the bytes the node is holding right now and not a restatement
   * of an earlier decision.
   *
   * @param schedule the parsed schedule
   * @param set the registries this node holds, may be null
   * @param blockNumber the height
   * @param chainId the chain id
   * @return true iff no binding is active there, or a held registry reproduces the required hash
   */
  public static boolean matchesAt(
      final Schedule schedule,
      final RegistrySet set,
      final long blockNumber,
      final long chainId) {
    final Optional<ScheduleEntry> required = requiredHashAt(schedule, blockNumber);
    if (required.isEmpty()) {
      return true;
    }
    if (set == null) {
      return false;
    }
    final Registry r = set.forEntryBlock(required.get().block);
    return r != null && hashFor(r, chainId).equalsIgnoreCase(required.get().hash);
  }

  // ===================================================================================
  // The startup guard
  // ===================================================================================

  /** Outcome of the startup guard. Exposed so tests and diagnostics can assert on it. */
  public enum GateState {
    /** No {@code pqRegistryHash} in genesis: nothing is enforced, exactly as before this change. */
    NOT_ENFORCED_NO_SCHEDULE,
    /** A schedule exists but its first height is still ahead of this node's chain head. */
    NOT_ENFORCED_BELOW_FIRST_HEIGHT,
    /** A binding is active at this height and the loaded registry satisfies it. */
    MATCH,
    /**
     * AERE OPTIUNI-URGENTA: a binding is active, the registry does NOT satisfy it, and an operator
     * explicitly overrode the refusal. The node is running and is NOT verifying certificates.
     */
    OVERRIDDEN_UNSAFE
  }

  /**
   * Refusal to start, or refusal to accept a registry. Carries a stable machine-readable code so
   * fleet tooling can match on it without parsing prose.
   */
  public static final class RegistryConfigException extends IllegalStateException {

    private static final long serialVersionUID = 1L;

    private final String code;

    RegistryConfigException(final String code, final String message) {
      super("[" + code + "] " + message);
      this.code = code;
    }

    /**
     * The stable code, e.g. {@code AERE-PQC-REG-MISMATCH-01}.
     *
     * @return the code
     */
    public String code() {
      return code;
    }
  }

  /**
   * THE GUARD. Verify the registry this node actually loaded against the hash the genesis schedule
   * makes active at the NEXT height this node will be asked to validate, chainHead + 1, and REFUSE
   * TO START on a mismatch.
   *
   * <p>AERE CONSENS-LENS (2026-08-02): chainHead + 1, and not chainHead. That one block of
   * difference was a permanent chain stop, measured on real nodes; the measurement and the
   * reasoning are on the line that computes the height.
   *
   * <p>Call once during startup, from a point where a chain head exists and BEFORE the network and
   * the consensus state machine are started, so that a refusal is a clean refusal to start rather
   * than a mid-flight abort. The same place {@code verifyAttachHeightAgainstChainHeadOrAbort} is
   * called from is correct.
   *
   * @param schedule the parsed {@code config.pqRegistryHash} schedule
   * @param registry the registry this node loaded, or null if it loaded none
   * @param chainHeadNumber this node's local chain head at startup
   * @param chainId the chain id, which is part of the canonical pre-image
   * @return the gate state on success
   * @throws RegistryConfigException when a binding is active and the registry does not satisfy it
   */
  public static GateState verifyOrAbort(
      final Schedule schedule,
      final Registry registry,
      final long chainHeadNumber,
      final long chainId) {
    return verifyOrAbort(
        schedule,
        buildSet(schedule, registry == null ? List.of() : List.of(registry), chainId),
        chainHeadNumber,
        chainId);
  }

  /**
   * AERE HELD-SET SCOPE (2026-08-06). THE SAME GUARD, ASKED OF EVERY REGISTRY THIS NODE HOLDS.
   *
   * <p>WHY THIS OVERLOAD HAD TO EXIST, and it is not tidiness. The height schedule gave a node a HISTORY of
   * registry files, one per rotation the chain has ever performed, precisely so that a node can
   * validate blocks produced under a retired key set. The startup guard was never told. It compared
   * the schedule against ONE registry, the one named by {@code registrySourcePath}, and the history
   * was read 41 lines further down - after the refusal had already been thrown. So the order of two
   * blocks of code WAS the defect: after the first rotation, a node whose primary file is the
   * post-rotation registry and whose history holds the pre-rotation one is correctly configured, and
   * was refused to start with {@code AERE-PQC-REG-MISMATCH-01}. Re-confirmed 2026-08-06 with head at
   * 2554. The consequence, stated plainly: after the first key rotation, no node in the fleet could
   * be restarted with its own correct configuration without hand intervention.
   *
   * <p>The question this asks is unchanged - "is the binding the chain requires at the next height I
   * will validate satisfied by something I hold" - only the word "something" is now honest.
   *
   * @param schedule the parsed {@code config.pqRegistryHash} schedule
   * @param set every registry this node holds, resolved against the schedule
   * @param chainHeadNumber this node's local chain head at startup
   * @param chainId the chain id, which is part of the canonical pre-image
   * @return the gate state on success
   * @throws RegistryConfigException when a binding is active and nothing held satisfies it
   */
  public static GateState verifyOrAbort(
      final Schedule schedule,
      final RegistrySet set,
      final long chainHeadNumber,
      final long chainId) {

    // AERE ROW BINDING. The proofs are signed over a chainId the FILE declares. A registry lifted from
    // the scratch chain 442807 carries proofs that verify perfectly among themselves - they are
    // internally consistent, just for another chain - and would otherwise pass. Fail-closed here,
    // where the node's real chain id is known and the file's is not yet trusted.
    //
    // AERE HELD-SET SCOPE (2026-08-06): over EVERY held file, not only the primary. A history file lifted from
    // the scratch chain is exactly as dangerous as a primary one - it is the file that answers for
    // an interval of history - and before this it was never asked.
    for (final Registry r : set.loaded()) {
      if (r.proofBound() && r.declaredChainId() != chainId) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-BIND-07",
            "AERE PQC ROW-BINDING: registry '"
                + r.sourcePath()
                + "' declares chainId="
                + r.declaredChainId()
                + " and its binding proofs are signed over that value, but this node is on chainId="
                + chainId
                + ". Refusing to start (fail-closed): the proofs in this file are valid, and they "
                + "are valid for a different chain.");
      }
    }

    final Registry registry = set.primary();

    if (!schedule.enforced()) {
      LOG.warn(
          "AERE PQC GENESIS-BINDING: pqRegistryHash is NOT CONFIGURED ({}), so the Falcon registry is NOT bound "
              + "to consensus on this node. The registry currently loaded is {} ({}, {} entries, "
              + "address-bound={}), canonical hash 0x{}. Two nodes holding DIFFERENT registry files "
              + "will disagree about which public key validator index i has, so the same "
              + "certificate can verify on one and fail on the other. Put that hash into genesis as "
              + "config.pqRegistryHash to close this.",
          schedule.source(),
          registry == null ? "(none)" : registry.sourcePath(),
          registry == null ? SourceKind.NONE : registry.kind(),
          registry == null ? 0 : registry.count(),
          registry != null && registry.addressBound(),
          // GENESIS BINDING, measured on a fleet of seven on 2026-08-06: this printed hashV1 next
          // to the text "put this in config.pqRegistryHash", while THE GATE compares hashFor,
          // which for a registry carrying proofs is hashV2. With the printed value put into
          // genesis, all seven nodes start, all seven report the registry loaded, and THE CHAIN
          // STOPS AT H-1. The guard shouts NOT CORRECTLY STAGED, so it is not a silent halt, but
          // the operator who follows the node's own instruction halts the fleet. A wrong
          // instruction is more dangerous than no instruction at all.
          registry == null ? "(no registry)" : hashFor(registry, chainId));
      return GateState.NOT_ENFORCED_NO_SCHEDULE;
    }

    // AERE SIGNED-HEIGHT CHECK (2026-08-06). THE SILENT DEFERRAL. Placed HERE, below the not-enforced exit above,
    // and that position is a rule and not a preference: on chain 2800 config.pqRegistryHash does not
    // exist, schedule.enforced() is false, and the return above is the first executable statement
    // this guard reaches. Nothing new is ever put above it.
    //
    // WHY REFUSING IS RIGHT AND NOT MERELY SAFE. A misbound entry is not a missing file, which an
    // operator can legitimately have; it is a file the operator DOES hold, which reproduces exactly
    // the hash genesis names, and which the fleet signed for a DIFFERENT height. There is no honest
    // reading of it. Refusing at startup also catches it before the height arrives, which is the
    // whole point: an activation day moved under signed proofs is invisible until the day itself.
    if (!set.misbound().isEmpty()) {
      final StringBuilder rows = new StringBuilder();
      for (final Misbound m : set.misbound()) {
        rows.append("    genesis puts registry '")
            .append(m.registryPath())
            .append("' in force FROM BLOCK ")
            .append(m.entryBlock())
            .append(", and every binding proof in that file is signed over bindHeight=")
            .append(m.signedHeight())
            .append("  (entry hash 0x")
            .append(m.entryHash())
            .append(")\n");
      }
      throw new RegistryConfigException(
          "AERE-PQC-REG-BIND-08",
          "AERE PQC SIGNED-HEIGHT: REFUSING TO START - a registry this node holds is scheduled at a height "
              + "its validators never signed for.\n"
              + "  FIELD:  'bindHeight', inside the registry file, versus 'block' of the matching "
              + "entry of config.pqRegistryHash in genesis ("
              + schedule.source()
              + ").\n"
              + "  READ:\n"
              + rows
              + "  EXPECTED: bindHeight and the schedule entry's block are THE SAME NUMBER. Every "
              + "row of a v2 registry carries a Falcon possession proof and an ECDSA claim by that "
              + "validator's own consensus key, and both signatures cover the bind height. A "
              + "registry in force from block B is every one of those validators stating that B is "
              + "the height they agreed to.\n"
              + "  WHY THE HASH DID NOT CATCH THIS: bindHeight is INSIDE the v2 pre-image, so the "
              + "file reproduces its own hash perfectly no matter which height genesis schedules it "
              + "at. Hash-against-hash can never see this; only these two numbers side by side can. "
              + "Measured 2026-08-06 on a network of seven: all seven started, the chain ran, "
              + "agreement was 7 of 7, zero errors, zero refusals.\n"
              + "  WHAT IT WOULD HAVE COST AN ATTACKER OR A HURRIED OPERATOR: moving the activation "
              + "day costs 14 fresh validator signatures when this is checked, and zero when it is "
              + "not.\n"
              + "  REMEDY, and there are exactly two honest ones. EITHER put the schedule entry back "
              + "to the height the file was signed for, on every node, because genesis is the "
              + "document all seven hold byte-identically. OR re-run the key ceremony and have every "
              + "validator re-sign its row for the new height, then set config.pqRegistryHash to the "
              + "NEW hash of the re-signed file - it will be a different hash, because the height is "
              + "inside it.\n"
              + "  DO NOT edit bindHeight in the file. The proofs are over it; the file would stop "
              + "loading at all (AERE-PQC-REG-BIND-03).");
    }

    // AERE CONSENS-LENS (2026-08-02). THE HEIGHT THIS GUARD ASKS ABOUT IS chainHead + 1, and the
    // one-block difference was a PERMANENT CHAIN STOP, measured on real nodes before this line was
    // changed. With a schedule of two entries and a rotation at height X:
    //   - every node runs to X-1 and REFUSES header X (PqRegistryBindingRule,
    //     AERE-PQC-REG-BLOCK-01). Measured: head stopped at 11 with a rotation at 12.
    //   - the operator installs the registry the schedule requires FROM X and restarts. This guard,
    //     asked about the HEAD X-1, demanded the OLD hash and refused to start with
    //     AERE-PQC-REG-MISMATCH-01, exit 2. Measured.
    //   - the operator puts the OLD registry back: the node starts and still cannot pass X.
    //     Measured.
    // Old registry: starts, cannot advance. New registry: cannot start. There was no third file,
    // and the only exit measured was to set the emergency bypass on every node, i.e. to switch
    // the genesis binding off across the whole fleet in order to cross a PLANNED rotation.
    //
    // chainHead + 1 is the question the node can actually act on: the only header it will be
    // offered next is chainHead + 1, and PqRegistryBindingRule judges that header against the entry
    // active AT THAT HEIGHT. Asking the same question here means the startup guard and the
    // per-block rule can no longer disagree, which is the property that was missing. A node halted
    // at X-1 now starts with the registry required from X. A node staged EARLY is refused at
    // startup, and that is the honest verdict: it could not validate the blocks between its head
    // and the rotation, and refusing at startup is better than stalling on the first header.
    final long validationHeight =
        chainHeadNumber == Long.MAX_VALUE ? chainHeadNumber : chainHeadNumber + 1;
    final Optional<ScheduleEntry> active = requiredHashAt(schedule, validationHeight);

    if (active.isEmpty()) {
      final ScheduleEntry first = schedule.entries.get(0);
      // AERE HELD-SET SCOPE: ask the SET, not only the primary. A node staged for the activation may already
      // hold the activation registry as history while still signing under the current one.
      final Registry staged = set.forEntryBlock(first.block());
      final String computed = registry == null ? null : hashFor(registry, chainId);
      if (staged != null) {
        LOG.info(
            "AERE PQC GENESIS-BINDING: registry binding is scheduled to start at block {} and this node's chain "
                + "head is {}, so nothing is enforced yet. The registry already loaded ({}, {} "
                + "entries) ALREADY MATCHES the hash required from block {}: 0x{}. This node is "
                + "correctly staged for the activation.",
            first.block(),
            chainHeadNumber,
            staged.sourcePath(),
            staged.count(),
            first.block(),
            hashFor(staged, chainId));
      } else {
        LOG.error(
            "AERE PQC GENESIS-BINDING: registry binding starts at block {} and this node's chain head is {}, so "
                + "nothing is enforced yet AND THIS NODE IS NOT CORRECTLY STAGED. Required from "
                + "block {}: 0x{}. Loaded here: {}. This node will run normally and will then "
                + "REFUSE the header at block {} (AERE-PQC-REG-BLOCK-01) and stop there. Install "
                + "the registry named above AT THAT HALT and restart. Do NOT install it earlier: "
                + "from the moment it is installed this node can no longer validate the blocks "
                + "between here and the rotation, and it will be refused at startup. NOTE the "
                + "honest limitation: this guard runs at STARTUP only, so it will NOT stop this "
                + "node while it keeps running.",
            first.block(),
            chainHeadNumber,
            first.block(),
            first.hash(),
            computed == null ? "NO REGISTRY LOADED AT ALL" : "0x" + computed,
            first.block());
      }
      return GateState.NOT_ENFORCED_BELOW_FIRST_HEIGHT;
    }

    final ScheduleEntry required = active.get();

    if (set.count() == 0) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-MISMATCH-02",
          "AERE PQC GENESIS-BINDING: REFUSING TO START.\n"
              + "  EXPECTED: a Falcon validator registry whose canonical hash is\n"
              + "              0x"
              + required.hash()
              + "\n"
              + "            required from block "
              + required.block()
              + " by genesis config.pqRegistryHash ("
              + schedule.source()
              + ").\n"
              + "  FOUND:    NO REGISTRY AT ALL. None of the three registry sources is configured.\n"
              + "            Searched, in this order:\n"
              + "              1) aere.falcon.genesis  / AERE_FALCON_GENESIS   (genesis manifest)\n"
              + "              2) aere.falcon.manifest / AERE_FALCON_MANIFEST  (late-anchor)\n"
              + "              3) aere.falcon.registry / AERE_FALCON_REGISTRY  (legacy properties)\n"
              + "  CHAIN HEAD: "
              + chainHeadNumber
              + "   NEXT HEIGHT TO VALIDATE: "
              + validationHeight
              + "   (the binding above is the one active AT THAT HEIGHT)\n"
              + "  CHAIN ID: "
              + chainId
              + "\n"
              + "  WHY THIS IS FATAL: from block "
              + required.block()
              + " this chain states which registry every node must hold. A node with no registry "
              + "verifies no Falcon seal at all, so it would sit in the validator set reporting "
              + "itself healthy while contributing nothing to the post-quantum layer.\n"
              + "  REMEDY: point one of the three properties above at the registry file whose hash "
              + "is 0x"
              + required.hash()
              + ", then restart. Compute a file's hash with:\n"
              + "            java -cp <besu lib> "
              + "org.hyperledger.besu.consensus.common.bft.tools.PqRegistryHashTool "
              + "<file> --chain-id "
              + chainId);
    }

    final String computed = hashFor(registry, chainId);
    // AERE HELD-SET SCOPE (2026-08-06): the binding is satisfied by ANY file this node holds for this entry,
    // not only by the one it signs with. Before this line the answer came from the primary registry
    // alone, and after the first rotation the primary is by definition NOT the file that answers for
    // the interval below the rotation.
    final Registry bound = set.forEntryBlock(required.block());
    if (bound != null) {
      LOG.info(
          "AERE PQC GENESIS-BINDING: registry binding SATISFIED. Loaded {} ({}, {} entries, address-bound={}); "
              + "canonical hash 0x{} equals the hash required from block {} by genesis "
              + "config.pqRegistryHash, read from [{}]. Chain head {}, chainId {}. This node holds "
              + "{} registry file(s) in total. {}",
          bound.sourcePath(),
          bound.kind(),
          bound.count(),
          bound.addressBound(),
          hashFor(bound, chainId),
          required.block(),
          // AERE GENESIS BINDING: naming the PROVENANCE of the schedule is not decoration. The whole defect
          // class is "a value that came from somewhere nobody checked", so a line that says the
          // binding is satisfied without saying what it was read from asserts more than it knows.
          schedule.source(),
          chainHeadNumber,
          chainId,
          set.count(),
          nextAfter(schedule, validationHeight)
              .map(
                  n ->
                      "NEXT ROTATION: from block "
                          + n.block()
                          + " this node must hold a registry hashing to 0x"
                          + n.hash()
                          + (set.forEntryBlock(n.block()) != null
                              ? " - already satisfied by a file this node holds."
                              : " - NOTHING this node holds satisfies it. This node will run"
                                  + " to block "
                                  + (n.block() - 1)
                                  + ", REFUSE the header at "
                                  + n.block()
                                  + " (AERE-PQC-REG-BLOCK-01) and stop there. Install the new file"
                                  + " and name it in "
                                  + "aere.falcon.registry.history, then restart."))
              .orElse("No further rotation is scheduled."));
      return GateState.MATCH;
    }

    throw new RegistryConfigException(
        "AERE-PQC-REG-MISMATCH-01",
        "AERE PQC GENESIS-BINDING: REFUSING TO START - the Falcon validator registry on this node is NOT the one "
            + "this chain requires.\n"
            + "  EXPECTED hash: 0x"
            + required.hash()
            + "\n"
            + "                 required from block "
            + required.block()
            + " by genesis config.pqRegistryHash ("
            + schedule.source()
            + ")\n"
            + "  FOUND    hash: 0x"
            + computed
            + "\n"
            + "  CHAIN HEAD: "
            + chainHeadNumber
            + "   NEXT HEIGHT TO VALIDATE: "
            + validationHeight
            + "   (the binding above is the one active AT THAT HEIGHT)\n"
            + "  CHAIN ID: "
            + chainId
            + "   (chainId is part of the hashed pre-image)\n"
            + "  FULL SCHEDULE: "
            + schedule
            + "\n"
            + describeHeld(set, chainId)
            + describeRegistry(registry, chainId)
            + "  WHY THIS IS FATAL: this file decides which Falcon public key belongs to validator "
            + "index i. A node holding a different file disagrees with its peers about who index i "
            + "is, so the SAME certificate verifies on one node and fails on another and the "
            + "network splits with no attacker involved. Starting with the wrong file is strictly "
            + "worse than not starting.\n"
            + "  HOW TO FIND THE WRONG ROW: every node prints the per-index fingerprints above. "
            + "Compare them with a node that starts cleanly; the first index that differs is the "
            + "row that was changed. The fingerprints are keccak digests, so they can be pasted "
            + "into a chat without moving key material.\n"
            + "  REMEDY: this node must HOLD a file whose canonical hash is 0x"
            + required.hash()
            + ". It does not have to be the file this node signs with: name it in "
            + "aere.falcon.registry.history (comma-separated) and every file listed there answers "
            + "for the interval the schedule gives it. That list is never pruned - one file per "
            + "rotation the chain has ever performed, kept forever. Then restart. To check a "
            + "candidate file before restarting:\n"
            + "            java -cp <besu lib> "
            + "org.hyperledger.besu.consensus.common.bft.tools.PqRegistryHashTool "
            + "<file> --chain-id "
            + chainId
            + "\n"
            + "  DO NOT 'fix' this by editing genesis. The genesis value is what the rest of the "
            + "fleet agrees on; changing it on this node alone makes this node the odd one out.");
  }

  /**
   * AERE HELD-SET SCOPE. Every registry file this node holds and which scheduled interval each one answers for.
   * Without this an operator reading {@code MISMATCH-01} cannot tell "I gave this node one file and
   * it is the wrong one" from "I gave it four and none covers this height", which are different
   * mistakes with different fixes.
   */
  private static String describeHeld(final RegistrySet set, final long chainId) {
    final StringBuilder b = new StringBuilder();
    b.append("  REGISTRY FILES THIS NODE HOLDS: ").append(set.count()).append('\n');
    for (final Registry r : set.loaded()) {
      final String h = hashFor(r, chainId);
      Long covers = null;
      for (final Long blk : set.coveredEntryBlocks()) {
        if (set.forEntryBlock(blk) == r) {
          covers = blk;
          break;
        }
      }
      b.append("    ")
          .append(r.sourcePath())
          .append("  hash=0x")
          .append(h)
          .append("  bindHeight=")
          .append(r.proofBound() ? Long.toString(r.bindHeight()) : "(v1, unsigned)")
          .append("  covers=")
          .append(covers == null ? "NO SCHEDULED ENTRY" : "from block " + covers)
          .append('\n');
    }
    if (!set.uncoveredEntryBlocks().isEmpty()) {
      b.append("    scheduled heights covered by NOTHING held here: ")
          .append(set.uncoveredEntryBlocks())
          .append('\n');
    }
    return b.toString();
  }

  /** The "what I found" block of a refusal: source, shape, both hashes, per-index fingerprints. */
  private static String describeRegistry(final Registry registry, final long chainId) {
    final StringBuilder b = new StringBuilder();
    b.append("  REGISTRY ACTUALLY LOADED:\n");
    b.append("    source      : ").append(registry.sourcePath()).append('\n');
    b.append("    source kind : ").append(registry.kind()).append('\n');
    b.append("    entries     : ").append(registry.count()).append('\n');
    b.append("    addressBound: ").append(registry.addressBound()).append('\n');
    b.append("    format:       ")
        .append(registry.proofBound() ? "v2, binding proofs present" : "v1, NO binding proofs")
        .append('\n');
    // GENESIS BINDING: the report printed both v1 and v2 without saying WHICH one goes into
    // genesis, and whoever took the last value off the screen took v1 and halted the fleet at
    // H-1. The one that matters is now named explicitly, and it is the very one the gate
    // compares: hashFor.
    b.append("    >>> FOR config.pqRegistryHash: 0x")
        .append(hashFor(registry, chainId))
        .append("   <<< this one, and only this one\n");
    if (registry.proofBound()) {
      b.append("    bindHeight:   ").append(registry.bindHeight()).append('\n');
      b.append("    canonical v2: 0x").append(hashV2(registry, chainId)).append("   (= the one above)\n");
    }
    b.append("    canonical v1: 0x").append(hashV1(registry, chainId))
        .append(registry.proofBound() ? "   (NOT this one: the registry carries proofs)\n" : "   (= the one above)\n");
    b.append("    legacy   v0 : 0x")
        .append(hashV0Legacy(registry))
        .append("   (the older concat form, for cross-checking the genesis alloc anchor only)\n");
    b.append("    per-index fingerprints, keccak256(addr||pk) first 8 hex:\n");
    final int shown = Math.min(registry.count(), MAX_ENTRIES_IN_REPORT);
    for (int i = 0; i < shown; i++) {
      final Entry e = registry.entries.get(i);
      b.append("      [")
          .append(i)
          .append("] ")
          .append(fingerprint(registry, i))
          .append("  pkLen=")
          .append(e.publicKey.length);
      if (e.address != null) {
        b.append("  addr=0x").append(hex(e.address));
      }
      b.append('\n');
    }
    if (registry.count() > shown) {
      b.append("      ... ").append(registry.count() - shown).append(" more entries\n");
    }
    return b.toString();
  }

  // ===================================================================================
  // Small helpers. Deliberately local so this class needs nothing from Besu itself and
  // can be compiled, hashed and tested standalone.
  // ===================================================================================

  private static JsonNode readJson(final Path path) {
    try {
      return new ObjectMapper().readTree(Files.readAllBytes(path));
    } catch (final IOException e) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-13",
          "AERE PQC GENESIS-BINDING: cannot read or parse JSON at '"
              + path
              + "': "
              + e
              + ". Refusing (fail-closed).");
    }
  }

  private static int parseIndexOrThrow(final String raw, final String source) {
    try {
      final int i = Integer.parseInt(raw.trim());
      if (i < 0) {
        throw new NumberFormatException("negative");
      }
      return i;
    } catch (final NumberFormatException e) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-14",
          "AERE PQC GENESIS-BINDING: registry '"
              + source
              + "' has the unrecognised key '"
              + raw
              + "'. Every key must be 'count', a non-negative validator index, or '<index>.addr'. "
              + "Refusing (fail-closed): the old loader SKIPPED keys it did not understand and "
              + "logged a warning, which means a typo'd index silently produced a smaller registry "
              + "that still hashed to something.");
    }
  }

  /**
   * AERE ROW BINDING. Parse an OPTIONAL non-negative header field: absent means -1, present means it must
   * be a well formed non-negative number. Absent-or-garbage is never collapsed into a default,
   * because a default is how a threshold quietly becomes zero.
   */
  private static long parseOptionalLong(
      final String raw, final String what, final String source) {
    if (raw == null || raw.trim().isEmpty()) {
      return -1L;
    }
    final long v;
    try {
      v = Long.parseLong(raw.trim());
    } catch (final NumberFormatException e) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-23",
          "AERE PQC ROW-BINDING: registry '"
              + source
              + "' has "
              + what
              + "='"
              + raw
              + "', which is not a number. Refusing (fail-closed).");
    }
    if (v < 0) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-23",
          "AERE PQC ROW-BINDING: registry '"
              + source
              + "' has a negative "
              + what
              + " ("
              + v
              + "). Refusing (fail-closed).");
    }
    return v;
  }

  private static int parsePositiveInt(final String raw, final String what, final String source) {
    try {
      final int v = Integer.parseInt(raw.trim());
      if (v <= 0) {
        throw new NumberFormatException("not positive");
      }
      return v;
    } catch (final NumberFormatException e) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-15",
          "AERE PQC GENESIS-BINDING: registry '"
              + source
              + "' has a malformed "
              + what
              + " '"
              + raw
              + "'. Refusing (fail-closed).");
    }
  }

  /**
   * Strict hex: optional {@code 0x}, then an EVEN number of hex digits and nothing else.
   *
   * <p>Deliberately NOT the lenient parser the old loader used. Lenient parsing accepts an odd digit
   * count and silently left-pads, so a public key that lost one character would load as a DIFFERENT
   * key with no complaint, and hash to something that looks perfectly valid.
   */
  private static byte[] strictHex(final String raw, final String what, final String source) {
    String s = raw == null ? "" : raw.trim();
    if (s.startsWith("0x") || s.startsWith("0X")) {
      s = s.substring(2);
    }
    if (s.isEmpty() || (s.length() & 1) == 1) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-LOAD-16",
          "AERE PQC GENESIS-BINDING: registry '"
              + source
              + "' "
              + what
              + " has "
              + s.length()
              + " hex digits, which is "
              + (s.isEmpty() ? "empty" : "ODD")
              + ". Refusing (fail-closed): a lenient parser would left-pad this and load a "
              + "DIFFERENT key without saying anything.");
    }
    final byte[] out = new byte[s.length() / 2];
    for (int i = 0; i < out.length; i++) {
      final int hi = Character.digit(s.charAt(2 * i), 16);
      final int lo = Character.digit(s.charAt(2 * i + 1), 16);
      if (hi < 0 || lo < 0) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-LOAD-17",
            "AERE PQC GENESIS-BINDING: registry '"
                + source
                + "' "
                + what
                + " contains a non-hex character at position "
                + (2 * i)
                + ". Refusing (fail-closed).");
      }
      out[i] = (byte) ((hi << 4) | lo);
    }
    return out;
  }

  private static String normHash(final String raw, final String source) {
    String s = raw == null ? "" : raw.trim();
    if (s.startsWith("0x") || s.startsWith("0X")) {
      s = s.substring(2);
    }
    s = s.toLowerCase(Locale.ROOT);
    if (s.length() != 64) {
      throw new RegistryConfigException(
          "AERE-PQC-REG-SCHED-06",
          "AERE PQC GENESIS-BINDING: "
              + source
              + " carries the hash '"
              + raw
              + "' which is "
              + s.length()
              + " hex digits, not 64. Refusing to start (fail-closed).");
    }
    for (int i = 0; i < 64; i++) {
      if (Character.digit(s.charAt(i), 16) < 0) {
        throw new RegistryConfigException(
            "AERE-PQC-REG-SCHED-07",
            "AERE PQC GENESIS-BINDING: " + source + " hash '" + raw + "' is not hexadecimal. Refusing to start.");
      }
    }
    return s;
  }

  private static void writeAll(final java.io.ByteArrayOutputStream out, final byte[] b) {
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

  private static String keccakHex(final byte[] input) {
    final KeccakDigest kd = new KeccakDigest(256);
    kd.update(input, 0, input.length);
    final byte[] d = new byte[32];
    kd.doFinal(d, 0);
    return hex(d);
  }

  private static String hex(final byte[] b) {
    final StringBuilder s = new StringBuilder(b.length * 2);
    for (final byte x : b) {
      s.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
    }
    return s.toString();
  }
}
