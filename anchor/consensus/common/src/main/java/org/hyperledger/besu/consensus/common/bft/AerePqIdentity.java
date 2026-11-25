/*
 * AERE AIP-22 stage 3: the post-quantum validator identity, in ONE place.
 *
 * WHAT IT DOES. From the activation height H_id, a validator is its 20-byte id (PqRegistryV3), not its
 * ECDSA address. Upstream QBFT works entirely on two 20-byte things - the AUTHOR of a signed message and
 * the validator LIST - so the switch is a TRANSLATION applied at the few places where an ECDSA address
 * is born, and nowhere else (the choke points are listed in the AIP-22 plan, section 9.4):
 *
 *   author(recovered, h)   the author of a message or commit seal at height h: the id of the v3 row
 *                          whose ecdsa.addr is the recovered address when h >= H_id, the address itself
 *                          otherwise (an address with no row is then simply not in the set, and its
 *                          message does not count - the upstream checks already say so)
 *   translateSet(set, b)   the validator set after block b = H_id - 1 becomes the sorted ids of its
 *                          members (VoteTallyUpdater), so extraData(H_id) carries ids and H_id is the
 *                          first block sealed by ids; a member without a v3 row is a configuration
 *                          FAULT that throws, never a silent drop
 *   local(address, h)      this node's own identity at height h (coinbase, proposer check)
 *   isLocal(c, a, h)       whether a 20-byte value is this node at height h, i.e. equals local(a, h)
 *   transportTargets(ids)  the RLPx node-key addresses to send consensus messages to, from the rows'
 *                          transport field in EVERY installed epoch that lists the id (D-571: the
 *                          message carries no height here); empty when some epoch lists an id with
 *                          none (send to every peer then)
 *
 * DISARMED unless installed: with no configuration every function is the identity, so a build that
 * carries this class and is never configured behaves exactly as before, byte for byte.
 *
 * Configuration (system properties, like every AERE rule, read once at startup):
 *   aere.pq.identityBlock      H_id
 *   aere.pq.registryV3         comma list of v3 manifests (JSON), each bound at its own bindHeight
 *   aere.pq.registryV3.hashes  comma list "bindHeight:0xhash" - the pinned hash of every epoch; an
 *                              epoch without a pin refuses startup (a registry nobody pinned is a file)
 *
 * NOT here (stated): the PQ seal registry lookups (index -> address) move to ids through the v3 epoch
 * entering the registry schedule; the per-message PQ seal authorship check (SPEC 2.6 rule 2) then
 * compares id with id.
 */
package org.hyperledger.besu.consensus.common.bft;

import org.hyperledger.besu.datatypes.Address;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.NavigableMap;
import java.util.Optional;
import java.util.TreeMap;
import java.util.TreeSet;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.base.Splitter;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** The AIP-22 identity translation. */
public final class AerePqIdentity {

  private static final Logger LOG = LoggerFactory.getLogger(AerePqIdentity.class);

  /** H_id. */
  public static final String PROPERTY_BLOCK = "aere.pq.identityBlock";

  /** The v3 manifests. */
  public static final String PROPERTY_REGISTRIES = "aere.pq.registryV3";

  /** The pinned hashes of the v3 manifests. */
  public static final String PROPERTY_HASHES = "aere.pq.registryV3.hashes";

  /**
   * AIP-22 stage 3b: H_k, the height from which the keys that SEAL come from the v3 epoch in force
   * (instead of the Falcon registry schedule and the hybrid registry). Must be the bindHeight of a v3
   * epoch and at or above H_id. Unset: the keys stay where they are (stage 3a).
   */
  public static final String PROPERTY_KEYS_FROM = "aere.pq.registryV3.keysFrom";

  /** No H_k: the v3 epochs never supply keys. */
  public static final long NEVER = Long.MAX_VALUE;

  /**
   * An installed configuration.
   *
   * @param identityBlock H_id
   * @param epochs v3 epochs by bindHeight
   * @param keysFrom H_k, or {@link #NEVER}
   */
  public record Config(
      long identityBlock, NavigableMap<Long, PqRegistryV3.Registry> epochs, long keysFrom) {

    /**
     * A stage-3a configuration: identity only, keys stay in the existing registries.
     *
     * @param identityBlock H_id
     * @param epochs v3 epochs by bindHeight
     */
    public Config(final long identityBlock, final NavigableMap<Long, PqRegistryV3.Registry> epochs) {
      this(identityBlock, epochs, NEVER);
    }
  }

  /** A configuration fault of the identity switch. */
  public static final class IdentityException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /**
     * A fault.
     *
     * @param message what is wrong
     */
    public IdentityException(final String message) {
      super("AERE-PQC-ID: " + message);
    }
  }

  private static volatile Config config;

  private AerePqIdentity() {}

  /**
   * Installs a configuration (startup, or a test). Checks that H_id has an epoch bound at or below it.
   *
   * @param c the configuration, or null to disarm
   */
  public static void install(final Config c) {
    if (c != null && c.epochs().floorEntry(c.identityBlock()) == null) {
      throw new IdentityException(
          "no v3 registry epoch is bound at or below the identity height " + c.identityBlock());
    }
    if (c != null && c.keysFrom() != NEVER) {
      // H_k switches where the keys come FROM; it must fall on an epoch boundary at or after H_id, so
      // the epoch that starts supplying keys is a whole epoch, verified and pinned like every other
      if (c.keysFrom() < c.identityBlock() || !c.epochs().containsKey(c.keysFrom())) {
        throw new IdentityException(
            PROPERTY_KEYS_FROM
                + "="
                + c.keysFrom()
                + " must be the bindHeight of a v3 epoch at or above the identity height "
                + c.identityBlock()
                + " (epochs "
                + c.epochs().keySet()
                + ")");
      }
    }
    config = c;
    if (c != null) {
      LOG.info(
          "AERE PQ IDENTITY: ARMED - validators are post-quantum ids from height {}; v3 epochs {}{}",
          c.identityBlock(),
          c.epochs().keySet(),
          c.keysFrom() == NEVER
              ? ""
              : "; the keys that seal come from the v3 epoch in force from height " + c.keysFrom());
    }
  }

  /** Disarms (tests). */
  public static void uninstall() {
    config = null;
  }

  /**
   * The installed configuration.
   *
   * @return it, if armed
   */
  public static Optional<Config> installed() {
    return Optional.ofNullable(config);
  }

  /**
   * Reads the configuration from the system properties and installs it. No property: stays disarmed.
   *
   * @param chainId the chain
   * @param requiredAt the schemes every row must carry, as the scheme schedule names them at a height
   */
  public static void installFromSystemProperties(
      final long chainId, final java.util.function.LongFunction<List<String>> requiredAt) {
    final String block = System.getProperty(PROPERTY_BLOCK);
    if (block == null || block.isBlank()) {
      return;
    }
    final long h = Long.parseLong(block.trim());
    final List<String> requiredSchemes = requiredAt.apply(h);
    final String files = System.getProperty(PROPERTY_REGISTRIES, "");
    final String hashes = System.getProperty(PROPERTY_HASHES, "");
    final TreeMap<Long, Bytes32> pins = new TreeMap<>();
    for (final String p : Splitter.on(',').omitEmptyStrings().trimResults().split(hashes)) {
      final int i = p.indexOf(':');
      if (i < 0) {
        throw new IdentityException(PROPERTY_HASHES + " entry '" + p + "' is not bindHeight:0xhash");
      }
      pins.put(Long.parseLong(p.substring(0, i)), Bytes32.fromHexString(p.substring(i + 1)));
    }
    final ObjectMapper m = new ObjectMapper();
    final List<PqRegistryV3.Registry> loaded = new ArrayList<>();
    PqRegistryV3.Registry previous = null;
    final List<Path> paths = new ArrayList<>();
    for (final String f : Splitter.on(',').omitEmptyStrings().trimResults().split(files)) {
      paths.add(Path.of(f));
    }
    // epochs are loaded in bindHeight order, each against the one before it (rotations)
    final TreeMap<Long, com.fasterxml.jackson.databind.JsonNode> byHeight = new TreeMap<>();
    for (final Path p : paths) {
      try {
        final com.fasterxml.jackson.databind.JsonNode j = m.readTree(Files.readString(p));
        byHeight.put(j.path("bindHeight").asLong(-1), j);
      } catch (final IOException e) {
        throw new IdentityException("cannot read v3 manifest " + p + ": " + e.getMessage());
      }
    }
    for (final var e : byHeight.entrySet()) {
      final Bytes32 pin = pins.get(e.getKey());
      if (pin == null) {
        throw new IdentityException(
            "the v3 epoch bound at " + e.getKey() + " has no pinned hash in " + PROPERTY_HASHES);
      }
      final boolean switchEpoch = previous == null;
      final PqRegistryV3.Registry r =
          PqRegistryV3.loadPinned(e.getValue(), chainId, requiredSchemes, previous, switchEpoch, pin);
      loaded.add(r);
      previous = r;
    }
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    for (final PqRegistryV3.Registry r : loaded) {
      epochs.put(r.bindHeight(), r);
    }
    final String keysFrom = System.getProperty(PROPERTY_KEYS_FROM);
    install(
        new Config(
            h,
            Collections.unmodifiableNavigableMap(epochs),
            keysFrom == null || keysFrom.isBlank() ? NEVER : Long.parseLong(keysFrom.trim())));
  }

  // ---------------------------------------------------------------------------------------------
  // AIP-22 stage 3b: the keys that seal, from the v3 epoch in force

  /**
   * Whether the keys that seal at this height come from the v3 epoch in force (at or above H_k).
   * Every key lookup asks this first; below H_k (and disarmed) it answers false and the caller uses
   * its existing registry, untouched.
   *
   * @param height the height the key is asked for, in the caller's own convention (the parent of an
   *     anchor for a certificate seal)
   * @return true from H_k when armed
   */
  public static boolean keysFromV3(final long height) {
    final Config c = config;
    return c != null && height >= c.keysFrom();
  }

  /**
   * The public key of a registry index for a scheme at a height, from the v3 epoch in force, in the
   * form the existing registries carry it: Falcon-512 WITHOUT the 0x09 header byte (the 896-byte h
   * that {@code FalconPublicKeyParameters} takes), SLH-DSA-SHA2-128s as its 32 bytes. Empty when the
   * epoch has no such row or key: the caller then has NO key (fail closed), it never falls back to
   * the old registries, because above H_k they are no longer the key set the chain requires.
   *
   * @param height the height (see {@link #keysFromV3})
   * @param index the registry index carried by the seal
   * @param schemeId e.g. "falcon-512"
   * @return the key, or empty
   */
  public static Optional<byte[]> v3KeyAt(final long height, final int index, final String schemeId) {
    return epochAt(height)
        .filter(r -> index >= 0 && index < r.rows().size())
        .map(r -> r.rows().get(index))
        .flatMap(row -> row.key(schemeId))
        .map(
            k ->
                "falcon-512".equals(schemeId)
                    ? java.util.Arrays.copyOfRange(k.publicKey(), 1, k.publicKey().length)
                    : k.publicKey().clone());
  }

  /**
   * AIP-22 stage 3b-ii: the index of the row of the v3 epoch in force that carries a given public key
   * for a scheme (the key in the registry form of {@link #v3KeyAt}). How a node finds, per epoch,
   * which row is its own: indices move between epochs, so a key file's index cannot say it.
   *
   * @param height the height
   * @param schemeId e.g. "falcon-512"
   * @param publicKey the key, registry form
   * @return the row index, or empty when no row of that epoch carries the key
   */
  public static Optional<Integer> v3IndexOfKey(
      final long height, final String schemeId, final byte[] publicKey) {
    final Optional<PqRegistryV3.Registry> r = epochAt(height);
    if (r.isEmpty() || publicKey == null) {
      return Optional.empty();
    }
    for (final PqRegistryV3.Row row : r.get().rows()) {
      final Optional<byte[]> k = v3KeyAt(height, row.index(), schemeId);
      if (k.isPresent() && java.util.Arrays.equals(k.get(), publicKey)) {
        return Optional.of(row.index());
      }
    }
    return Optional.empty();
  }

  /**
   * The id of a registry index at a height, from the v3 epoch in force (stage 3b: the index names
   * the v3 row directly, from H_k).
   *
   * @param height the height
   * @param index the registry index
   * @return the 20-byte id as an address, or empty when the epoch has no such row
   */
  public static Optional<Address> v3IdAt(final long height, final int index) {
    return epochAt(height)
        .filter(r -> index >= 0 && index < r.rows().size())
        .map(r -> Address.wrap(Bytes.wrap(r.rows().get(index).id())));
  }

  /**
   * THE CONTINUITY GUARD, run once at startup when H_k is configured: switching the SOURCE of the
   * keys at H_k must not change any key. Every key of every row of the epoch in force at H_k must be
   * exactly the key the existing registries give that index just below H_k; only a LATER epoch may
   * rotate, and only through the rotation signatures of the old keys, which the v3 loader verifies.
   * A mismatch, or a key the existing registries cannot produce, refuses startup (fail closed): a
   * node that swapped keys at H_k would accept seals no other node accepts.
   *
   * @param keysBefore (index, schemeId) to the key the existing registries give at H_k - 1, in the
   *     registry form (see {@link #v3KeyAt})
   */
  public static void verifyKeyContinuity(
      final java.util.function.BiFunction<Integer, String, Optional<byte[]>> keysBefore) {
    final Config c = config;
    if (c == null || c.keysFrom() == NEVER) {
      return;
    }
    final PqRegistryV3.Registry r = c.epochs().get(c.keysFrom());
    int checked = 0;
    for (final PqRegistryV3.Row row : r.rows()) {
      for (final PqRegistryV3.Key k : row.keys().values()) {
        final String scheme = k.scheme().id();
        final byte[] v3 = v3KeyAt(c.keysFrom(), row.index(), scheme).orElseThrow();
        final Optional<byte[]> before = keysBefore.apply(row.index(), scheme);
        if (before.isEmpty() || !java.util.Arrays.equals(before.get(), v3)) {
          throw new IdentityException(
              "continuity at "
                  + PROPERTY_KEYS_FROM
                  + "="
                  + c.keysFrom()
                  + ": row "
                  + row.index()
                  + " "
                  + scheme
                  + (before.isEmpty()
                      ? " has no key in the existing registries at " + (c.keysFrom() - 1)
                      : " differs from the key the existing registries give at " + (c.keysFrom() - 1))
                  + "; switching the key source must not change a key (a rotation belongs in a later"
                  + " epoch, signed by the old keys)");
        }
        checked++;
      }
    }
    LOG.info(
        "AERE PQ IDENTITY: key continuity at {} verified, {} keys of {} rows equal the existing"
            + " registries at {}",
        c.keysFrom(),
        checked,
        r.rows().size(),
        c.keysFrom() - 1);
  }

  // ---------------------------------------------------------------------------------------------

  /**
   * Whether ids are the identity at this height.
   *
   * @param height the height
   * @return true from H_id when armed
   */
  public static boolean active(final long height) {
    final Config c = config;
    return c != null && height >= c.identityBlock();
  }

  /**
   * The v3 epoch in force at a height.
   *
   * @param height the height
   * @return the epoch, if armed and one is bound at or below it
   */
  public static Optional<PqRegistryV3.Registry> epochAt(final long height) {
    final Config c = config;
    if (c == null) {
      return Optional.empty();
    }
    final var e = c.epochs().floorEntry(height);
    return e == null ? Optional.empty() : Optional.of(e.getValue());
  }

  /**
   * The author of a message or commit seal whose ECDSA signature recovered to this address.
   *
   * @param recovered the recovered address
   * @param height the height the message or seal is for
   * @return the id from H_id (when a row links the address), the address otherwise; null when the
   *     signature did not recover (recovered is null), at every height
   */
  public static Address author(final Address recovered, final long height) {
    // AERE D-620 (2026-11-19, GHSA-pvgm-f647-f7vc, GHSA-2vfg-f2fr-2jrv): a signature that does not recover to a public key has no
    // author at any height. Null stays null, so the upstream null checks refuse the commit seal (BftCommitSealsValidationRule) or the
    // message; from H_id the lookup below dereferenced it and threw first, inside getCommitters, before those checks could see it.
    if (recovered == null) {
      return null;
    }
    if (!active(height)) {
      return recovered;
    }
    return idOfEcdsa(recovered.getBytes().toArrayUnsafe(), height)
        .map(i -> Address.wrap(Bytes.wrap(i)))
        .orElse(recovered);
  }

  /**
   * The id an ECDSA address links to at a height. The ecdsa link is required only in the switch epoch
   * (AIP-22 3.2) and a later epoch may omit it, while messages still travel with an ECDSA signature
   * until stage 4; so the link is INHERITED by id: the most recent epoch at or below the height that
   * links this address names the id, and that id must still be registered in the epoch in force (a
   * removed id's old link means nothing). A new id that never carried a link has no ECDSA author, so
   * its classical messages cannot count before stage 4: stated in the plan (9.5), not hidden.
   *
   * <p>CORRECTED 2026-11-01 (AIP-22 stage E, draft 10.9 "Key registration", package E06): "until stage 4" above says
   * too little. The link is required for a COMMIT until H_e (stage E): from H_fin a commit has an author only when the
   * id of its index is the id its ECDSA commit seal's signer resolves to here ({@code AerePqFinality.authorFromSeal}),
   * so a row without a link has no commit vote below H_e. And it is required for the OWN identity at every height, with
   * no stage boundary: {@link #local} and {@link #isLocal} judge this node by the id its node key resolves to here, so
   * a row without a link (or a node left on a node key whose link a newer epoch replaced) does not recognize itself in
   * the set. The startup guard KEY-NEXT-02 refuses such a node instead of skipping it ({@code
   * FalconSealSupport.keyNext02IdentityRefusal}). The rule of this method is unchanged; only its description was short.
   */
  private static Optional<byte[]> idOfEcdsa(final byte[] address, final long height) {
    final Config c = config;
    if (c == null) {
      return Optional.empty();
    }
    final var head = c.epochs().floorEntry(height);
    if (head == null) {
      return Optional.empty();
    }
    // ids that a NEWER epoch already links to some address: an older link of another address to such an
    // id is superseded (the id moved its ECDSA key), so that older address no longer authors as the id
    final java.util.Set<Bytes> relinked = new java.util.HashSet<>();
    for (final PqRegistryV3.Registry e : c.epochs().headMap(height, true).descendingMap().values()) {
      final Optional<PqRegistryV3.Row> linked = e.rowOfEcdsa(address);
      if (linked.isPresent()) {
        final byte[] i = linked.get().id();
        return !relinked.contains(Bytes.wrap(i)) && head.getValue().rowOf(i).isPresent()
            ? Optional.of(i)
            : Optional.empty();
      }
      for (final PqRegistryV3.Row r : e.rows()) {
        if (r.ecdsaAddress() != null) {
          relinked.add(Bytes.wrap(r.id()));
        }
      }
    }
    return Optional.empty();
  }

  /**
   * The ECDSA address whose link names an id at a height (E14, 2026-11-17, for the end height of stage E, AERE-PQC-E-07):
   * the link of the most recent epoch at or below the height whose row for the id carries one, kept only when {@link
   * #idOfEcdsa} resolves that address back to the id there (so a link a newer epoch gave to another id, or an id not in the
   * epoch in force, is no link). The one rule is {@link #idOfEcdsa}; this only names the address it would accept.
   *
   * @param id the id (20 bytes)
   * @param height the height
   * @return the linked address, empty when the id has no ECDSA link at the height (or nothing is armed)
   */
  public static Optional<Address> linkedEcdsaOf(final byte[] id, final long height) {
    final Config c = config;
    if (c == null || id == null) {
      return Optional.empty();
    }
    for (final PqRegistryV3.Registry e : c.epochs().headMap(height, true).descendingMap().values()) {
      final Optional<PqRegistryV3.Row> r = e.rowOf(id);
      if (r.isPresent() && r.get().ecdsaAddress() != null) {
        final byte[] a = r.get().ecdsaAddress();
        final Optional<byte[]> back = idOfEcdsa(a, height);
        return back.isPresent() && java.util.Arrays.equals(back.get(), id)
            ? Optional.of(Address.wrap(Bytes.wrap(a)))
            : Optional.empty();
      }
    }
    return Optional.empty();
  }

  /**
   * This node's identity at a height.
   *
   * @param localEcdsa the node's ECDSA address
   * @param height the height
   * @return the id from H_id when the node has a row, the address otherwise
   */
  public static Address local(final Address localEcdsa, final long height) {
    return author(localEcdsa, height);
  }

  /**
   * Whether a 20-byte value is this node AT A HEIGHT: exactly the value {@link #local} gives this node at
   * that height (its address below H_id or without a link; from H_id, the id its address links to by the
   * rule of the inherited link, in the epoch in force at the height, an id linked again excluded).
   *
   * <p>D-571 (2026-10-29): the earlier form took no height and accepted the direct link of the local key in
   * ANY installed epoch, so a node left on a node key whose link a newer epoch replaced, or whose link was
   * only in an epoch not yet in force, still took itself for the row's validator, while {@link #local} (the
   * proposer check) did not: the node did not propose, but voted. Each caller passes the height of the set
   * it compares with.
   *
   * @param candidate the value (an address below H_id, an id from it)
   * @param localEcdsa the node's ECDSA address
   * @param height the height of the set the candidate is a member of
   * @return whether it is this node at that height
   */
  public static boolean isLocal(final Address candidate, final Address localEcdsa, final long height) {
    return candidate.equals(local(localEcdsa, height));
  }

  /**
   * Whether the set after this block changes form (armed, and the block is H_id - 1). Callers ask
   * first so that, disarmed or at any other block, the upstream code path is untouched - not even an
   * extra call on the tally (upstream VoteTallyUpdaterTest asserts exactly that).
   *
   * @param blockNumber the block
   * @return true only at H_id - 1 when armed
   */
  public static boolean translatesAfter(final long blockNumber) {
    final Config c = config;
    return c != null && blockNumber == c.identityBlock() - 1L;
  }

  /**
   * The validator set after block {@code blockNumber}, translated when that block is H_id - 1.
   *
   * @param set the set after the block, as upstream computed it
   * @param blockNumber the block
   * @return the same set, or its sorted ids at H_id - 1
   */
  public static Collection<Address> translateSetAfter(
      final Collection<Address> set, final long blockNumber) {
    final Config c = config;
    if (c == null || blockNumber != c.identityBlock() - 1L) {
      return set;
    }
    final PqRegistryV3.Registry r =
        epochAt(c.identityBlock())
            .orElseThrow(() -> new IdentityException("no v3 epoch at " + c.identityBlock()));
    final TreeSet<Address> ids = new TreeSet<>();
    for (final Address a : set) {
      final Optional<PqRegistryV3.Row> row = r.rowOfEcdsa(a.getBytes().toArrayUnsafe());
      if (row.isEmpty()) {
        throw new IdentityException(
            "validator "
                + a
                + " is in the set after block "
                + blockNumber
                + " and has no row in the v3 epoch bound at "
                + r.bindHeight()
                + "; the identity switch refuses rather than dropping a validator");
      }
      ids.add(Address.wrap(Bytes.wrap(row.get().id())));
    }
    LOG.info(
        "AERE PQ IDENTITY: the set after block {} is translated to {} post-quantum ids",
        blockNumber,
        ids.size());
    return ids;
  }

  /**
   * The RLPx node-key addresses consensus messages for these recipients go to.
   *
   * <p>D-571 (2026-10-29, the review of the branch): an id reaches its transport in EVERY installed
   * epoch that lists it, not only in the last one. The message carries no height here, and the last
   * epoch is not the one in force while a relink waits for its bind height: a node still serving a row
   * on its old key would hear no Besu peer until then, and an epoch that moved the transport of more
   * than f rows would stop consensus from the day it was installed. An extra recipient that is a
   * validator only gets a message it would receive through gossip anyway; a transport that an older
   * epoch gave and a newer one moved stays a recipient while the older epoch is installed, so whoever
   * holds that key, validator or not, also receives the targeted messages (they are signed: the cost is
   * one more reader, not a forged vote).
   *
   * @param recipients validator identities (ids or addresses)
   * @return the transport addresses, each once; EMPTY when some installed epoch lists a recipient id
   *     with no transport, meaning "every peer"
   */
  public static Optional<Collection<Address>> transportTargets(final Collection<Address> recipients) {
    final Config c = config;
    if (c == null) {
      return Optional.of(recipients);
    }
    final List<Address> out = new ArrayList<>();
    for (final Address a : recipients) {
      boolean listed = false;
      for (final PqRegistryV3.Registry r : c.epochs().values()) {
        final Optional<PqRegistryV3.Row> row = r.rowOf(a.getBytes().toArrayUnsafe());
        if (row.isEmpty()) {
          continue;
        }
        listed = true;
        if (row.get().transport() == null) {
          return Optional.empty();
        }
        final Address t = Address.wrap(Bytes.wrap(row.get().transport()));
        if (!out.contains(t)) {
          out.add(t);
        }
      }
      if (!listed && !out.contains(a)) {
        out.add(a); // a classical address (below H_id), sent to as before
      }
    }
    return Optional.of(out);
  }
}
