/*
 * AERE HYBRID, the PRODUCTION loader (2026-08-25). The only place that reads a node's hybrid
 * configuration and turns it into the two already-proven pieces: HybridSealProducer
 * (emission) and the schedule+registry pair for PqCommitEnforcement (enforcement).
 *
 * THE PROPERTIES (all via BESU_OPTS, like every AERE switch; all absent = today's node,
 * byte for byte):
 *   aere.pq.schemeSchedule      / AERE_PQ_SCHEME_SCHEDULE      the schedule "H:scheme+scheme,..."
 *   aere.pq.hybridRegistry      / AERE_PQ_HYBRID_REGISTRY      path of the hybrid-1 registry
 *   aere.pq.hybrid.attachBlock  / AERE_PQ_HYBRID_ATTACHBLOCK   height from which extras are EMITTED
 *   aere.pq.hybrid.key.<scheme> / (no env; one path per scheme) the local private key {index, sk}
 *
 * EACH CONFIGURATION HALF REFUSES AT STARTUP, with a code and a name:
 *   CONF-03  schedule without registry or the reverse (inherited from enforcement; caught earlier here)
 *   CONF-04  attach armed without schedule+registry: you would emit what nobody can verify
 *   CONF-05  the local key does not bind: index outside the registry, scheme unknown to the
 *            schedule, index different from the local Falcon index, or the probe signature does
 *            not verify against the public key the registry holds (the loader's positive
 *            control: a key that fails its own probe must not boot a node that believes itself armed)
 *
 * A mistyped comma does NOT silently boot the node disarmed: the anchor loader's lesson.
 */
package org.hyperledger.besu.consensus.common.bft;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;

import org.apache.tuweni.bytes.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Loads a node's hybrid-seal configuration once and hands out the proven parts. */
public final class HybridSealSupport {

  private static final Logger LOG = LoggerFactory.getLogger(HybridSealSupport.class);

  /** System property naming the scheme schedule. */
  public static final String PROPERTY_SCHEDULE = "aere.pq.schemeSchedule";
  /** Environment fallback for {@link #PROPERTY_SCHEDULE}. */
  public static final String ENV_SCHEDULE = "AERE_PQ_SCHEME_SCHEDULE";
  /** System property naming the hybrid registry file path. */
  public static final String PROPERTY_REGISTRY = "aere.pq.hybridRegistry";
  /** Environment fallback for {@link #PROPERTY_REGISTRY}. */
  public static final String ENV_REGISTRY = "AERE_PQ_HYBRID_REGISTRY";
  /** System property naming the emission gate height. */
  public static final String PROPERTY_ATTACH_BLOCK = "aere.pq.hybrid.attachBlock";
  /** Environment fallback for {@link #PROPERTY_ATTACH_BLOCK}. */
  public static final String ENV_ATTACH_BLOCK = "AERE_PQ_HYBRID_ATTACHBLOCK";
  /** Prefix of the per-scheme local private key path property. */
  public static final String PROPERTY_KEY_PREFIX = "aere.pq.hybrid.key.";

  /** How this class reaches names and files; swappable so the loader itself is provable. */
  public interface ConfigReader {
    /** Returns the raw system property.
     *
     * @param name the system property name
     * @return the value, or null when absent */
    String property(String name);
    /** Returns the raw environment variable.
     *
     * @param name the environment variable name
     * @return the value, or null when absent */
    String environment(String name);
    /** Returns the file's bytes.
     *
     * @param path the file path
     * @return the bytes
     * @throws IOException when unreadable */
    byte[] file(String path) throws IOException;
  }

  private static final ConfigReader REAL =
      new ConfigReader() {
        @Override
        public String property(final String name) {
          return System.getProperty(name);
        }

        @Override
        public String environment(final String name) {
          return System.getenv(name);
        }

        @Override
        public byte[] file(final String path) throws IOException {
          try (InputStream in = new FileInputStream(path)) {
            return in.readAllBytes();
          }
        }
      };

  private static volatile HybridSealSupport instance;

  private final PqSchemeSchedule schedule; // null = not configured
  private final HybridSignerRegistry registry; // paired with the schedule, never alone
  private final HybridSealProducer producer; // never null; disarmed when there is nothing

  private HybridSealSupport(
      final PqSchemeSchedule schedule,
      final HybridSignerRegistry registry,
      final HybridSealProducer producer) {
    this.schedule = schedule;
    this.registry = registry;
    this.producer = producer;
  }

  /** The process-wide instance, loaded from real configuration on first use. */
  public static HybridSealSupport instance() {
    HybridSealSupport s = instance;
    if (s == null) {
      synchronized (HybridSealSupport.class) {
        s = instance;
        if (s == null) {
          s = load(REAL);
          instance = s;
        }
      }
    }
    return s;
  }

  /** Drops the cached instance, for tests only. */
  public static void resetForTesting() {
    instance = null;
  }

  /**
   * Load from a reader. Public so the loader's refusals are provable without global state.
   *
   * @param reader the configuration source
   * @return the loaded support; fully disarmed when nothing is configured
   */
  public static HybridSealSupport load(final ConfigReader reader) {
    final String rawSchedule = firstOf(reader, PROPERTY_SCHEDULE, ENV_SCHEDULE);
    final String rawRegistry = firstOf(reader, PROPERTY_REGISTRY, ENV_REGISTRY);
    final String rawAttach = firstOf(reader, PROPERTY_ATTACH_BLOCK, ENV_ATTACH_BLOCK);

    if ((rawSchedule == null) != (rawRegistry == null)) {
      throw new IllegalStateException(
          "AERE-PQC-COMMIT-CONF-03: " + PROPERTY_SCHEDULE + " and " + PROPERTY_REGISTRY
              + " are a PAIR; configure both or neither. Half a hybrid configuration must"
              + " refuse at startup, never run half-armed in silence.");
    }
    if (rawSchedule == null) {
      if (rawAttach != null) {
        throw new IllegalStateException(
            "AERE-PQC-HYBRID-CONF-04: " + PROPERTY_ATTACH_BLOCK + " is set but the schedule and"
                + " registry are not: this node would EMIT seals nobody can verify.");
      }
      return new HybridSealSupport(null, null, HybridSealProducer.disarmed());
    }

    final PqSchemeSchedule schedule;
    try {
      schedule = PqSchemeSchedule.parse(rawSchedule);
    } catch (final RuntimeException e) {
      throw new IllegalStateException(
          "AERE-PQC-HYBRID-CONF-04: unparseable " + PROPERTY_SCHEDULE + ": " + e.getMessage());
    }
    final HybridSignerRegistry registry;
    try {
      final Properties p = new Properties();
      p.load(
          new java.io.StringReader(
              new String(reader.file(rawRegistry), StandardCharsets.UTF_8)));
      registry = HybridSignerRegistry.fromProperties(p, rawRegistry);
    } catch (final IOException e) {
      throw new IllegalStateException(
          "AERE-PQC-HYBRID-CONF-04: cannot read " + PROPERTY_REGISTRY + " '" + rawRegistry
              + "': " + e.getMessage());
    }

    long attachFrom = HybridSealProducer.NEVER;
    if (rawAttach != null) {
      try {
        attachFrom = Long.parseLong(rawAttach.trim());
        if (attachFrom < 0) {
          throw new NumberFormatException("negative");
        }
      } catch (final NumberFormatException e) {
        throw new IllegalStateException(
            "AERE-PQC-HYBRID-CONF-04: " + PROPERTY_ATTACH_BLOCK
                + " is set but not a non-negative height: '" + rawAttach + "'");
      }
    }

    // Local private keys, one file per non-Falcon scheme the schedule ever names.
    final Map<String, SealScheme.PrivateHandle> keys = new HashMap<>();
    Integer boundIndex = null;
    for (final SealScheme scheme : SealSchemes.all()) {
      if (scheme.id().equals(SealSchemes.FALCON_512.id())) {
        continue; // Falcon-ul are incarcatorul lui, neatins
      }
      final String keyPath = reader.property(PROPERTY_KEY_PREFIX + scheme.id());
      if (keyPath == null) {
        continue;
      }
      final int index;
      final SealScheme.PrivateHandle handle;
      try {
        final Properties kp = new Properties();
        kp.load(
            new java.io.StringReader(
                new String(reader.file(keyPath), StandardCharsets.UTF_8)));
        index = Integer.parseInt(kp.getProperty("index", "").trim());
        final byte[] sk =
            Bytes.fromHexStringLenient(kp.getProperty("sk", "").trim()).toArray();
        handle =
            scheme
                .parsePrivateKey(sk)
                .orElseThrow(
                    () -> new IllegalStateException("bytes do not parse as a private key"));
      } catch (final IOException | RuntimeException e) {
        throw new IllegalStateException(
            "AERE-PQC-HYBRID-CONF-05: cannot load the local " + scheme.id() + " key from '"
                + keyPath + "': " + e.getMessage());
      }
      // THE LOADER'S POSITIVE CONTROL: the private key must pass its own probe against the
      // PUBLIC key the registry holds for this index. A key that fails it must not boot a
      // node that believes itself armed.
      final Optional<byte[]> pub = registry.publicKey(index, scheme.id());
      if (pub.isEmpty()) {
        throw new IllegalStateException(
            "AERE-PQC-HYBRID-CONF-05: the registry holds no " + scheme.id() + " key for index "
                + index + " (from '" + keyPath + "')");
      }
      final byte[] probe = ("AERE-HYBRID-KEY-PROBE:" + index).getBytes(StandardCharsets.UTF_8);
      final Optional<byte[]> sig = scheme.sign(handle, probe);
      if (sig.isEmpty() || !scheme.verifyRaw(pub.get(), probe, sig.get())) {
        throw new IllegalStateException(
            "AERE-PQC-HYBRID-CONF-05: the local " + scheme.id() + " key at index " + index
                + " does NOT verify against the registry's public key. Wrong key, wrong index,"
                + " or wrong registry; refusing to start half-armed.");
      }
      if (boundIndex != null && boundIndex != index) {
        throw new IllegalStateException(
            "AERE-PQC-HYBRID-CONF-05: local hybrid keys disagree on the validator index ("
                + boundIndex + " vs " + index + "). One node, one identity.");
      }
      boundIndex = index;
      keys.put(scheme.id(), handle);
      LOG.info(
          "AERE HIBRID: loaded local {} signing key for validator index {} (probe verified"
              + " against the registry)",
          scheme.id(),
          index);
    }

    if (attachFrom != HybridSealProducer.NEVER && keys.isEmpty()) {
      throw new IllegalStateException(
          "AERE-PQC-HYBRID-CONF-04: emission is armed from " + attachFrom + " but this node"
              + " holds no local hybrid key (" + PROPERTY_KEY_PREFIX + "<scheme> unset)."
              + " It would promise a certificate it cannot produce.");
    }

    final HybridSealProducer producer =
        keys.isEmpty()
            ? HybridSealProducer.disarmed()
            : new HybridSealProducer(attachFrom, schedule, boundIndex, keys);
    return new HybridSealSupport(schedule, registry, producer);
  }

  private static String firstOf(final ConfigReader r, final String prop, final String env) {
    final String p = r.property(prop);
    return p != null ? p : r.environment(env);
  }

  /** Returns the schedule, when the hybrid pair is configured.
   *
   * @return the schedule, or empty */
  public Optional<PqSchemeSchedule> schedule() {
    return Optional.ofNullable(schedule);
  }

  /** Returns the registry, when the hybrid pair is configured.
   *
   * @return the registry, or empty */
  public Optional<HybridSignerRegistry> registry() {
    return Optional.ofNullable(registry);
  }

  /** Returns the producer; disarmed (never emits) when nothing is configured.
   *
   * @return the producer */
  public HybridSealProducer producer() {
    return producer;
  }
}
