/*
 * AERE HYBRID, the PRODUCER half (2026-08-25). The counterpart of PqCommitEnforcement: that one
 * decides what is accepted, this one decides what is EMITTED.
 *
 * WHY A SEPARATE CLASS FROM FalconSealSupport. Falcon has an old production path, with
 * per-component loading, startup guards and a singleton; widening it would have meant touching
 * the very class the live consensus hangs on, for a capability armed nowhere today.
 * Falcon is not touched here at all: this class produces ONLY the seals of the other schemes,
 * i.e. exactly the content of the extras slot in CommitPayload.
 *
 * THE EMISSION GATE IS WHY THIS CLASS IS ALLOWED TO EXIST. Adding extras changes the signed
 * bytes, so an older node can no longer PARSE the message. What protects the fleet is not
 * leniency at decode time, which cannot work, but the fact that nothing emits extras until the
 * attach height, the same discipline as the Falcon gate. Unset means: never emit,
 * EVER, and that is the default.
 *
 * HALF A CERTIFICATE IS NOT EMITTED. If the schedule requires a scheme this node has no key
 * for, no maimed certificate is sent (every neighbour would refuse it at quorum anyway):
 * nothing is sent, and the log SHOUTS. An operator must find out a key is missing
 * BEFORE the height where enforcement bites, not on that very day.
 */
package org.hyperledger.besu.consensus.common.bft;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Produces the non-Falcon scheme seals a hybrid commit carries, gated on height. */
public final class HybridSealProducer {

  private static final Logger LOG = LoggerFactory.getLogger(HybridSealProducer.class);

  /** The disarmed attachment height: no block ever reaches it, so nothing is ever emitted. */
  public static final long NEVER = Long.MAX_VALUE;

  private final long attachFromBlock;
  private final PqSchemeSchedule schedule;
  private final int validatorIndex;
  private final Map<String, SealScheme.PrivateHandle> localKeys;
  // AERE AIP-22 stage 3b-ii: this node's NEXT keys per scheme (rotations), and its local index by height (from H_k the index of
  // its Falcon seal at that height, since an extra seal must sit at the index of its Falcon seal)
  private final Map<String, List<SealScheme.PrivateHandle>> nextKeys;
  private final java.util.function.LongToIntFunction localIndexAt;
  private final Map<String, Optional<SealScheme.PrivateHandle>> v3KeyByEpoch = new java.util.concurrent.ConcurrentHashMap<>();
  // the origin of every anchor grid of the chain (AIP-22 stage 2: per-scheme intervals count from it)
  private final long anchorBlock;
  // one shout per missing scheme, not one per block: a permanent alarm is learned and ignored
  private final Set<String> alreadyShouted = new java.util.HashSet<>();

  /**
   * A producer for schedules WITHOUT per-scheme intervals (every named scheme at every anchor),
   * which is every schedule written before AIP-22 stage 2; the grid origin is irrelevant then.
   *
   * @param attachFromBlock first height at which extras may be emitted; {@link #NEVER} to disarm
   * @param schedule which schemes are required at which height; null disarms as well
   * @param validatorIndex this node's index, written into every seal it produces
   * @param localKeys the private handles this node holds, per scheme id
   */
  public HybridSealProducer(
      final long attachFromBlock,
      final PqSchemeSchedule schedule,
      final int validatorIndex,
      final Map<String, SealScheme.PrivateHandle> localKeys) {
    this(attachFromBlock, schedule, validatorIndex, localKeys, 0L);
  }

  /**
   * @param attachFromBlock first height at which extras may be emitted; {@link #NEVER} to disarm
   * @param schedule which schemes are required at which height; null disarms as well
   * @param validatorIndex this node's index, written into every seal it produces
   * @param localKeys the private handles this node holds, per scheme id
   * @param anchorBlock the chain's anchor activation height, origin of the per-scheme grids
   */
  public HybridSealProducer(
      final long attachFromBlock,
      final PqSchemeSchedule schedule,
      final int validatorIndex,
      final Map<String, SealScheme.PrivateHandle> localKeys,
      final long anchorBlock) {
    this.attachFromBlock = schedule == null ? NEVER : attachFromBlock;
    this.schedule = schedule;
    this.validatorIndex = validatorIndex;
    this.localKeys = localKeys == null ? Map.of() : Map.copyOf(localKeys);
    this.anchorBlock = anchorBlock;
    this.nextKeys = Map.of();
    this.localIndexAt = h -> FalconSealSupport.instance().localIndexAt(h);
  }

  /**
   * AERE AIP-22 stage 3b-ii: a producer that also holds NEXT keys and resolves its index by height.
   *
   * @param attachFromBlock first height at which extras may be emitted; {@link #NEVER} to disarm
   * @param schedule which schemes are required at which height; null disarms as well
   * @param validatorIndex this node's index below H_k
   * @param localKeys the private handles this node holds, per scheme id
   * @param anchorBlock the chain's anchor activation height, origin of the per-scheme grids
   * @param nextKeys the next private handles per scheme id, for v3 epochs that rotate this node's keys
   * @param localIndexAt this node's index at a height (from H_k: the index of its Falcon seal there)
   */
  public HybridSealProducer(
      final long attachFromBlock,
      final PqSchemeSchedule schedule,
      final int validatorIndex,
      final Map<String, SealScheme.PrivateHandle> localKeys,
      final long anchorBlock,
      final Map<String, List<SealScheme.PrivateHandle>> nextKeys,
      final java.util.function.LongToIntFunction localIndexAt) {
    this.attachFromBlock = schedule == null ? NEVER : attachFromBlock;
    this.schedule = schedule;
    this.validatorIndex = validatorIndex;
    this.localKeys = localKeys == null ? Map.of() : Map.copyOf(localKeys);
    this.anchorBlock = anchorBlock;
    this.nextKeys = nextKeys == null ? Map.of() : Map.copyOf(nextKeys);
    this.localIndexAt = localIndexAt;
  }

  /**
   * AERE AIP-22 stage E, package E06 (2026-11-01): the index this node signs its hybrid seals as at a height (from H_k the
   * index of its Falcon-512 seal there), read by the KEY-NEXT-02 guard of the hybrid keys (draft 10.9).
   *
   * @param height the height
   * @return the index, or -1 when this node holds no key of a row there
   */
  public int v3LocalIndexAt(final long height) {
    return localIndexAt.applyAsInt(height);
  }

  /**
   * AERE AIP-22 stage 3b-ii: the key of a scheme this node signs with at a height from H_k, and the index it signs as: the local
   * handle (base or next) whose probe signature verifies under the key of this node's row in the v3 epoch in force.
   *
   * @param scheme the scheme
   * @param height the height
   * @return the handle, or empty when this node holds no key of its row there (or has no row)
   */
  public Optional<SealScheme.PrivateHandle> v3KeyAt(final SealScheme scheme, final long height) {
    final int index = localIndexAt.applyAsInt(height);
    if (index < 0) {
      return Optional.empty();
    }
    final long bind = AerePqIdentity.epochAt(height).map(PqRegistryV3.Registry::bindHeight).orElse(-1L);
    return v3KeyByEpoch.computeIfAbsent(
        bind + ":" + index + ":" + scheme.id(),
        k -> {
          final Optional<byte[]> rowKey = AerePqIdentity.v3KeyAt(height, index, scheme.id());
          if (rowKey.isEmpty()) {
            return Optional.empty();
          }
          final List<SealScheme.PrivateHandle> mine = new ArrayList<>();
          if (localKeys.get(scheme.id()) != null) {
            mine.add(localKeys.get(scheme.id()));
          }
          mine.addAll(nextKeys.getOrDefault(scheme.id(), List.of()));
          final byte[] probe = ("AERE-HYBRID-KEY-PROBE-V3:" + bind + ":" + index).getBytes(java.nio.charset.StandardCharsets.UTF_8);
          for (final SealScheme.PrivateHandle h : mine) {
            final Optional<byte[]> sig = scheme.sign(h, probe);
            if (sig.isPresent() && scheme.verifyRaw(rowKey.get(), probe, sig.get())) {
              return Optional.of(h);
            }
          }
          return Optional.empty();
        });
  }

  /** A producer that never emits anything: the configuration of every node today. */
  public static HybridSealProducer disarmed() {
    return new HybridSealProducer(NEVER, null, -1, Map.of());
  }

  /**
   * Whether extras may be emitted at this height at all.
   *
   * @param blockNumber the height
   * @return true when the attachment gate is open
   */
  public boolean attachmentArmedAt(final long blockNumber) {
    return schedule != null && blockNumber >= attachFromBlock;
  }

  /**
   * The extra scheme seals for this block, or an empty list.
   *
   * <p>Never throws: a producer fault must never take down the ECDSA commit path. Every refusal
   * is a logged reason plus an empty list, exactly the stance of the Falcon signer.
   *
   * <p>The block being committed is the PARENT of the anchor the seals serve (the caller only asks
   * at anchor parents, D-329), so the schemes are those the anchor at {@code blockNumber + 1}
   * requires: with per-scheme intervals (AIP-22 stage 2) a scheme on a coarser grid is not
   * signed at the parent of an anchor that does not demand it.
   *
   * @param blockNumber the height of the block being committed
   * @param message the very bytes the Falcon seal of this commit signs
   * @return the seals, or empty when the gate is shut, a key is missing, or signing failed
   */
  public List<SchemeSeal> sealsFor(final long blockNumber, final Bytes message) {
    if (!attachmentArmedAt(blockNumber) || message == null) {
      return List.of();
    }
    try {
      final Set<String> required = schedule.schemesRequiredForAnchor(blockNumber + 1L, anchorBlock);
      final List<SchemeSeal> produced = new ArrayList<>();
      for (final String schemeId : required) {
        if (SealSchemes.FALCON_512.id().equals(schemeId)) {
          continue; // Falcon has its own slot and its own signer; never duplicated here
        }
        final Optional<SealScheme> scheme = SealSchemes.byId(schemeId);
        if (scheme.isEmpty()) {
          shoutOnce(schemeId, "the schedule names scheme '" + schemeId
              + "' which this binary does not implement");
          return List.of();
        }
        // AERE AIP-22 stage 3b-ii: from H_k the key of this node's row in the v3 epoch in force, at its Falcon index there
        final boolean v3 = AerePqIdentity.keysFromV3(blockNumber);
        final SealScheme.PrivateHandle key =
            v3 ? v3KeyAt(scheme.get(), blockNumber).orElse(null) : localKeys.get(schemeId);
        final int index = v3 ? localIndexAt.applyAsInt(blockNumber) : validatorIndex;
        if (key == null) {
          shoutOnce(schemeId, "this node holds NO " + schemeId
              + " signing key, so it cannot produce the certificate the schedule requires from"
              + " height " + blockNumber + " onwards");
          return List.of();
        }
        final Optional<byte[]> signature = scheme.get().sign(key, message.toArray());
        if (signature.isEmpty()) {
          shoutOnce(schemeId, "signing with the local " + schemeId + " key FAILED");
          return List.of();
        }
        produced.add(
            new SchemeSeal(scheme.get().wireId(), index, Bytes.wrap(signature.get())));
      }
      // Canonical order, so two honest nodes signing the same block emit identical bytes and the
      // certificate cannot become a source of gratuitous divergence.
      produced.sort(PqAnchorV2.CANONICAL);
      return List.copyOf(produced);
    } catch (final RuntimeException e) {
      LOG.warn("AERE HIBRID: producer fault at block {}, emitting nothing: {}",
          blockNumber, e.getMessage());
      return List.of();
    }
  }

  private void shoutOnce(final String schemeId, final String what) {
    if (alreadyShouted.add(schemeId)) {
      LOG.error("AERE HIBRID: {} - NO hybrid certificate will be emitted by this node."
          + " Fix this BEFORE the enforcement height, not on the day.", what);
    }
  }
}
