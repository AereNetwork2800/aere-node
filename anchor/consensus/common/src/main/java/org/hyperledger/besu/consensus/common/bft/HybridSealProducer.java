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
  // one shout per missing scheme, not one per block: a permanent alarm is learned and ignored
  private final Set<String> alreadyShouted = new java.util.HashSet<>();

  /**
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
    this.attachFromBlock = schedule == null ? NEVER : attachFromBlock;
    this.schedule = schedule;
    this.validatorIndex = validatorIndex;
    this.localKeys = localKeys == null ? Map.of() : Map.copyOf(localKeys);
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
   * @param blockNumber the height of the block being committed
   * @param message the very bytes the Falcon seal of this commit signs
   * @return the seals, or empty when the gate is shut, a key is missing, or signing failed
   */
  public List<SchemeSeal> sealsFor(final long blockNumber, final Bytes message) {
    if (!attachmentArmedAt(blockNumber) || message == null) {
      return List.of();
    }
    try {
      final Set<String> required = schedule.schemesAt(blockNumber);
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
        final SealScheme.PrivateHandle key = localKeys.get(schemeId);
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
            new SchemeSeal(scheme.get().wireId(), validatorIndex, Bytes.wrap(signature.get())));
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
