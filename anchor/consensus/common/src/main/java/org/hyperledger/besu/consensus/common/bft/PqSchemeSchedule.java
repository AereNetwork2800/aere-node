/*
 * AERE crypto-agility, step 5: the height-indexed scheme schedule.
 *
 * WHAT IT IS. The same shape as aere.pq.anchorMinSeals ("H:K,H:K,..."), but the value at each
 * step is a SET of scheme ids: "14000000:falcon-512,15500000:falcon-512+slh-dsa-128s" reads
 * "from 14,000,000 anchors carry Falcon; from 15,500,000 they carry Falcon AND SLH-DSA".
 * Changing the mathematics of the chain becomes one property plus keys, never a code edit -
 * that is the whole point of the abstraction layer.
 *
 * PER-SCHEME INTERVALS (AIP-22 stage 2, 2026-09-23). A scheme in a step may carry its own anchor
 * interval, "scheme/interval": "H:falcon-512/32+slh-dsa-sha2-128s/128" reads "from H, Falcon-512
 * is required at every anchor height on the 32 grid and SLH-DSA-SHA2-128s only at the anchor
 * heights on the 128 grid", both grids counted from the chain's anchor activation height H0 (the
 * one every anchor grid of this chain is counted from, so an anchor of the coarse grid is always
 * an anchor of the fine one). A scheme without "/interval" is required at EVERY anchor height,
 * which is exactly the behaviour before this change, so an existing schedule keeps its meaning
 * byte for byte. The intervals are validated as positive multiples of the anchor grid unit; the
 * cross-check against the interval the node actually runs is done where both are known
 * (HybridSealSupport at load), never assumed here.
 *
 * THE D-147 LESSON, APPLIED AT THE LOADER. The min-seals schedule once accepted a shape whose
 * DANGEROUS step was later in the schedule, because validation looked only at the first step.
 * Here every rule runs over the WHOLE schedule at parse time, and the armability gate
 * (firstUnsatisfied) walks every step against the registry's per-scheme coverage: arming a
 * threshold K under a scheme whose coverage is below K is a chain stop, so it must be refused
 * at configuration time, loudly, before any node boots with it.
 *
 * SEMANTICS OF "BEFORE THE FIRST STEP": schemesAt returns the empty set, which callers read as
 * "the v2 scheme world is not armed here" (the legacy untagged Falcon certificate governs).
 * Empty is never a default INSIDE the schedule: a step with zero schemes is a parse refusal.
 */
package org.hyperledger.besu.consensus.common.bft;

import com.google.common.base.Splitter;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Immutable, validated height-to-scheme-set schedule. */
public final class PqSchemeSchedule {

  /**
   * The unit every anchor grid of an Aere chain is a multiple of (the base anchor interval of both
   * chain 2800 and testnet 28001). A per-scheme interval that is not a multiple of it could never
   * land on anchor heights, so it is refused at parse time.
   */
  public static final int GRID_UNIT = 32;

  /**
   * One step: from {@code fromBlock} (inclusive) the anchor carries {@code schemeIds}; a scheme
   * present in {@code intervals} is required only at anchor heights on that interval's grid,
   * a scheme absent from it at every anchor height.
   */
  public record Step(long fromBlock, Set<String> schemeIds, Map<String, Integer> intervals) {
    /** Canonical form: defensive copies, never null. */
    public Step(
        final long fromBlock, final Set<String> schemeIds, final Map<String, Integer> intervals) {
      this.fromBlock = fromBlock;
      this.schemeIds = Set.copyOf(schemeIds);
      this.intervals = intervals == null ? Map.of() : Map.copyOf(intervals);
    }

    /** A step whose schemes are all required at every anchor height (the pre-AIP-22 form). */
    public Step(final long fromBlock, final Set<String> schemeIds) {
      this(fromBlock, schemeIds, Map.of());
    }
  }

  private final List<Step> steps;

  private PqSchemeSchedule(final List<Step> steps) {
    this.steps = steps;
  }

  /** Parse "H:scheme[/interval][+scheme[/interval]...],H:...". Refuses the WHOLE schedule on any
   * defect: unknown or repeated scheme in a step, empty step, non-increasing heights, negative
   * height, an interval that is not a positive multiple of {@link #GRID_UNIT}, garbage. */
  public static PqSchemeSchedule parse(final String raw) {
    if (raw == null || raw.isBlank()) {
      throw new IllegalArgumentException("AERE PQ ORAR-SCHEME: empty schedule");
    }
    final List<Step> steps = new ArrayList<>();
    long lastHeight = -1;
    for (final String piesa : Splitter.on(',').split(raw)) {
      final List<String> parti = Splitter.on(':').splitToList(piesa.trim());
      if (parti.size() != 2) {
        throw new IllegalArgumentException(
            "AERE PQ ORAR-SCHEME: step '" + piesa.trim() + "' is not H:schemes");
      }
      final long h;
      try {
        h = Long.parseLong(parti.get(0).trim());
      } catch (final NumberFormatException e) {
        throw new IllegalArgumentException(
            "AERE PQ ORAR-SCHEME: height '" + parti.get(0).trim() + "' is not a number");
      }
      if (h < 0) {
        throw new IllegalArgumentException("AERE PQ ORAR-SCHEME: negative height " + h);
      }
      if (h <= lastHeight) {
        throw new IllegalArgumentException(
            "AERE PQ ORAR-SCHEME: heights must strictly increase ("
                + lastHeight
                + " then "
                + h
                + ") - a schedule read out of order would arm the wrong mathematics");
      }
      lastHeight = h;
      final Set<String> schemes = new LinkedHashSet<>();
      final Map<String, Integer> intervals = new LinkedHashMap<>();
      for (final String id : Splitter.on('+').split(parti.get(1))) {
        final String piece = id.trim();
        if (piece.isEmpty()) {
          throw new IllegalArgumentException(
              "AERE PQ ORAR-SCHEME: step at " + h + " carries an empty scheme name");
        }
        final int slash = piece.indexOf('/');
        final String curat = slash < 0 ? piece : piece.substring(0, slash).trim();
        if (SealSchemes.byId(curat).isEmpty()) {
          throw new IllegalArgumentException(
              "AERE PQ ORAR-SCHEME: step at " + h + " names UNKNOWN scheme '" + curat
                  + "' - refusing the whole schedule");
        }
        if (!schemes.add(curat)) {
          throw new IllegalArgumentException(
              "AERE PQ ORAR-SCHEME: step at " + h + " repeats scheme '" + curat + "'");
        }
        if (slash >= 0) {
          final String rawInterval = piece.substring(slash + 1).trim();
          final int interval;
          try {
            interval = Integer.parseInt(rawInterval);
          } catch (final NumberFormatException e) {
            throw new IllegalArgumentException(
                "AERE PQ ORAR-SCHEME: step at " + h + " gives scheme '" + curat
                    + "' the interval '" + rawInterval + "', which is not a number");
          }
          if (interval <= 0 || interval % GRID_UNIT != 0) {
            throw new IllegalArgumentException(
                "AERE PQ ORAR-SCHEME: step at " + h + " gives scheme '" + curat
                    + "' the interval " + interval + ", which is not a positive multiple of the"
                    + " anchor grid unit " + GRID_UNIT + " - such a scheme could never land on an"
                    + " anchor height");
          }
          intervals.put(curat, interval);
        }
      }
      if (schemes.isEmpty()) {
        throw new IllegalArgumentException(
            "AERE PQ ORAR-SCHEME: step at " + h + " has no schemes at all");
      }
      steps.add(new Step(h, schemes, intervals));
    }
    return new PqSchemeSchedule(List.copyOf(steps));
  }

  /** The step in force at {@code height}, or null before the first one. */
  private Step stepAt(final long height) {
    Step inForce = null;
    for (final Step s : steps) {
      if (s.fromBlock() <= height) {
        inForce = s;
      } else {
        break;
      }
    }
    return inForce;
  }

  /** The scheme set in force at {@code height}: the last step at or below it, or the empty set
   * when the schedule has not started yet (= v2 not armed, legacy governs). This is the set a
   * node must hold KEYS for and the set the armability gate checks; which of them an anchor
   * actually demands is {@link #schemesRequiredForAnchor}. */
  public Set<String> schemesAt(final long height) {
    final Step s = stepAt(height);
    return s == null ? Set.of() : s.schemeIds();
  }

  /**
   * The schemes an anchor at {@code anchorHeight} must carry, given that its scheme step is read
   * at the PARENT height (the seals of a certificate are made when the parent is committed, so
   * every consumer of this schedule already indexes it by the parent), and that a scheme with a
   * per-scheme interval is required only when {@code (anchorHeight - anchorBlock)} is a multiple
   * of that interval. Without per-scheme intervals this is exactly {@code schemesAt(anchorHeight
   * - 1)}.
   *
   * @param anchorHeight the anchor height being produced, enforced or validated
   * @param anchorBlock the chain's anchor activation height, the origin of every anchor grid
   * @return the required scheme ids, possibly a strict subset of the step's schemes
   */
  public Set<String> schemesRequiredForAnchor(final long anchorHeight, final long anchorBlock) {
    final Step s = stepAt(anchorHeight - 1);
    if (s == null) {
      return Set.of();
    }
    if (s.intervals().isEmpty()) {
      return s.schemeIds();
    }
    final Set<String> required = new LinkedHashSet<>();
    for (final String id : s.schemeIds()) {
      final Integer interval = s.intervals().get(id);
      if (interval == null || onGrid(anchorHeight, anchorBlock, interval)) {
        required.add(id);
      }
    }
    return Set.copyOf(required);
  }

  private static boolean onGrid(final long height, final long origin, final int interval) {
    if (height < origin) {
      return false;
    }
    return (height - origin) % interval == 0;
  }

  /** Whether any step carries a per-scheme interval (then the grid cross-check applies). */
  public boolean hasIntervals() {
    return steps.stream().anyMatch(s -> !s.intervals().isEmpty());
  }

  /** All steps, ascending. */
  public List<Step> steps() {
    return steps;
  }

  /** The armability gate: walk EVERY step and every scheme in it against the registry's
   * per-scheme coverage; the first (height, scheme) whose coverage is below {@code minSeals}
   * is returned as the refusal, with numbers. Empty means the whole schedule is armable.
   * This is the D-147 discipline: the dangerous step may be the LAST one, so all are walked. */
  public Optional<String> firstUnsatisfied(final HybridSignerRegistry registry, final int minSeals) {
    for (final Step s : steps) {
      for (final String scheme : s.schemeIds()) {
        final int acoperire = registry.coverage(scheme);
        if (acoperire < minSeals) {
          return Optional.of(
              "step at height " + s.fromBlock() + " arms scheme '" + scheme
                  + "' with required seals " + minSeals + " but the registry covers only "
                  + acoperire + " validator(s) - arming this would stop the chain");
        }
      }
    }
    return Optional.empty();
  }
}
