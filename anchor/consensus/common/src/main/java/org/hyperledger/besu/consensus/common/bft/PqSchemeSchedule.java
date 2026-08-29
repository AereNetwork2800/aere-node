/*
 * AERE crypto-agility, step 5: the height-indexed scheme schedule.
 *
 * WHAT IT IS. The same shape as aere.pq.anchorMinSeals ("H:K,H:K,..."), but the value at each
 * step is a SET of scheme ids: "14000000:falcon-512,15500000:falcon-512+slh-dsa-128s" reads
 * "from 14,000,000 anchors carry Falcon; from 15,500,000 they carry Falcon AND SLH-DSA".
 * Changing the mathematics of the chain becomes one property plus keys, never a code edit -
 * that is the whole point of the abstraction layer.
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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/** Immutable, validated height-to-scheme-set schedule. */
public final class PqSchemeSchedule {

  /** One step: from {@code fromBlock} (inclusive) the anchor carries {@code schemeIds}. */
  public record Step(long fromBlock, Set<String> schemeIds) {}

  private final List<Step> steps;

  private PqSchemeSchedule(final List<Step> steps) {
    this.steps = steps;
  }

  /** Parse "H:scheme[+scheme...],H:...". Refuses the WHOLE schedule on any defect: unknown or
   * repeated scheme in a step, empty step, non-increasing heights, negative height, garbage. */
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
      for (final String id : Splitter.on('+').split(parti.get(1))) {
        final String curat = id.trim();
        if (curat.isEmpty()) {
          throw new IllegalArgumentException(
              "AERE PQ ORAR-SCHEME: step at " + h + " carries an empty scheme name");
        }
        if (SealSchemes.byId(curat).isEmpty()) {
          throw new IllegalArgumentException(
              "AERE PQ ORAR-SCHEME: step at " + h + " names UNKNOWN scheme '" + curat
                  + "' - refusing the whole schedule");
        }
        if (!schemes.add(curat)) {
          throw new IllegalArgumentException(
              "AERE PQ ORAR-SCHEME: step at " + h + " repeats scheme '" + curat + "'");
        }
      }
      if (schemes.isEmpty()) {
        throw new IllegalArgumentException(
            "AERE PQ ORAR-SCHEME: step at " + h + " has no schemes at all");
      }
      steps.add(new Step(h, Set.copyOf(schemes)));
    }
    return new PqSchemeSchedule(List.copyOf(steps));
  }

  /** The scheme set in force at {@code height}: the last step at or below it, or the empty set
   * when the schedule has not started yet (= v2 not armed, legacy governs). */
  public Set<String> schemesAt(final long height) {
    Set<String> inForce = Set.of();
    for (final Step s : steps) {
      if (s.fromBlock() <= height) {
        inForce = s.schemeIds();
      } else {
        break;
      }
    }
    return inForce;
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
