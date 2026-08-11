/*
 * Copyright contributors to Besu / Aere Network.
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
package org.hyperledger.besu.cli.options;

import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;

import java.util.ArrayList;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine;

/**
 * AERE OPTIUNI-URGENTA (2026-08-02): the three emergency controls for the post-quantum certificate
 * anchor, as COMMAND-LINE OPTIONS.
 *
 * <p><b>The requirement, in one sentence: there has to be a way back that does not need a build.</b>
 * If the anchor misbehaves on the live chain at three in the morning, the person on the other end of
 * the page has to be able to stand it down with a RESTART. Until this class existed the controls
 * were real but reachable only as system properties and environment variables, which in practice
 * means editing a service unit or a wrapper script on every node of the fleet under time pressure,
 * in a file whose syntax nobody remembers, with no {@code --help} to check against. Two of these
 * options were already named in the javadoc of {@code PqAnchorConfig} as though they existed. They
 * did not.
 *
 * <p><b>The three controls, and why exactly these three.</b>
 *
 * <ul>
 *   <li>{@code --Xaere-pq-anchor-disarm} switches both anchor rules off on this node. This is the
 *       blunt instrument, and it is the one to reach for when the anchor itself is rejecting
 *       headers the fleet agrees are good.
 *   <li>{@code --Xaere-pq-anchor-min-seals-max} caps the seal threshold K. It can only ever LOWER
 *       it: the effective threshold is {@code min(scheduled, ceiling)}. A control that could raise K
 *       would be a way to halt a chain, not a way to restart one, so it is not offered. This is the
 *       one to reach for when the chain has stalled because proposers cannot gather K seals - too
 *       many validators down, a key rotation half-done - and the rest of the scheme is fine.
 *   <li>{@code --Xaere-pq-registry-mismatch-allow} lets a node START and KEEP RUNNING with a Falcon
 *       registry that does not satisfy what genesis requires. This is the way back from the
 *       REGISTRY BINDING guard, which is a CONFIGURATION guard: one wrong byte in a registry file
 *       pushed to the fleet stops every node it reached, for a reason that has nothing to do with
 *       whether the blocks are valid.
 * </ul>
 *
 * <p><b>Every one of them shouts.</b> A quiet way out is worse than no way out, because it will be
 * set once in an emergency and found six months later on a fleet everybody believed was enforcing
 * something. So each control that is IN FORCE costs one complete ERROR line at EVERY height, for as
 * long as the node runs: see {@code PqEmergencyShoutRule} and {@code
 * FalconSealSupport.shoutRegistryOverrideUnsafe}. Nothing is emitted when nothing is overridden, so
 * a clean log is a measurable statement and not an absence of instrumentation.
 *
 * <p><b>How they take effect, and why through the properties.</b> Each option writes the SAME system
 * property the control has always read, before anything reads it. That is deliberate: it leaves
 * exactly one place where each decision is made, so the command line cannot mean something subtly
 * different from the environment variable, and the code that was measured under the registry
 * binding work and under the anchor work is the code still doing the deciding. Precedence is
 * command line, then system property, then environment variable; which source won is written into
 * the log so an operator never has to guess whether the flag took.
 *
 * <p><b>Deliberately LOCAL, not on-chain.</b> A halted chain cannot deliver a height-scheduled
 * configuration change. The only control that works when the chain is ALREADY STOPPED is one that
 * lives in the node's own start-up and takes effect on restart, and restarting a quorum of nodes is
 * the right price for a change of this weight.
 */
public class AerePqEmergencyOptions {

  private static final Logger LOG = LoggerFactory.getLogger(AerePqEmergencyOptions.class);

  /** The stable log code for the startup banner listing every override in force. */
  public static final String BANNER_CODE = "AERE-PQC-EMG-BANNER-01";

  /** Default constructor. */
  private AerePqEmergencyOptions() {}

  /**
   * Create a new instance.
   *
   * @return a new instance
   */
  public static AerePqEmergencyOptions create() {
    return new AerePqEmergencyOptions();
  }

  @CommandLine.Option(
      names = {"--Xaere-pq-anchor-disarm"},
      description =
          "AERE EMERGENCY. Switch the post-quantum certificate anchor rules OFF on this node. Takes "
              + "effect on restart, needs no rebuild, and makes this node log one ERROR line per "
              + "block for as long as it is set. Recovery setting only. (default: ${DEFAULT-VALUE})",
      arity = "0..1",
      fallbackValue = "true",
      paramLabel = "<true|false>",
      hidden = true)
  private Boolean anchorDisarm = null;

  @CommandLine.Option(
      names = {"--Xaere-pq-anchor-min-seals-max"},
      description =
          "AERE EMERGENCY. Cap the post-quantum seal threshold K at this value. It can only LOWER "
              + "the scheduled threshold, never raise it. Use when the chain has stalled because "
              + "proposers cannot gather K seals. Logs one ERROR line per block while it is "
              + "actually lowering something. (default: ${DEFAULT-VALUE})",
      paramLabel = "<integer>",
      hidden = true)
  private Integer minSealsMax = null;

  @CommandLine.Option(
      names = {"--Xaere-pq-registry-mismatch-allow"},
      description =
          "AERE EMERGENCY. Start and keep running even though this node's Falcon registry does not "
              + "satisfy the binding genesis requires. The node then does NOT verify post-quantum "
              + "certificates and says so at every height. Recovery setting only. (default: "
              + "${DEFAULT-VALUE})",
      arity = "0..1",
      fallbackValue = "true",
      paramLabel = "<true|false>",
      hidden = true)
  private Boolean registryMismatchAllow = null;

  /**
   * Apply whatever was given on the command line onto the system properties the controls read, and
   * announce the resulting state.
   *
   * <p>Call this ONCE, early in startup and before the controller is built, because {@code
   * PqAnchorConfig.fromSystemConfiguration()} and the {@code FalconSealSupport} constructor both
   * read these properties while the protocol schedule is being assembled.
   *
   * <p>An out-of-range ceiling REFUSES TO START rather than being ignored. An emergency control that
   * silently declines to do what the operator typed is the worst possible behaviour for a control
   * used under pressure: the operator would believe the chain had been given a way out and would go
   * looking somewhere else for why it had not moved.
   *
   * @throws IllegalArgumentException when an option value is out of range
   */
  public void applyAndAnnounce() {
    final List<String> inForce = new ArrayList<>();

    if (minSealsMax != null && minSealsMax < 0) {
      throw new IllegalArgumentException(
          "--Xaere-pq-anchor-min-seals-max must not be negative (got "
              + minSealsMax
              + "). Use 0 to require no post-quantum seals at all.");
    }

    if (anchorDisarm != null) {
      System.setProperty(PqAnchorConfig.PROPERTY_DISABLE, anchorDisarm.toString());
    }
    if (minSealsMax != null) {
      System.setProperty(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, minSealsMax.toString());
    }
    if (registryMismatchAllow != null) {
      System.setProperty(
          FalconSealSupport.PROPERTY_REGISTRY_MISMATCH_ALLOW, registryMismatchAllow.toString());
    }

    // Read back from the properties, NOT from the fields. What is announced has to be what the
    // controls will actually see, including the case where the operator set the environment
    // variable and nothing on the command line.
    if (Boolean.parseBoolean(
        effective(PqAnchorConfig.PROPERTY_DISABLE, "AERE_PQ_ANCHOR_DISABLE"))) {
      inForce.add(
          "ANCHOR DISARMED (both certificate-anchor rules off) via "
              + origin(anchorDisarm, PqAnchorConfig.PROPERTY_DISABLE, "AERE_PQ_ANCHOR_DISABLE"));
    }
    final String ceiling =
        effective(PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING, "AERE_PQ_ANCHOR_MIN_SEALS_MAX");
    if (ceiling != null) {
      inForce.add(
          "SEAL THRESHOLD CAPPED at K<="
              + ceiling
              + " (lowering only, never raising) via "
              + origin(
                  minSealsMax,
                  PqAnchorConfig.PROPERTY_MIN_SEALS_CEILING,
                  "AERE_PQ_ANCHOR_MIN_SEALS_MAX"));
    }
    if (Boolean.parseBoolean(
        effective(
            FalconSealSupport.PROPERTY_REGISTRY_MISMATCH_ALLOW,
            FalconSealSupport.ENV_REGISTRY_MISMATCH_ALLOW))) {
      inForce.add(
          "REGISTRY BINDING BYPASSED (this node may run without verifying post-quantum "
              + "certificates) via "
              + origin(
                  registryMismatchAllow,
                  FalconSealSupport.PROPERTY_REGISTRY_MISMATCH_ALLOW,
                  FalconSealSupport.ENV_REGISTRY_MISMATCH_ALLOW));
    }

    if (inForce.isEmpty()) {
      // Say NOTHING. The silence is a measurement: a node with no AERE-PQC-EMG line in its log is
      // running with no emergency control in force, and that has to be checkable by grep.
      return;
    }

    LOG.error(
        "AERE PQC EMERGENCY [{}]: this node is starting with {} POST-QUANTUM SAFETY CONTROL(S) "
            + "OVERRIDDEN: {}. These are RECOVERY settings. They reduce what this node checks, they "
            + "are local to this node and bound to nothing, and a fleet running on them is not "
            + "running the scheme it is documented as running. Each one in force writes a line at "
            + "every block, on purpose. Remove them and restart as soon as the cause is fixed.",
        BANNER_CODE,
        inForce.size(),
        String.join(" | ", inForce));
  }

  /** The value a control will actually see: system property first, then environment variable. */
  private static String effective(final String property, final String environmentVariable) {
    final String fromProperty = System.getProperty(property);
    if (fromProperty != null && !fromProperty.isBlank()) {
      return fromProperty.trim();
    }
    final String fromEnvironment = System.getenv(environmentVariable);
    if (fromEnvironment != null && !fromEnvironment.isBlank()) {
      return fromEnvironment.trim();
    }
    return null;
  }

  /** Where the value in force came from, so nobody has to guess whether the flag took. */
  private static String origin(
      final Object fromCommandLine, final String property, final String environmentVariable) {
    if (fromCommandLine != null) {
      return "the COMMAND LINE";
    }
    final String fromProperty = System.getProperty(property);
    if (fromProperty != null && !fromProperty.isBlank()) {
      return "system property " + property;
    }
    return "environment variable " + environmentVariable;
  }
}
