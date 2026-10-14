/*
 * Copyright contributors to Besu / AERE Network.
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

import java.util.Collections;
import java.util.Locale;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.TreeMap;

import com.google.common.base.Splitter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Height-indexed activation configuration for the V2 certificate anchor: {@code pqAnchorBlock} (H)
 * and the staged {@code pqAnchorMinSeals} threshold schedule K(height), plus the two LOCAL emergency
 * de-arm controls.
 *
 * <p><b>The gate is on the BLOCK NUMBER.</b> Below H no new rule applies at all: {@link
 * #activeAt(long)} returns false and both new rules return true as their first statement, before
 * they decode anything. The existing chain history is therefore untouched, with the same hashes,
 * because neither the hash formula, nor the codec, nor the existing rule set changes for it. That
 * property is cheap precisely because the gate is on the number and not on the content, and it is
 * the condition under which a binary built from this code can be warmed on a live node without risk.
 *
 * <p><b>Emergency de-arm.</b> Two controls exist and are deliberately LOCAL to the node, not
 * on-chain: a halted chain cannot deliver a height-scheduled configuration change, so the only
 * control that works when the chain is ALREADY STOPPED is one that lives in the node's own
 * configuration and takes effect on restart.
 *
 * <ul>
 *   <li>{@value #PROPERTY_MIN_SEALS_CEILING} lowers K, and can NEVER raise it: the effective
 *       threshold is {@code min(scheduled, ceiling)}. A control that could raise the threshold would
 *       be a way to halt the chain, not a way to recover it.
 *   <li>{@value #PROPERTY_DISABLE} switches both rules off entirely on this node.
 * </ul>
 *
 * <p>Both take at least a quorum of nodes to restart before block production resumes, which is
 * exactly the right threshold for a change of this weight.
 *
 * <p><b>AERE OPTIUNI-URGENTA (2026-08-02): both are now COMMAND-LINE OPTIONS.</b> Until this date
 * they existed only as system properties and environment variables, which meant the documented way
 * back from a bad activation was to edit a service unit or a wrapper script, and the javadoc above
 * named two command-line options that did not exist. They now do: {@code
 * --Xaere-pq-anchor-disarm} and {@code --Xaere-pq-anchor-min-seals-max}, defined in {@code
 * org.hyperledger.besu.cli.options.AerePqEmergencyOptions} and applied onto these same property
 * names before anything reads them, so there is exactly ONE place that decides what is in force. The
 * property and environment forms keep working unchanged; the command line wins over both, and which
 * source won is logged.
 *
 * <p><b>AERE CONFIGURATIE-STRICTA (2026-08-06): {@link #fromSystemConfiguration()} is FAIL-CLOSED on
 * PRESENCE.</b> Until this date every reading fault in this loader ended in a value rather than in a
 * refusal: an unparseable step DISCARDED the whole schedule and left K at 0 with the node ARMED; an
 * unparseable ceiling was IGNORED while the command-line banner announced it as being in force; and
 * an {@link IllegalArgumentException} from the constructor returned {@link #never(long)}, so the node
 * ran with the anchor completely inert. None of the three stops a chain, which is exactly what makes
 * them dangerous: the fleet keeps producing blocks, every head matches, every graph is green, and
 * the post-quantum property we state in public is simply not being enforced. That is the Holesky
 * shape - one wrong configuration field, silently defaulted, nodes that started perfectly and ran
 * for months.
 *
 * <p>The gate is on PRESENCE, not on value, and that is what keeps the compatibility property
 * intact:
 *
 * <ul>
 *   <li><b>No {@code aere.pq.*} name set at all</b> - not as a system property, not as an
 *       environment variable - and this method returns {@link #never(long)} at its first statement.
 *       No decode, no allocation, no log, bit for bit today's behaviour. Absence is not a
 *       misconfiguration, it is the absence of a configuration, and a binary built from this code
 *       can still be warmed on a live node that has none of these names set.
 *   <li><b>At least one name present</b>, even set to the empty string, and every field is read
 *       strictly: anything unparseable, an empty value, a discarded schedule, a threshold schedule
 *       with no step at H, an activation height without an explicit chain id, or a constructor that
 *       rejects the result, is a {@link FalconSealSupport.ActivationConfigException} carrying {@link
 *       #REFUSAL_CODE}, i.e. a refusal to start. An operator who typed {@code
 *       -Daere.pq.anchorBlock=} wanted an anchor and had a shell variable go empty on them; that is
 *       a mistake, not an absence.
 * </ul>
 *
 * <p>The one deliberate exception is {@value #PROPERTY_DISABLE}. It is the brake, it is the only
 * control that works when the chain is ALREADY STOPPED, and a brake that can itself be refused is
 * not a brake. When it resolves to true the node STARTS: the rest of the configuration is still
 * parsed, so that a valid one keeps {@link #anchorConfigured()} true and the per-block disarm
 * announcement keeps shouting, and an invalid one is reported at ERROR and the node starts fully
 * inert rather than not at all.
 *
 * <p>Refusing at STARTUP is not the class of failure that CrowdStrike and Cloudflare are cautionary
 * tales about. Those were fail-closed at RUNTIME, delivered to an entire fleet at once. A refusal
 * here happens before the node has joined the quorum, is visible in {@code systemctl status} in
 * second zero, and is repaired with one line and one restart, at a pace the operator controls. The
 * risk that IS real is a bad shared template plus a parallel fleet restart: at quorum 5 of 7 that is
 * not degradation, it is a dead chain. The net for it is the one already written in the runbook -
 * restart one at a time, never in parallel - and a preflight that computes its verdict from THIS
 * code path rather than from a second reading of the same strings.
 *
 * <p><b>HONEST LIMITATION, stated in code because it is the same defect class as A8.</b> The values
 * here are read from LOCAL system properties or environment variables, exactly like {@code
 * aere.falcon.registry} is today. They are NOT yet read from the genesis {@code config.qbft} /
 * {@code config.transitions.qbft}, and there is NO consensus binding on them: two nodes configured
 * with different H or different K schedules will disagree about which headers are valid. Wiring
 * these to genesis, and refusing to start when the Falcon registry does not match the genesis {@code
 * pqRegistryHash}, is a PRECONDITION of arming and is tracked as the fork-activation and registry
 * work items. Until that lands, a non-default value here is a laboratory setting, not a deployment.
 */
public final class PqAnchorConfig {

  private static final Logger LOG = LoggerFactory.getLogger(PqAnchorConfig.class);

  /** System property naming the activation height H. Env: {@code AERE_PQ_ANCHOR_BLOCK}. */
  public static final String PROPERTY_ANCHOR_BLOCK = "aere.pq.anchorBlock";

  /**
   * System property naming the staged threshold schedule, as {@code block:minSeals} pairs separated
   * by commas, e.g. {@code 12000000:0,12007200:1,12014400:3,12021600:5}. Env: {@code
   * AERE_PQ_ANCHOR_MINSEALS}.
   */
  public static final String PROPERTY_MIN_SEALS = "aere.pq.anchorMinSeals";

  /** System property naming the chain id used in the D and M pre-images. Env: {@code AERE_PQ_CHAINID}. */
  public static final String PROPERTY_CHAIN_ID = "aere.pq.chainId";

  /**
   * EMERGENCY: an upper bound on K. Lowers the effective threshold, never raises it. This is the
   * property behind the command-line option {@code --Xaere-pq-anchor-min-seals-max}. Env: {@code
   * AERE_PQ_ANCHOR_MIN_SEALS_MAX}.
   */
  public static final String PROPERTY_MIN_SEALS_CEILING = "aere.pq.anchor.minSealsCeiling";

  /**
   * EMERGENCY: switch both anchor rules off on this node. This is the property behind the
   * command-line option {@code --Xaere-pq-anchor-disarm}. Env: {@code AERE_PQ_ANCHOR_DISABLE}.
   */
  public static final String PROPERTY_DISABLE = "aere.pq.anchor.disable";

  /**
   * COST: the largest number of seals a proposer of THIS node writes into a certificate. K is a
   * FLOOR, not a cap: a proposer includes every eligible seal it happened to hear in time, so at N=7
   * a K=3 chain carries four, five, six or seven seals in practice, not three.
   *
   * <p>MEASURED 2026-08-07, and this is why the property exists. A Falcon-512 seal is 666 bytes. The
   * seal counts observed on a live seven-node run with the threshold at 4 were: 42 blocks with 4, 36
   * with 5, 5 with 6. The rehearsal's median header of 3838 bytes is {@code (3838-525)/666 = 4.97}
   * seals. Per node per year, at ~165248 blocks/day: one seal 40.2 GB, three 120.5 GB, five 200.9
   * GB, seven 281.2 GB. The figure carried in our own documents until that day, 45.2 GB/year, is
   * 1.13 seals: it had been computed for a single seal and was wrong by 4.4x.
   *
   * <p>Setting this to K therefore removes ~40% of the anchor's disk cost and takes nothing from the
   * quorum margin, because the margin is decided by the THRESHOLD a verifier requires, not by how
   * many seals a proposer volunteers above it.
   *
   * <p>UNSET MEANS TODAY'S BEHAVIOUR: no cap. That is deliberate. A cap is a live-chain behaviour
   * change and must be asked for, never arrive as a default.
   *
   * <p>FAIL-CLOSED: a cap below the highest K the schedule ever reaches would make every proposer
   * assemble a certificate its own fleet rejects, so the loader REFUSES to start. See {@link
   * #withMaxSealsCarried(OptionalInt)}. Env: {@code AERE_PQ_ANCHOR_MAX_SEALS}.
   */
  public static final String PROPERTY_MAX_SEALS = "aere.pq.anchor.maxSeals";

  /** Environment variable twin of {@link #PROPERTY_MAX_SEALS}. */
  public static final String ENV_MAX_SEALS = "AERE_PQ_ANCHOR_MAX_SEALS";

  /**
   * COST, and the big lever: carry a certificate every N-th block instead of every block.
   *
   * <p>WHY IT IS ALLOWED TO BE SAFE, and this is the whole argument. Block hashes chain: block N+1
   * commits to block N's hash. So an anchor at height A, whose vanityData binds a Falcon certificate
   * over A-1, transitively protects EVERYTHING below A. Rewriting any block under A changes A's
   * parent hash, which forces A to be reproduced, which needs a Falcon quorum the adversary does not
   * have. The only thing an adversary with every classical validator key can still rewrite is the
   * TAIL: the blocks produced since the last anchor. The property is therefore
   *
   * <pre>fork depth &lt;= anchor interval</pre>
   *
   * and it is a knob, not an accident.
   *
   * <p>MEASURED 2026-08-07, at K=3 capped, ~165248 blocks/day, 666 bytes a seal, per node per year:
   * every block 120.5 GB; every 10th 12.1 GB; every 100th 1.2 GB; every 256th 0.5 GB. Against a
   * ~523 ms block, an interval of 100 buys a hundredfold saving for a rewritable tail that grows
   * from about half a second to about fifty-two seconds. Algorand ships the same shape at 1 in 256.
   *
   * <p>UNSET MEANS EVERY BLOCK, which is today's design and the strongest setting. As with the seal
   * cap, a weakening never arrives as a default; it has to be asked for.
   *
   * <p>ANCHOR HEIGHTS ARE COUNTED FROM H, not from zero: {@code (n - anchorBlock) % interval == 0}.
   * H itself is therefore always an anchor height, which matters because H is the one height the
   * whole fleet coordinates on. Env: {@code AERE_PQ_ANCHOR_INTERVAL}.
   */
  public static final String PROPERTY_ANCHOR_INTERVAL = "aere.pq.anchorInterval";

  /** Environment variable twin of {@link #PROPERTY_ANCHOR_INTERVAL}. */
  public static final String ENV_ANCHOR_INTERVAL = "AERE_PQ_ANCHOR_INTERVAL";

  /**
   * System property naming the INTERVAL SCHEDULE: "h:interval,h:interval". From each height h the
   * certificate is carried every {@code interval} blocks instead of {@link #PROPERTY_ANCHOR_INTERVAL}.
   * D-336 (2026-09-04): a hybrid anchor is ~53 KB, so at interval 32 the chain costs ~8.35 GB per
   * month per node; a scheduled interval lets the fleet move to 128 at a coordinated height.
   */
  public static final String PROPERTY_ANCHOR_INTERVAL_SCHEDULE = "aere.pq.anchorIntervalSchedule";

  /** Environment variable twin of {@link #PROPERTY_ANCHOR_INTERVAL_SCHEDULE}. */
  public static final String ENV_ANCHOR_INTERVAL_SCHEDULE = "AERE_PQ_ANCHOR_INTERVAL_SCHEDULE";

  /**
   * AERE ANCHOR V2 (2026-09-03): from this height every anchor header carries the SCHEME-TAGGED
   * certificate (PqAnchorV2: Falcon-512 plus every extra scheme the scheme schedule names at the
   * parent height, K seals per scheme) and vanityData is the v2 digest under "AERE-PQ-ANCHOR-2".
   * Below it nothing changes. A v2 certificate is refused below this height and a v1 one from it,
   * so the switch is a consensus fork: every node of the fleet must carry the same value, exactly
   * like {@link #PROPERTY_ANCHOR_BLOCK}. Absent means never. Env: {@code AERE_PQ_ANCHOR_V2_BLOCK}.
   */
  public static final String PROPERTY_ANCHOR_V2_BLOCK = "aere.pq.anchorV2Block";

  /** Environment variable twin of {@link #PROPERTY_ANCHOR_V2_BLOCK}. */
  public static final String ENV_ANCHOR_V2_BLOCK = "AERE_PQ_ANCHOR_V2_BLOCK";

  /**
   * AERE 1(b) (D-470, 2026-10-01): H_r, the height from which the post-quantum commit seal is bound to
   * its ROUND. The commit seal of block n signs M_r = keccak256(RLP["AERE-PQ-COMMIT-2", chainId, n, r,
   * hash]) iff {@code n + 1 >= H_r} (the convention of the anchor form, so the parent of the first v3
   * anchor already carries round-bound seals), and every anchor a >= H_r carries the v3 certificate
   * (one round, {@link PqAnchorV3}). Below it nothing changes, byte for byte. A consensus fork:
   * every node that judges headers must carry the same value. Absent means never. H_r must be an
   * anchor height above {@link #PROPERTY_ANCHOR_V2_BLOCK}; anything else is refused at startup with
   * {@link #REFUSAL_ROUND_01}. Env: {@code AERE_PQ_COMMIT_ROUND_BLOCK}.
   */
  public static final String PROPERTY_COMMIT_ROUND_BLOCK = "aere.pq.commitRoundBlock";

  /** Environment variable twin of {@link #PROPERTY_COMMIT_ROUND_BLOCK}. */
  public static final String ENV_COMMIT_ROUND_BLOCK = "AERE_PQ_COMMIT_ROUND_BLOCK";

  /**
   * The startup refusal for an H_r that cannot work (1(b), section 2.3): not a positive whole number,
   * no armed anchor, not above the v2 height, or not an anchor height. Same code in both clients.
   */
  public static final String REFUSAL_ROUND_01 = "AERE-PQC-ROUND-01";

  /**
   * 1(b) refusal code (section 2.3): with H_r set, the chain id the post-quantum messages carry
   * ({@code aere.pq.chainId}) differs from the genesis chain id. COMMIT-2 binds the chain id, so a node
   * that signs another chain's id would be refused by every honest neighbour from H_r - 1 and look
   * healthy until then; refused at startup instead (D-334). Same code in both clients.
   */
  public static final String REFUSAL_ROUND_03 = "AERE-PQC-ROUND-03";

  /** Environment variable twin of {@link #PROPERTY_ANCHOR_BLOCK}. */
  public static final String ENV_ANCHOR_BLOCK = "AERE_PQ_ANCHOR_BLOCK";

  /** Environment variable twin of {@link #PROPERTY_MIN_SEALS}. */
  public static final String ENV_MIN_SEALS = "AERE_PQ_ANCHOR_MINSEALS";

  /** Environment variable twin of {@link #PROPERTY_CHAIN_ID}. */
  public static final String ENV_CHAIN_ID = "AERE_PQ_CHAINID";

  /** Environment variable twin of {@link #PROPERTY_MIN_SEALS_CEILING}. */
  public static final String ENV_MIN_SEALS_CEILING = "AERE_PQ_ANCHOR_MIN_SEALS_MAX";

  /** Environment variable twin of {@link #PROPERTY_DISABLE}. */
  public static final String ENV_DISABLE = "AERE_PQ_ANCHOR_DISABLE";

  /**
   * The stable, greppable code carried by every startup refusal raised while reading this
   * configuration, in the shape of the A8 registry refusal {@code AERE-PQC-REG-MISMATCH-01}.
   */
  public static final String REFUSAL_CODE = "AERE-PQC-ANCHOR-CONF-01";

  /**
   * D-147: the greppable name of the guard that refuses an armed anchor whose schedule never demands
   * a single signature. Named, and not just a message, so that a check can ask whether the guard
   * EXISTS rather than whether some prose happens to be present.
   */
  public static final String REFUSAL_MIN_SEALS_FLOOR = REFUSAL_CODE + "/minSealsFloor";

  /** Sentinel meaning "the anchor never activates". */
  public static final long NEVER = Long.MAX_VALUE;

  /**
   * Every name this loader reads, property first and environment twin second. Presence of ANY of
   * them is what switches the loader from "this node has no anchor configuration" to "this node has
   * an anchor configuration and every field of it must be readable".
   */
  private static final String[][] ANCHOR_NAMES = {
    {PROPERTY_ANCHOR_BLOCK, ENV_ANCHOR_BLOCK},
    {PROPERTY_MIN_SEALS, ENV_MIN_SEALS},
    {PROPERTY_CHAIN_ID, ENV_CHAIN_ID},
    {PROPERTY_MIN_SEALS_CEILING, ENV_MIN_SEALS_CEILING},
    {PROPERTY_MAX_SEALS, ENV_MAX_SEALS},
    {PROPERTY_ANCHOR_INTERVAL, ENV_ANCHOR_INTERVAL},
    {PROPERTY_ANCHOR_INTERVAL_SCHEDULE, ENV_ANCHOR_INTERVAL_SCHEDULE},
    {PROPERTY_ANCHOR_V2_BLOCK, ENV_ANCHOR_V2_BLOCK},
    {PROPERTY_COMMIT_ROUND_BLOCK, ENV_COMMIT_ROUND_BLOCK},
    {PROPERTY_DISABLE, ENV_DISABLE}
  };

  private static final String SOURCE_PROPERTY = "system property (BESU_OPTS)";

  private final long chainId;
  private final long anchorBlock;
  private final NavigableMap<Long, Integer> minSealsSchedule;
  private final OptionalInt minSealsCeiling;
  private final boolean disabled;
  private final OptionalInt maxSealsCarried;
  private final OptionalInt anchorInterval;
  private final long anchorV2Block;
  private final NavigableMap<Long, Integer> anchorIntervalSchedule;
  private final long commitRoundBlock;

  /**
   * Build an explicit configuration.
   *
   * @param chainId the chain id used in the D and M pre-images
   * @param anchorBlock the activation height H, or {@link #NEVER}; must be at least 1 when set,
   *     because block H needs a parent
   * @param minSealsSchedule the staged threshold, keyed on the height each step takes effect at; may
   *     be empty, in which case K is 0 everywhere
   * @param minSealsCeiling an emergency upper bound on K, or empty
   * @param disabled true to switch the anchor rules off entirely
   */
  public PqAnchorConfig(
      final long chainId,
      final long anchorBlock,
      final Map<Long, Integer> minSealsSchedule,
      final OptionalInt minSealsCeiling,
      final boolean disabled) {
    this(chainId, anchorBlock, minSealsSchedule, minSealsCeiling, disabled, OptionalInt.empty());
  }

  /**
   * The full constructor, with the proposer-side seal cap.
   *
   * @param chainId the chain id used in the D and M pre-images
   * @param anchorBlock the activation height H, or {@link #NEVER}
   * @param minSealsSchedule the staged threshold, keyed on the height each step takes effect at
   * @param minSealsCeiling an emergency upper bound on K, or empty
   * @param disabled true to switch the anchor rules off entirely
   * @param maxSealsCarried the largest certificate this node's proposer writes, or empty for no cap
   */
  public PqAnchorConfig(
      final long chainId,
      final long anchorBlock,
      final Map<Long, Integer> minSealsSchedule,
      final OptionalInt minSealsCeiling,
      final boolean disabled,
      final OptionalInt maxSealsCarried) {
    this(chainId, anchorBlock, minSealsSchedule, minSealsCeiling, disabled, maxSealsCarried, OptionalInt.empty());
  }

  /**
   * The full constructor, with both cost controls.
   *
   * @param chainId the chain id used in the D and M pre-images
   * @param anchorBlock the activation height H, or {@link #NEVER}
   * @param minSealsSchedule the staged threshold, keyed on the height each step takes effect at
   * @param minSealsCeiling an emergency upper bound on K, or empty
   * @param disabled true to switch the anchor rules off entirely
   * @param maxSealsCarried the largest certificate this node's proposer writes, or empty for no cap
   * @param anchorInterval carry a certificate every N-th block from H, or empty for every block
   */
  public PqAnchorConfig(
      final long chainId,
      final long anchorBlock,
      final Map<Long, Integer> minSealsSchedule,
      final OptionalInt minSealsCeiling,
      final boolean disabled,
      final OptionalInt maxSealsCarried,
      final OptionalInt anchorInterval) {
    this(chainId, anchorBlock, minSealsSchedule, minSealsCeiling, disabled, maxSealsCarried,
        anchorInterval, NEVER);
  }

  /**
   * Full constructor.
   *
   * @param anchorV2Block the height from which anchor headers carry the scheme-tagged v2
   *     certificate and the v2 digest, or {@link #NEVER}
   */
  public PqAnchorConfig(
      final long chainId,
      final long anchorBlock,
      final Map<Long, Integer> minSealsSchedule,
      final OptionalInt minSealsCeiling,
      final boolean disabled,
      final OptionalInt maxSealsCarried,
      final OptionalInt anchorInterval,
      final long anchorV2Block) {
    this(chainId, anchorBlock, minSealsSchedule, minSealsCeiling, disabled, maxSealsCarried,
        anchorInterval, anchorV2Block, new TreeMap<>(), NEVER);
  }

  /**
   * Full constructor with the interval schedule (D-336).
   *
   * @param anchorIntervalSchedule heights from which the interval changes; every interval must be a
   *     positive multiple of the base interval and every height must sit on the NEW grid counted
   *     from H, so that the anchors of the new regime are a subset of the old ones and the change
   *     never invents an anchor height the old regime did not have
   * @param commitRoundBlock H_r of 1(b), or {@link #NEVER}; a PRIVATE-constructor field, so the
   *     compiler lists every copy method that must carry it
   */
  private PqAnchorConfig(
      final long chainId,
      final long anchorBlock,
      final Map<Long, Integer> minSealsSchedule,
      final OptionalInt minSealsCeiling,
      final boolean disabled,
      final OptionalInt maxSealsCarried,
      final OptionalInt anchorInterval,
      final long anchorV2Block,
      final NavigableMap<Long, Integer> anchorIntervalSchedule,
      final long commitRoundBlock) {
    this.anchorInterval = anchorInterval;
    this.anchorV2Block = anchorV2Block;
    this.commitRoundBlock = commitRoundBlock;
    this.anchorIntervalSchedule = new TreeMap<>(anchorIntervalSchedule);
    if (!this.anchorIntervalSchedule.isEmpty()) {
      if (anchorInterval.isEmpty()) {
        throw new IllegalArgumentException(
            "AERE PQ ANCHOR: " + PROPERTY_ANCHOR_INTERVAL_SCHEDULE + " is set but "
                + PROPERTY_ANCHOR_INTERVAL + " is not: a schedule changes an interval, it cannot"
                + " create one");
      }
      if (anchorBlock == NEVER) {
        throw new IllegalArgumentException(
            "AERE PQ ANCHOR: " + PROPERTY_ANCHOR_INTERVAL_SCHEDULE
                + " is set but no anchor activation height is");
      }
      final int base = anchorInterval.getAsInt();
      for (final Map.Entry<Long, Integer> e : this.anchorIntervalSchedule.entrySet()) {
        final long h = e.getKey();
        final int iv = e.getValue();
        if (iv < 1 || iv % base != 0) {
          throw new IllegalArgumentException(
              "AERE PQ ANCHOR: " + PROPERTY_ANCHOR_INTERVAL_SCHEDULE + " names interval " + iv
                  + " at " + h + ", which is not a positive multiple of the base interval " + base
                  + ": the anchors of the new regime must be a subset of the old ones");
        }
        if (h < anchorBlock || (h - anchorBlock) % iv != 0) {
          throw new IllegalArgumentException(
              "AERE PQ ANCHOR: " + PROPERTY_ANCHOR_INTERVAL_SCHEDULE + " changes the interval to "
                  + iv + " at " + h + ", which is not on the new grid counted from H=" + anchorBlock
                  + " ((h - H) % " + iv + " must be 0): the first anchor of the new regime is the"
                  + " activation height itself, so every node can check it by hand");
        }
      }
    }
    if (anchorV2Block != NEVER) {
      if (anchorV2Block < 1) {
        throw new IllegalArgumentException(
            "AERE PQ ANCHOR: " + PROPERTY_ANCHOR_V2_BLOCK + " must be at least 1, got " + anchorV2Block);
      }
      if (anchorBlock == NEVER) {
        throw new IllegalArgumentException(
            "AERE PQ ANCHOR: " + PROPERTY_ANCHOR_V2_BLOCK + "=" + anchorV2Block
                + " is set but no anchor activation height is: a v2 certificate is a form of the"
                + " anchor certificate, it cannot exist where no anchor does");
      }
      if (anchorV2Block < anchorBlock) {
        throw new IllegalArgumentException(
            "AERE PQ ANCHOR: " + PROPERTY_ANCHOR_V2_BLOCK + "=" + anchorV2Block
                + " is below the anchor activation height " + anchorBlock
                + "; the v2 form cannot take effect before the anchor rules do");
      }
    }
    if (anchorInterval.isPresent() && anchorInterval.getAsInt() < 1) {
      throw new IllegalArgumentException(
          "AERE PQ ANCHOR: "
              + PROPERTY_ANCHOR_INTERVAL
              + " must be at least 1, got "
              + anchorInterval.getAsInt()
              + "; 1 means every block, which is the strongest setting, and there is nothing below it");
    }
    this.maxSealsCarried = maxSealsCarried;
    if (maxSealsCarried.isPresent() && maxSealsCarried.getAsInt() < 1) {
      throw new IllegalArgumentException(
          "AERE PQ ANCHOR: "
              + PROPERTY_MAX_SEALS
              + " must be at least 1, got "
              + maxSealsCarried.getAsInt()
              + "; a cap of 0 would make every proposer write an empty certificate");
    }
    if (anchorBlock != NEVER && anchorBlock < 1) {
      throw new IllegalArgumentException(
          "AERE PQ ANCHOR: pqAnchorBlock must be at least 1 (block H needs a parent), got "
              + anchorBlock);
    }
    final NavigableMap<Long, Integer> schedule = new TreeMap<>();
    for (final Map.Entry<Long, Integer> step : minSealsSchedule.entrySet()) {
      final Long at = step.getKey();
      final Integer k = step.getValue();
      if (at == null || k == null) {
        throw new IllegalArgumentException("AERE PQ ANCHOR: null entry in pqAnchorMinSeals");
      }
      if (k < 0) {
        throw new IllegalArgumentException(
            "AERE PQ ANCHOR: pqAnchorMinSeals step at " + at + " has a negative threshold " + k);
      }
      if (anchorBlock != NEVER && at < anchorBlock) {
        throw new IllegalArgumentException(
            "AERE PQ ANCHOR: pqAnchorMinSeals step at "
                + at
                + " is below pqAnchorBlock "
                + anchorBlock
                + "; a threshold cannot take effect before the rules do");
      }
      schedule.put(at, k);
    }
    if (minSealsCeiling.isPresent() && minSealsCeiling.getAsInt() < 0) {
      throw new IllegalArgumentException(
          "AERE PQ ANCHOR: emergency min-seals ceiling must not be negative");
    }
    this.chainId = chainId;
    this.anchorBlock = anchorBlock;
    this.minSealsSchedule = Collections.unmodifiableNavigableMap(schedule);
    this.minSealsCeiling = minSealsCeiling;
    this.disabled = disabled;
    requireUsableCommitRoundBlock();
  }

  /**
   * AERE-PQC-ROUND-01 (1(b), section 2.3), at the end of construction, when every field it reads is
   * set: an H_r that is not a positive whole number, sits on a node with no armed anchor, is not above
   * the v2 height, or is not an anchor height is refused. A refusal at STARTUP, never at the first use
   * (D-334): a wrong H_r found at the first anchor would stop the chain on every node that carries it.
   *
   * <p>The emergency brake never reaches this: a braked node is built without H_r (see {@link
   * #fromSystemConfiguration()}), so the brake cannot be refused by it, and a braked node signs the
   * ECDSA-digest form anyway.
   */
  private void requireUsableCommitRoundBlock() {
    if (commitRoundBlock == NEVER) {
      return;
    }
    final String head =
        REFUSAL_ROUND_01 + ": " + PROPERTY_COMMIT_ROUND_BLOCK + "=" + commitRoundBlock;
    if (commitRoundBlock < 1) {
      throw new IllegalArgumentException(head + " is not a positive height.");
    }
    if (anchorBlock == NEVER || disabled) {
      throw new IllegalArgumentException(
          head
              + " is set on a node whose anchor is "
              + (anchorBlock == NEVER ? "not configured" : "disarmed")
              + ": the round-bound commit seal is a form of the anchor's commit seal and cannot exist"
              + " where the anchor does not.");
    }
    if (anchorV2Block == NEVER || commitRoundBlock <= anchorV2Block) {
      throw new IllegalArgumentException(
          head
              + " is not above "
              + PROPERTY_ANCHOR_V2_BLOCK
              + "="
              + (anchorV2Block == NEVER ? "NEVER" : anchorV2Block)
              + ": the v3 certificate replaces the scheme-tagged v2 one and has to come after it.");
    }
    if (!anchorAppliesAt(commitRoundBlock)) {
      throw new IllegalArgumentException(
          head
              + " is not an anchor height (interval "
              + intervalAt(commitRoundBlock)
              + " from H="
              + anchorBlock
              + "): the first v3 certificate must be carried by the anchor AT H_r, so every node can"
              + " check the boundary by hand.");
    }
  }

  /**
   * The configuration that behaves exactly like today: the anchor never activates, so both new rules
   * are inert at every height.
   *
   * @param chainId the chain id (unused while inactive, carried for diagnostics)
   * @return an inactive configuration
   */
  public static PqAnchorConfig never(final long chainId) {
    return new PqAnchorConfig(chainId, NEVER, Collections.emptyMap(), OptionalInt.empty(), false);
  }

  /**
   * The configuration of a node whose emergency brake is in force but whose rest cannot be read: every
   * rule inert, exactly like {@link #never(long)}, AND the brake flag carried ({@link #disabled()} is
   * true), so that a reader asking "is the brake in force on this node" gets the truth.
   *
   * <p>1(b) step 11, 2026-10-10 (review of consensus M1). Until this date the reader returned {@code
   * never(0)} here, which says "not braked"; to keep the brake absolute on such a node, the ROUND-02
   * exception ({@code PqFinalityLayersGuard.roundGapClosedByEcdsaForm}) had been widened to "no anchor
   * at all", and that let a node whose anchor names were LOST from its options start with H_fin armed
   * (the second client refuses it). With the flag carried the exception is the brake only, in both
   * clients. Side effect, and the reason the log line of this branch is now true: R1's "a v3 certificate
   * only at a v3 height" check is inert here too, as it already was on every braked node whose
   * configuration reads cleanly ("every anchor rule is inert under the brake").
   *
   * @param chainId the chain id (unused while inactive, carried for diagnostics)
   * @return an inactive, braked configuration
   */
  public static PqAnchorConfig brakedNever(final long chainId) {
    return new PqAnchorConfig(chainId, NEVER, Collections.emptyMap(), OptionalInt.empty(), true);
  }

  // -----------------------------------------------------------------------------------------------
  // Reading the names. ONE seam, used by both controls of the proof: a recording reader shows that
  // the unconfigured path touches nothing, and a reader whose presence probe always answers "absent"
  // is the negative control that makes every refusal below disappear.
  // -----------------------------------------------------------------------------------------------

  /** How this class reaches system properties and environment variables. */
  interface NameReader {

    /**
     * The raw system property, or null when the name is not set.
     *
     * @param name the system property name
     * @return the value as set, possibly empty, or null when absent
     */
    String property(String name);

    /**
     * The raw environment variable, or null when the name is not set.
     *
     * @param name the environment variable name
     * @return the value as set, possibly empty, or null when absent
     */
    String environment(String name);
  }

  private static final NameReader REAL_NAMES =
      new NameReader() {
        @Override
        public String property(final String name) {
          return System.getProperty(name);
        }

        @Override
        public String environment(final String name) {
          return System.getenv(name);
        }
      };

  private static volatile NameReader names = REAL_NAMES;

  /**
   * Replace the reader, for the positive and negative controls of the configuration proof.
   *
   * @param replacement the reader to use, or null to restore the real one
   */
  static void useNameReaderForTesting(final NameReader replacement) {
    names = replacement == null ? REAL_NAMES : replacement;
  }

  /**
   * The real reader, so a recording test reader can delegate to it instead of re-implementing it.
   *
   * @return the reader that reads actual system properties and environment variables
   */
  static NameReader realNameReader() {
    return REAL_NAMES;
  }

  /**
   * One name as this loader saw it.
   *
   * @param property the system property name
   * @param environment the environment variable name
   * @param present whether the name was set at all, INCLUDING being set to the empty string
   * @param source human-readable origin, for the refusal message
   * @param raw the trimmed value, possibly empty, or null when absent
   */
  private record Read(
      String property, String environment, boolean present, String source, String raw) {

    boolean hasValue() {
      return present && !raw.isEmpty();
    }
  }

  private static Read read(final String property, final String environment) {
    final NameReader reader = names;
    final String fromProperty = reader.property(property);
    if (fromProperty != null) {
      return new Read(property, environment, true, SOURCE_PROPERTY, fromProperty.trim());
    }
    final String fromEnvironment = reader.environment(environment);
    if (fromEnvironment != null) {
      return new Read(
          property,
          environment,
          true,
          "environment variable " + environment,
          fromEnvironment.trim());
    }
    return new Read(property, environment, false, null, null);
  }

  private static boolean anyAnchorNamePresent() {
    for (final String[] pair : ANCHOR_NAMES) {
      if (read(pair[0], pair[1]).present()) {
        return true;
      }
    }
    return false;
  }

  // -----------------------------------------------------------------------------------------------
  // The loader.
  // -----------------------------------------------------------------------------------------------

  /**
   * Read the configuration from system properties, falling back to environment variables, and apply
   * the emergency overrides.
   *
   * <p>A node with NONE of the {@code aere.pq.*} names set gets {@link #never(long)} at the first
   * statement, i.e. exactly today's behaviour with no decode, no allocation and no log. A node with
   * at least one of them set is read strictly and REFUSES TO START on any fault, except through the
   * {@value #PROPERTY_DISABLE} brake. See the class javadoc for why the gate is on presence.
   *
   * @return the configuration this node will run with
   * @throws FalconSealSupport.ActivationConfigException when an anchor name is present and the
   *     configuration cannot be read exactly as written
   */
  public static PqAnchorConfig fromSystemConfiguration() {
    if (!anyAnchorNamePresent()) {
      return never(0L);
    }

    final Read block = read(PROPERTY_ANCHOR_BLOCK, ENV_ANCHOR_BLOCK);
    final Read seals = read(PROPERTY_MIN_SEALS, ENV_MIN_SEALS);
    final Read chain = read(PROPERTY_CHAIN_ID, ENV_CHAIN_ID);
    final Read ceiling = read(PROPERTY_MIN_SEALS_CEILING, ENV_MIN_SEALS_CEILING);
    final Read disable = read(PROPERTY_DISABLE, ENV_DISABLE);

    final boolean disabled = readDisable(disable);

    if (disabled) {
      // THE BRAKE IS ABSOLUTE. The whole reason this control is local to the node is that it has to
      // work when the chain is already stopped; a brake that can refuse to engage is not a brake.
      // The rest is still parsed, because a configuration that reads cleanly keeps
      // anchorConfigured() true and therefore keeps the per-block disarm announcement shouting.
      try {
        final PqAnchorConfig braked = strict(block, seals, chain, ceiling, true);
        if (braked.anchorConfigured()) {
          LOG.warn(
              "AERE PQ ANCHOR: DISABLED by emergency override {} even though {}={} is configured. "
                  + "Both anchor rules are inert on this node.",
              PROPERTY_DISABLE,
              PROPERTY_ANCHOR_BLOCK,
              braked.anchorBlock);
        }
        return braked;
      } catch (final RuntimeException e) {
        LOG.error(
            "AERE PQ ANCHOR: the emergency disarm {} is in force, so this node STARTS, but the rest "
                + "of the anchor configuration cannot be read and is therefore NOT carried: {}. The "
                + "node runs fully inert and the per-block disarm announcement is LOST, because "
                + "there is no readable activation height to announce. Fix the configuration before "
                + "removing the disarm.",
            PROPERTY_DISABLE,
            e.getMessage());
        // 1(b) step 11 (2026-10-10): braked, not just "never": the brake flag is carried (see brakedNever)
        return brakedNever(0L);
      }
    }

    final PqAnchorConfig bare = strict(block, seals, chain, ceiling, false);
    final PqAnchorConfig config =
        bare.withMaxSealsCarried(readMaxSeals())
            .withAnchorInterval(readAnchorInterval())
            .withAnchorIntervalSchedule(readAnchorIntervalSchedule())
            .withAnchorV2Block(readAnchorV2Block())
            // 1(b): LAST, so every field ROUND-01 reads is already in place when it is judged
            .withCommitRoundBlock(readCommitRoundBlock());
    requireMinSealsFloorOrRefuse(config);
    // HISTORY (1(b) step 3, 2026-10-01): the step-3 build refused H_r here at startup (AERE-R1B-APPLYV3-PAS4), because
    // it could not yet produce a v3 certificate. Step 4 brings the producer (PqAnchorProducer.applyV3) and removes the
    // refusal together with the stub, in the same change.
    if (config.anchorInterval().isPresent() && config.everActive()) {
      final int iv = config.anchorInterval().getAsInt();
      LOG.warn(
          "AERE PQ ANCHOR: certificate carried every {} block(s) from H={}, not every block. The "
              + "hash chain makes each anchor protect everything BELOW it, so what stays rewritable "
              + "by an adversary holding every classical validator key is the TAIL since the last "
              + "anchor: fork depth <= {} blocks. This is a DELIBERATE weakening bought for disk: "
              + "at K=3 capped it is about {} GB per node per year instead of about 120.",
          iv,
          config.anchorBlock,
          iv,
          String.format("%.1f", 120.5 / iv));
    }
    if (!config.anchorIntervalSchedule().isEmpty() && config.everActive()) {
      LOG.warn(
          "AERE PQ ANCHOR: interval SCHEDULE in force - {} (height:interval). From each height the"
              + " certificate is carried every that-many blocks; the anchors of every later regime are"
              + " a subset of the earlier ones (D-336, disk).",
          config.anchorIntervalSchedule());
    }
    if (config.maxSealsCarried().isPresent() && config.everActive()) {
      LOG.warn(
          "AERE PQ ANCHOR: proposer-side seal CAP in force - this node writes at most {} seal(s) "
              + "per certificate, against a highest scheduled threshold of K={}. This lowers the "
              + "header cost and takes NOTHING from the quorum margin, which is decided by the "
              + "threshold a verifier demands, not by how many seals a proposer volunteers above "
              + "it. Measured 2026-08-07: uncapped, a K=3 chain at N=7 carries about five seals, "
              + "which is 200.9 GB per node per year; capped at K it is 120.5 GB.",
          config.maxSealsCarried().getAsInt(),
          config.highestEffectiveMinSeals());
    }
    if (config.everActive()) {
      LOG.warn(
          "AERE PQ ANCHOR: ARMED from LOCAL configuration - pqAnchorBlock={}, chainId={}, "
              + "minSeals schedule={}, emergency ceiling={}. These values are NOT bound to genesis "
              + "and NOT bound to consensus: two nodes with different values disagree about which "
              + "headers are valid. Bind them to genesis before any deployment.",
          config.anchorBlock,
          config.chainId,
          config.minSealsSchedule,
          config.minSealsCeiling.isPresent() ? config.minSealsCeiling.getAsInt() : "none");
    }
    return config;
  }

  /**
   * Every field read exactly as written, or a refusal. Nothing here falls back to a default: a
   * default that silently replaces a value the operator typed is the defect this method exists to
   * remove.
   */
  private static PqAnchorConfig strict(
      final Read block,
      final Read seals,
      final Read chain,
      final Read ceiling,
      final boolean disabled) {

    final OptionalInt ceilingValue =
        ceiling.present()
            ? OptionalInt.of(
                readCeiling(ceiling))
            : OptionalInt.empty();

    final long chainId = chain.present() ? readChainId(chain) : 0L;

    if (!block.present()) {
      if (seals.present()) {
        throw refuse(
            seals,
            FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
            "a threshold schedule is configured but "
                + PROPERTY_ANCHOR_BLOCK
                + " is not set anywhere, so the schedule can never apply and the anchor is dead "
                + "while looking configured",
            "either set "
                + PROPERTY_ANCHOR_BLOCK
                + " as well, or remove "
                + PROPERTY_MIN_SEALS
                + " entirely");
      }
      return new PqAnchorConfig(
          chainId, NEVER, Collections.emptyMap(), ceilingValue, disabled);
    }

    final long anchorBlock = readAnchorBlock(block);

    if (!chain.present()) {
      // The Holesky field, by name. There, depositContractAddress was absent on three clients, the
      // default zero took its place, every node started, and the chain lost finality for two weeks
      // at the height where the value finally mattered. An absent field must not be indistinguishable
      // from a zero field, so this one is required and explicit, exactly as go-ethereum made the
      // deposit contract address required per network afterwards.
      throw refuse(
          chain,
          FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
          PROPERTY_ANCHOR_BLOCK
              + "="
              + anchorBlock
              + " is set but "
              + PROPERTY_CHAIN_ID
              + " is not set anywhere; the silent default 0 would enter the D and M pre-images and "
              + "would remove domain separation without showing anywhere",
          "an explicit chain id, for example " + PROPERTY_CHAIN_ID + "=2800");
    }
    if (chainId < 1) {
      throw refuse(
          chain,
          FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
          "chain id " + chainId + "; zero and negative values separate no domain at all",
          "an explicit chain id >= 1, for example " + PROPERTY_CHAIN_ID + "=2800");
    }

    if (!seals.hasValue()) {
      throw refuse(
          seals,
          FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
          PROPERTY_ANCHOR_BLOCK
              + "="
              + anchorBlock
              + " is set but the threshold schedule is missing or empty, so K would be 0 at every "
              + "height and an ARMED node would accept empty certificates",
          scheduleExpectation(anchorBlock));
    }

    final NavigableMap<Long, Integer> schedule = readSchedule(seals, anchorBlock);
    if (schedule.floorEntry(anchorBlock) == null) {
      throw refuse(
          seals,
          FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
          "the schedule has no step at the activation height "
              + anchorBlock
              + ", so K stays 0 from activation until the first step, and an ARMED node with K=0 "
              + "accepts an empty certificate",
          scheduleExpectation(anchorBlock));
    }

    try {
      return new PqAnchorConfig(chainId, anchorBlock, schedule, ceilingValue, disabled);
    } catch (final IllegalArgumentException e) {
      throw refuse(
          block,
          FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
          "the configuration reads but is not valid: " + e.getMessage(),
          scheduleExpectation(anchorBlock));
    }
  }

  private static String scheduleExpectation(final long anchorBlock) {
    return "block:threshold,block:threshold - every block >= "
        + PROPERTY_ANCHOR_BLOCK
        + "="
        + anchorBlock
        + ", whole threshold >= 0, and a step exactly at "
        + anchorBlock;
  }

  /**
   * Read the proposer-side seal cap. Absent means no cap, which is exactly today's behaviour; an
   * unreadable value is a refusal, never a silent fallback to "no cap", because a cap that was asked
   * for and quietly dropped costs disk nobody is watching.
   */
  private static OptionalInt readMaxSeals() {
    final Read cap = read(PROPERTY_MAX_SEALS, ENV_MAX_SEALS);
    if (!cap.hasValue()) {
      return OptionalInt.empty();
    }
    try {
      return OptionalInt.of(Integer.parseInt(cap.raw()));
    } catch (final NumberFormatException e) {
      throw new IllegalArgumentException(
          REFUSAL_CODE
              + ": "
              + PROPERTY_MAX_SEALS
              + " is set to '"
              + cap.raw()
              + "' from "
              + cap.source()
              + ", which is not a whole number. It is NOT ignored: a cap asked for and silently "
              + "dropped costs disk nobody is watching.");
    }
  }

  /**
   * D-147, THE MIN-SEALS FLOOR. A schedule whose effective K is ZERO at every height leaves the
   * anchor ARMED as a structure and completely toothless, for ever.
   *
   * <p>WHAT THE CODE ALREADY GUARDED, and why that was not enough. The loader already refuses a
   * MISSING schedule, in its own words: {@code "the threshold schedule is missing or empty, so K
   * would be 0 at every height and an ARMED node would accept empty certificates"}. The author knew
   * exactly what the danger was. But the guard only fired on an ABSENT schedule. A schedule that is
   * PRESENT and of the shape {@code <H>:0} reaches the same end state and went through unseen.
   *
   * <p>WHY THIS IS NOT THEORETICAL: it is the very shape our activation plan recommends, one that
   * STARTS at K=0 as a warm-up window and rises to 3 later. If the second half of the line is lost,
   * to a truncated environment variable or a misplaced quote, what is left is {@code <H>:0}. The
   * nodes start, every tool comes out green because each of them measures what was ASKED FOR and
   * the ask is valid, and the threshold stays zero for ever. Not even ancora-prag-efectiv.sh
   * catches this: it compares what came out against what was asked for, and here both are zero.
   *
   * <p>The warm-up window stays perfectly legal: this looks at the HIGHEST K in the whole schedule,
   * after the emergency ceiling, so {@code H:0,H+165000:3} passes and {@code H:0} on its own does
   * not.
   *
   * <p>THE LIMIT, written down because it is real: the check sits on the LOADING path, not in the
   * constructor. A test that builds an all-zero-schedule object directly is not stopped. The real
   * danger is an operator configuration in BESU_OPTS, and that is where the guard is placed.
   */
  private static void requireMinSealsFloorOrRefuse(final PqAnchorConfig config) {
    if (!config.everActive() || config.disabled) {
      return;
    }
    if (config.highestEffectiveMinSeals() >= 1) {
      return;
    }
    throw new IllegalArgumentException(
        REFUSAL_MIN_SEALS_FLOOR
            + ": "
            + PROPERTY_ANCHOR_BLOCK
            + "="
            + config.anchorBlock
            + " is armed, but the highest threshold in the WHOLE schedule "
            + PROPERTY_MIN_SEALS
            + "="
            + config.minSealsSchedule
            + (config.minSealsCeiling.isPresent()
                ? " (after the emergency ceiling " + config.minSealsCeiling.getAsInt() + ")"
                : "")
            + " is ZERO. A node started like this has the anchor armed and NO signature requirement"
            + " at all, for ever, and every tool comes out green because it measures what was asked"
            + " for. A warm-up window with K=0 is legal, but the schedule has to rise somewhere to"
            + " at least 1: for example "
            + config.anchorBlock
            + ":0,"
            + (config.anchorBlock + 165000L)
            + ":3");
  }

  /**
   * Read the anchor interval. Absent means every block, the strongest setting; an unreadable value
   * is a refusal, never a silent fallback, because a weakening asked for and quietly dropped and a
   * weakening quietly APPLIED are both states an operator must never be left guessing between.
   */
  /**
   * Read the v2 activation height. Absent means never; an unreadable value is a refusal, because
   * this height is a consensus fork and a node guessing it differently from its peers rejects
   * every anchor header its peers accept, or the other way round.
   */
  private static long readAnchorV2Block() {
    final Read v2 = read(PROPERTY_ANCHOR_V2_BLOCK, ENV_ANCHOR_V2_BLOCK);
    if (!v2.hasValue()) {
      return NEVER;
    }
    try {
      return Long.parseLong(v2.raw().trim());
    } catch (final NumberFormatException e) {
      throw new IllegalArgumentException(
          REFUSAL_CODE
              + ": "
              + PROPERTY_ANCHOR_V2_BLOCK
              + " is set to '"
              + v2.raw()
              + "' from "
              + v2.source()
              + ", which is not a whole number. It is NOT ignored: this height decides which form of"
              + " the anchor certificate is valid, and a node guessing it differently from its peers"
              + " parts from the chain at the first anchor.");
    }
  }

  /**
   * Read H_r (1(b)). Absent means never; an unreadable value is a refusal with {@link
   * #REFUSAL_ROUND_01}, for the reason {@link #readAnchorV2Block()} gives: this height decides which
   * commit message is signed and which certificate is valid.
   */
  private static long readCommitRoundBlock() {
    final Read hr = read(PROPERTY_COMMIT_ROUND_BLOCK, ENV_COMMIT_ROUND_BLOCK);
    if (!hr.hasValue()) {
      return NEVER;
    }
    try {
      return Long.parseLong(hr.raw().trim());
    } catch (final NumberFormatException e) {
      throw new IllegalArgumentException(
          REFUSAL_ROUND_01
              + ": "
              + PROPERTY_COMMIT_ROUND_BLOCK
              + " is set to '"
              + hr.raw()
              + "' from "
              + hr.source()
              + ", which is not a whole number. It is NOT ignored: a node guessing H_r differently"
              + " from its peers signs the other commit message and loses its votes.");
    }
  }

  private static NavigableMap<Long, Integer> readAnchorIntervalSchedule() {
    final Read sc = read(PROPERTY_ANCHOR_INTERVAL_SCHEDULE, ENV_ANCHOR_INTERVAL_SCHEDULE);
    final NavigableMap<Long, Integer> out = new TreeMap<>();
    if (!sc.hasValue()) {
      return out;
    }
    for (final String part : Splitter.on(',').split(sc.raw())) {
      final String p = part.trim();
      if (p.isEmpty()) {
        continue;
      }
      final int colon = p.indexOf(':');
      try {
        if (colon < 1) {
          throw new NumberFormatException(p);
        }
        out.put(Long.parseLong(p.substring(0, colon).trim()), Integer.parseInt(p.substring(colon + 1).trim()));
      } catch (final NumberFormatException e) {
        throw new IllegalArgumentException(
            REFUSAL_CODE
                + ": "
                + PROPERTY_ANCHOR_INTERVAL_SCHEDULE
                + " is set to '"
                + sc.raw()
                + "' from "
                + sc.source()
                + ", which is not a list of height:interval. It is NOT ignored: two nodes that read"
                + " it differently disagree about which headers carry a certificate.");
      }
    }
    return out;
  }

  private static OptionalInt readAnchorInterval() {
    final Read iv = read(PROPERTY_ANCHOR_INTERVAL, ENV_ANCHOR_INTERVAL);
    if (!iv.hasValue()) {
      return OptionalInt.empty();
    }
    try {
      return OptionalInt.of(Integer.parseInt(iv.raw()));
    } catch (final NumberFormatException e) {
      throw new IllegalArgumentException(
          REFUSAL_CODE
              + ": "
              + PROPERTY_ANCHOR_INTERVAL
              + " is set to '"
              + iv.raw()
              + "' from "
              + iv.source()
              + ", which is not a whole number. It is NOT ignored: this value decides how much of "
              + "the chain tip stays rewritable, and a node guessing it differently from its peers "
              + "disagrees about which headers carry a certificate at all.");
    }
  }

  private static boolean readDisable(final Read disable) {
    if (!disable.present()) {
      return false;
    }
    final String value = disable.raw().toLowerCase(Locale.ROOT);
    switch (value) {
      case "true":
      case "1":
      case "yes":
      case "on":
        return true;
      case "false":
      case "0":
      case "no":
      case "off":
        return false;
      default:
        // Boolean.parseBoolean turns "1", "yes" and "on" into FALSE without a word. That is a brake
        // pedal that reports nothing when it does not engage, on the one control an operator reaches
        // for while the chain is down.
        throw refuse(
            disable,
            FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
            "the value cannot be read as true or false",
            "true, false, 1, 0, yes, no, on or off");
    }
  }

  private static long readAnchorBlock(final Read block) {
    if (!block.hasValue()) {
      throw refuse(
          block,
          FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
          "the name is set but the value is empty; that is what an unexpanded shell variable in "
              + "BESU_OPTS looks like, and until today this started the node with the anchor fully "
              + "inert, without a single line in the log",
          "the activation height H as a decimal number, for example 10141734");
    }
    final long value = readLong(block);
    if (value < 1) {
      throw refuse(
          block,
          FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
          "activation height " + value + " leaves no room for a parent",
          "an activation height H >= 1, and in practice a height ahead of the chain head");
    }
    return value;
  }

  private static long readChainId(final Read chain) {
    if (!chain.hasValue()) {
      throw refuse(
          chain,
          FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
          "the name is set but the value is empty",
          "a chain id as a decimal number, for example 2800");
    }
    return readLong(chain);
  }

  private static int readCeiling(final Read ceiling) {
    if (!ceiling.hasValue()) {
      throw refuse(
          ceiling,
          FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
          "the name is set but the value is empty",
          "a whole ceiling >= 0; 0 disarms the threshold completely");
    }
    final int value;
    try {
      value = Integer.parseInt(ceiling.raw());
    } catch (final NumberFormatException e) {
      // Until today this was IGNORED while AerePqEmergencyOptions announced "SEAL THRESHOLD CAPPED"
      // anyway, so the operator read the banner as proof that the brake had engaged when it had not.
      throw refuse(
          ceiling,
          FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
          "the value cannot be read as a whole number, and an emergency ceiling silently ignored "
              + "is worse than no ceiling at all: the startup banner announces it as being in "
              + "force anyway",
          "a whole ceiling >= 0; 0 disarms the threshold completely");
    }
    if (value < 0) {
      throw refuse(
          ceiling,
          FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
          "negative ceiling; until today this silently disarmed the WHOLE anchor, while the banner "
              + "announced no more than a capped threshold",
          "a whole ceiling >= 0; 0 disarms the threshold completely");
    }
    return value;
  }

  private static long readLong(final Read where) {
    try {
      return Long.parseLong(where.raw());
    } catch (final NumberFormatException e) {
      throw refuse(
          where,
          FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
          "the value cannot be read as a decimal number",
          "a decimal number, no separators, no 0x prefix and no suffixes");
    }
  }

  private static NavigableMap<Long, Integer> readSchedule(
      final Read seals, final long anchorBlock) {
    final NavigableMap<Long, Integer> schedule = new TreeMap<>();
    for (final String step : Splitter.on(',').split(seals.raw())) {
      final String trimmed = step.trim();
      if (trimmed.isEmpty()) {
        throw refuse(
            seals,
            FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
            "an empty step, that is one comma too many or two commas side by side",
            scheduleExpectation(anchorBlock));
      }
      final int colon = trimmed.indexOf(':');
      if (colon < 0) {
        throw refuse(
            seals,
            FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
            "step \"" + trimmed + "\" has no ':'",
            scheduleExpectation(anchorBlock));
      }
      if (colon == 0) {
        throw refuse(
            seals,
            FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
            "step \"" + trimmed + "\" has no block before the ':'",
            scheduleExpectation(anchorBlock));
      }
      if (colon == trimmed.length() - 1) {
        throw refuse(
            seals,
            FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
            "step \"" + trimmed + "\" has no threshold after the ':'",
            scheduleExpectation(anchorBlock));
      }
      final long at;
      final int k;
      try {
        at = Long.parseLong(trimmed.substring(0, colon).trim());
        k = Integer.parseInt(trimmed.substring(colon + 1).trim());
      } catch (final NumberFormatException e) {
        throw refuse(
            seals,
            FalconSealSupport.ActivationConfigException.Kind.SYNTAX,
            "step \"" + trimmed + "\" carries a number that cannot be read",
            scheduleExpectation(anchorBlock));
      }
      if (k < 0) {
        throw refuse(
            seals,
            FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
            "step \"" + trimmed + "\" asks for a negative threshold",
            scheduleExpectation(anchorBlock));
      }
      if (at < anchorBlock) {
        throw refuse(
            seals,
            FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
            "step \""
                + trimmed
                + "\" is below the activation height "
                + anchorBlock
                + ", so a threshold would take effect before the rules do",
            scheduleExpectation(anchorBlock));
      }
      final Integer previous = schedule.put(at, k);
      if (previous != null && previous != k) {
        throw refuse(
            seals,
            FalconSealSupport.ActivationConfigException.Kind.UNSAFE,
            "height "
                + at
                + " appears twice with different thresholds, "
                + previous
                + " and "
                + k
                + ", so the threshold at that height depends on the order within the string",
            scheduleExpectation(anchorBlock));
      }
    }
    return schedule;
  }

  /**
   * The one shape a refusal takes: the field, where it was read from, what was actually read, what
   * is wrong with it, what was expected, and the two operating instructions that matter more than
   * any of it - repair this node, and never restart the fleet in parallel.
   */
  private static FalconSealSupport.ActivationConfigException refuse(
      final Read where,
      final FalconSealSupport.ActivationConfigException.Kind kind,
      final String problem,
      final String expected) {
    final StringBuilder message = new StringBuilder(768);
    message
        .append("AERE PQ ANCHOR: REFUSING TO START\n")
        .append("  FIELD     ")
        .append(where.property())
        .append('\n')
        .append("  SOURCE    ")
        .append(where.present() ? where.source() : "not set anywhere")
        .append('\n')
        .append("  READ      ")
        .append(where.present() ? "\"" + where.raw() + "\"" : "(nothing)")
        .append('\n')
        .append("  PROBLEM   ")
        .append(problem)
        .append('\n')
        .append("  EXPECTED  ")
        .append(expected)
        .append('\n')
        .append("  FIX       correct BESU_OPTS on THIS node and restart ONLY this node\n")
        .append("  WARNING   if the same value is on every node: restart one at a time,\n")
        .append("            never in parallel. The chain stops as soon as more than f\n")
        .append("            validators are down at once, whatever the set size is today.\n")
        .append("  EMERGENCY ")
        .append(PROPERTY_DISABLE)
        .append("=true starts the node with the anchor off and shouts at every block");
    return new FalconSealSupport.ActivationConfigException(kind, REFUSAL_CODE, message.toString());
  }

  /**
   * Whether the anchor rules apply to a block at this height.
   *
   * @param blockNumber the height being validated
   * @return true iff the anchor is configured, not emergency-disabled, and the height is at or above
   *     H
   */
  public boolean activeAt(final long blockNumber) {
    return !disabled && anchorBlock != NEVER && blockNumber >= anchorBlock;
  }

  /**
   * Whether the anchor can ever apply on this node.
   *
   * @return true iff configured and not emergency-disabled
   */
  public boolean everActive() {
    return !disabled && anchorBlock != NEVER;
  }

  /**
   * The minimum number of Falcon seals a certificate must carry at this height, after the emergency
   * ceiling is applied.
   *
   * @param blockNumber the height being validated
   * @return the effective threshold K, never negative
   */
  public int minSealsAt(final long blockNumber) {
    final int scheduled = scheduledMinSealsAt(blockNumber);
    return minSealsCeiling.isPresent() ? Math.min(scheduled, minSealsCeiling.getAsInt()) : scheduled;
  }

  /**
   * The threshold the SCHEDULE asks for at this height, before the emergency ceiling is applied.
   *
   * <p>AERE OPTIUNI-URGENTA (2026-08-02). This exists so the per-block emergency announcement can
   * state both numbers from the SAME object the rules read, rather than re-deriving one of them from
   * configuration a second time. A message that re-computes its own version of what the enforcement
   * did can drift away from it, and a shout that says something other than what is actually in force
   * is worse than no shout.
   *
   * @param blockNumber the height being validated
   * @return the scheduled threshold K, never negative, ignoring any emergency ceiling
   */
  public int scheduledMinSealsAt(final long blockNumber) {
    final Map.Entry<Long, Integer> step = minSealsSchedule.floorEntry(blockNumber);
    return step == null ? 0 : step.getValue();
  }

  /**
   * Whether the emergency ceiling is ACTUALLY lowering the threshold at this height, as opposed to
   * merely being set.
   *
   * <p>A ceiling of 5 over a scheduled threshold of 1 changes nothing, and a node announcing "the
   * threshold is lowered" in that state would be shouting about a control that is carrying no
   * weight. Operators stop reading a log that cries wolf, so the announcement is tied to the ceiling
   * having an effect, not to it being present.
   *
   * @param blockNumber the height being validated
   * @return true iff the anchor is active here and the ceiling is strictly below the scheduled
   *     threshold
   */
  public boolean emergencyCeilingLowersAt(final long blockNumber) {
    return activeAt(blockNumber)
        && minSealsCeiling.isPresent()
        && minSealsCeiling.getAsInt() < scheduledMinSealsAt(blockNumber);
  }

  /**
   * The emergency ceiling on K, if one is configured.
   *
   * @return the ceiling, or empty
   */
  public OptionalInt minSealsCeiling() {
    return minSealsCeiling;
  }

  /**
   * The largest certificate this node's proposer writes, or empty for no cap (today's behaviour).
   *
   * @return the proposer-side seal cap
   */
  public OptionalInt maxSealsCarried() {
    return maxSealsCarried;
  }

  /**
   * The highest EFFECTIVE threshold this configuration ever demands, that is the largest {@code K}
   * across every step of the schedule after the emergency ceiling has been applied. This is the one
   * number a proposer-side cap must never fall below.
   *
   * @return the highest effective K, or 0 if the schedule is empty
   */
  public int highestEffectiveMinSeals() {
    int highest = 0;
    for (final Integer k : minSealsSchedule.values()) {
      final int effective = minSealsCeiling.isPresent() ? Math.min(k, minSealsCeiling.getAsInt()) : k;
      highest = Math.max(highest, effective);
    }
    return highest;
  }

  /**
   * Return a copy carrying a proposer-side seal cap, refusing any cap that cannot work.
   *
   * <p>THE REFUSAL IS THE POINT. A cap below {@link #highestEffectiveMinSeals()} makes this node's
   * proposer assemble certificates its own fleet must reject, at every height from the step that
   * raises K past the cap. The chain would not diverge and would not corrupt: it would simply stop
   * accepting anything this node proposes, which at N=7 costs a seventh of the proposers and, if the
   * same cap is deployed fleet-wide, every one of them. That failure is silent in every existing
   * tool, because each of them measures what was ASKED and the ask is internally consistent. So it
   * is refused here, at startup, where a refusal is cheap.
   *
   * @param cap the cap to carry, or empty for none
   * @return a copy of this configuration carrying the cap
   * @throws IllegalArgumentException if the cap is below the highest effective threshold
   */
  public PqAnchorConfig withMaxSealsCarried(final OptionalInt cap) {
    if (cap.isPresent()) {
      final int highest = highestEffectiveMinSeals();
      if (cap.getAsInt() < highest) {
        throw new IllegalArgumentException(
            REFUSAL_CODE
                + ": "
                + PROPERTY_MAX_SEALS
                + "="
                + cap.getAsInt()
                + " is below the highest threshold this schedule ever demands, K="
                + highest
                + ". A proposer capped below K writes certificates its own fleet rejects, and every "
                + "existing check stays GREEN while it happens, because each one measures what was "
                + "asked. Raise the cap to at least "
                + highest
                + ", or lower the schedule.");
      }
    }
    // CAREFUL: the interval is carried across too. A copy method that drops a field along the way
    // is exactly how a disarm or an interval would vanish silently when the other control is set.
    // CORRECTED 2026-10-01 (1(b)): this copy went through the public 8-argument constructor and so
    // DROPPED the interval schedule (D-336) and would have dropped H_r; harmless only because
    // fromSystemConfiguration calls it first. It now carries every field, like the other copies.
    return new PqAnchorConfig(
        chainId, anchorBlock, minSealsSchedule, minSealsCeiling, disabled, cap, anchorInterval,
        anchorV2Block, anchorIntervalSchedule, commitRoundBlock);
  }

  /**
   * How often a certificate is carried, counted from H. Empty means every block, which is the
   * strongest setting and today's design.
   *
   * @return the anchor interval
   */
  public OptionalInt anchorInterval() {
    return anchorInterval;
  }

  /**
   * The interval in force at a height: the base interval, or the last scheduled change at or below
   * the height (D-336).
   *
   * @param blockNumber the height
   * @return the interval in force there; 1 when no interval is configured
   */
  public int intervalAt(final long blockNumber) {
    if (anchorInterval.isEmpty()) {
      return 1;
    }
    final Map.Entry<Long, Integer> e = anchorIntervalSchedule.floorEntry(blockNumber);
    return e == null ? anchorInterval.getAsInt() : e.getValue();
  }

  /**
   * The interval schedule (D-336), possibly empty.
   *
   * @return an unmodifiable view, height to interval
   */
  public NavigableMap<Long, Integer> anchorIntervalSchedule() {
    return java.util.Collections.unmodifiableNavigableMap(anchorIntervalSchedule);
  }

  /**
   * Return a copy carrying an interval schedule (D-336). Refused unless every entry keeps the new
   * anchors a subset of the old ones; see the private constructor.
   *
   * @param schedule heights to intervals
   * @return a copy of this configuration carrying the schedule
   */
  public PqAnchorConfig withAnchorIntervalSchedule(final Map<Long, Integer> schedule) {
    return new PqAnchorConfig(
        chainId, anchorBlock, minSealsSchedule, minSealsCeiling, disabled, maxSealsCarried,
        anchorInterval, anchorV2Block, new TreeMap<>(schedule), commitRoundBlock);
  }

  /**
   * Is this a height at which a certificate is carried and demanded?
   *
   * <p>Counted FROM H, so H itself is always an anchor height. That matters because H is the single
   * height the whole fleet coordinates on, and a scheme whose first anchor lands somewhere else
   * would be a scheme nobody can check by hand on activation day.
   *
   * @param blockNumber the height to test
   * @return true if a certificate belongs in this block
   */
  public boolean isAnchorHeight(final long blockNumber) {
    if (anchorInterval.isEmpty()) {
      return true;
    }
    if (anchorBlock == NEVER || blockNumber < anchorBlock) {
      return false;
    }
    return (blockNumber - anchorBlock) % intervalAt(blockNumber) == 0;
  }

  /**
   * The single question both anchor rules ask: do I judge this header at all?
   *
   * <p>Two conditions, and they are different in kind. {@link #activeAt(long)} is about WHETHER the
   * scheme is switched on for this node at this height; {@link #isAnchorHeight(long)} is about
   * whether this particular height is one that carries a certificate. Folding them into one method
   * is deliberate: two rules asking the same question two different ways is exactly how R1 and R2
   * would drift apart, and a header accepted by one and refused by the other is a chain split.
   *
   * @param blockNumber the height to test
   * @return true if the anchor rules judge this header
   */
  public boolean anchorAppliesAt(final long blockNumber) {
    return activeAt(blockNumber) && isAnchorHeight(blockNumber);
  }

  /**
   * The v2 activation height, or {@link #NEVER}.
   *
   * @return the height from which anchor headers carry the scheme-tagged certificate
   */
  public long anchorV2Block() {
    return anchorV2Block;
  }

  /**
   * Whether the header at this height must carry a SCHEME-TAGGED certificate: v2 or, from H_r, v3
   * (1(b)). True only at an anchor height ({@link #anchorAppliesAt}) at or above the v2 activation
   * height. Since 2026-10-01 it is only a delegation to {@link #certificateFormAt}: the producer and
   * both rules decide WHICH form with that method, never with this one.
   *
   * @param blockNumber the height
   * @return true when the scheme-tagged form (v2 or v3) is the only accepted family at this height
   */
  public boolean anchorV2AppliesAt(final long blockNumber) {
    final CertificateForm f = certificateFormAt(blockNumber);
    return f == CertificateForm.V2 || f == CertificateForm.V3;
  }

  /**
   * The certificate form a header at this height must carry (1(b), section 2.1). The ONE place R1,
   * R2, the producer, decidedBy, AIP-21 and the probes ask.
   */
  public enum CertificateForm {
    /** Not an anchor height, or the anchor is not active here: no certificate is judged. */
    NONE,
    /** The legacy Falcon list RLP[[index, signature], ...] under "AERE-PQ-ANCHOR-1". */
    V1,
    /** The scheme-tagged certificate RLP[2, [[scheme, index, signature], ...]], no round. */
    V2,
    /** RLP[3, r, [[scheme, index, signature], ...]]: every seal over M_r of the SAME round r. */
    V3
  }

  /**
   * Which certificate a header at this height carries: {@code NONE} off the anchor grid or where the
   * anchor is not active; {@code V3} at or above H_r; {@code V2} at or above the v2 height; {@code V1}
   * otherwise.
   *
   * @param blockNumber the anchor height a
   * @return the form; never null
   */
  public CertificateForm certificateFormAt(final long blockNumber) {
    if (!anchorAppliesAt(blockNumber)) {
      return CertificateForm.NONE;
    }
    if (commitRoundBlock != NEVER && blockNumber >= commitRoundBlock) {
      return CertificateForm.V3;
    }
    if (anchorV2Block != NEVER && blockNumber >= anchorV2Block) {
      return CertificateForm.V2;
    }
    return CertificateForm.V1;
  }

  /**
   * H_r, or {@link #NEVER}.
   *
   * @return the height from which the commit seal binds its round (1(b))
   */
  public long commitRoundBlock() {
    return commitRoundBlock;
  }

  /**
   * AERE-PQC-ROUND-03 (1(b), section 2.3): the refusal when H_r is set on an armed anchor and the
   * configured {@code aere.pq.chainId} differs from the genesis chain id. Inert when H_r is unset or the
   * anchor is not armed, so a node without H_r behaves as before (L1).
   *
   * @param genesisChainId the chain id of the genesis this node runs
   * @return the refusal text, or empty
   */
  public Optional<String> roundChainIdRefusal(final long genesisChainId) {
    if (commitRoundBlock == NEVER || !everActive()) {
      return Optional.empty();
    }
    if (chainId == genesisChainId) {
      return Optional.empty();
    }
    return Optional.of(
        REFUSAL_ROUND_03
            + ": aere.pq.commitRoundBlock="
            + commitRoundBlock
            + " is set, and aere.pq.chainId="
            + chainId
            + " differs from the genesis chain id "
            + genesisChainId
            + ": from H_r - 1 every commit seal binds the chain id, so this node would sign seals no honest"
            + " neighbour accepts. Set aere.pq.chainId to the genesis chain id.");
  }

  /**
   * Whether the post-quantum commit seal of block n is ROUND-BOUND (COMMIT-2): the anchor form is in
   * force for n ({@code n + 1 >= anchorBlock}, the convention of {@code
   * PqAnchorProducer.sealMessageIsAnchorForm}) and {@code n + 1 >= H_r}. Because ROUND-01 keeps H_r
   * above the anchor height, the second condition implies the first; both are written so the
   * predicate reads the same as section 2.1 of the project. Decision H3: the parent of the first v3
   * anchor (n = H_r - 1) already carries round-bound seals.
   *
   * @param blockNumber the number n of the block being sealed
   * @return true when the commit seal of n signs M_r
   */
  public boolean roundBoundAt(final long blockNumber) {
    return everActive()
        && blockNumber + 1 >= anchorBlock
        && commitRoundBlock != NEVER
        && blockNumber + 1 >= commitRoundBlock;
  }

  /**
   * Copy with a v2 activation height.
   *
   * @param v2Block the height, or {@link #NEVER}
   * @return a configuration identical to this one except for the v2 height
   */
  public PqAnchorConfig withAnchorV2Block(final long v2Block) {
    return new PqAnchorConfig(
        chainId, anchorBlock, minSealsSchedule, minSealsCeiling, disabled, maxSealsCarried,
        anchorInterval, v2Block, anchorIntervalSchedule, commitRoundBlock);
  }

  /**
   * Copy with H_r (1(b)). Refused with {@link #REFUSAL_ROUND_01} unless H_r is an anchor height above
   * the v2 height on an armed anchor.
   *
   * @param hr the height, or {@link #NEVER}
   * @return a configuration identical to this one except for H_r
   */
  public PqAnchorConfig withCommitRoundBlock(final long hr) {
    return new PqAnchorConfig(
        chainId, anchorBlock, minSealsSchedule, minSealsCeiling, disabled, maxSealsCarried,
        anchorInterval, anchorV2Block, anchorIntervalSchedule, hr);
  }

  /**
   * Return a copy carrying an anchor interval.
   *
   * <p>THE SECURITY PROPERTY, stated so it can be argued with: block hashes chain, so an anchor at
   * height A protects everything below A, because rewriting anything under A changes A's parent hash
   * and forces A to be reproduced, which needs a Falcon quorum. What an adversary holding every
   * classical validator key can still rewrite is the TAIL since the last anchor. Therefore
   * {@code fork depth <= interval}. At ~523 ms a block, an interval of 100 is about 52 seconds of
   * rewritable tail, against about half a second at interval 1, and it costs a hundredth of the disk.
   *
   * @param interval the interval, or empty for every block
   * @return a copy of this configuration carrying the interval
   */
  public PqAnchorConfig withAnchorInterval(final OptionalInt interval) {
    return new PqAnchorConfig(
        chainId, anchorBlock, minSealsSchedule, minSealsCeiling, disabled, maxSealsCarried, interval,
        anchorV2Block, anchorIntervalSchedule, commitRoundBlock);
  }

  /**
   * Whether the anchor is configured at all, INDEPENDENTLY of whether it has been emergency
   * disarmed.
   *
   * <p>{@link #everActive()} answers "will the rules ever fire", which is false both when nothing is
   * configured and when a configured anchor has been disarmed. Telling those two states apart is the
   * whole point of the per-block disarm announcement: a node that never had an anchor has nothing to
   * shout about, and a node running disarmed over a configured anchor has to shout at every block.
   *
   * @return true iff an activation height is configured
   */
  public boolean anchorConfigured() {
    return anchorBlock != NEVER;
  }

  /**
   * The activation height H.
   *
   * @return H, or {@link #NEVER}
   */
  public long anchorBlock() {
    return anchorBlock;
  }

  /**
   * The height at which the legacy log-only {@code FalconSealValidationRule} retires. It is the same
   * height the new rules take over at, so exactly one of the two regimes is in force at any height.
   *
   * @return H, or {@link #NEVER} when the anchor never activates and the legacy rule never retires
   */
  public long legacyFalconRuleRetirementBlock() {
    return everActive() ? anchorBlock : NEVER;
  }

  /**
   * The chain id used in the D and M pre-images.
   *
   * @return the chain id
   */
  public long chainId() {
    return chainId;
  }

  /**
   * The staged threshold schedule.
   *
   * @return an unmodifiable view keyed on activation height
   */
  public NavigableMap<Long, Integer> minSealsSchedule() {
    return minSealsSchedule;
  }

  /**
   * Whether the emergency disable override is in force.
   *
   * @return true iff the anchor rules are switched off on this node
   */
  public boolean disabled() {
    return disabled;
  }

  @Override
  public String toString() {
    return "PqAnchorConfig{chainId="
        + chainId
        + ", anchorBlock="
        + (anchorBlock == NEVER ? "NEVER" : anchorBlock)
        + ", minSeals="
        + minSealsSchedule
        + ", ceiling="
        + (minSealsCeiling.isPresent() ? minSealsCeiling.getAsInt() : "none")
        + ", disabled="
        + disabled
        // 1(b): written only when set, so the line of a node without H_r is the line of today (L1)
        + (commitRoundBlock == NEVER ? "" : ", commitRoundBlock=" + commitRoundBlock)
        + '}';
  }
}
