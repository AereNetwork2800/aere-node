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
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import static org.hyperledger.besu.consensus.common.bft.BftHelpers.calculateRequiredValidatorQuorum;

import org.hyperledger.besu.consensus.common.bft.BftBlockHashing;
import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.chain.BlockAddedEvent;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.AttachedBlockHeaderValidationRule;
import org.hyperledger.besu.ethereum.worldstate.WorldStateArchive;
import org.hyperledger.besu.evm.account.Account;
import org.hyperledger.besu.evm.worldstate.WorldState;

import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.units.bigints.UInt256;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Verifies the PARALLEL Falcon-512 post-quantum QUORUM CERTIFICATE embedded in a QBFT block header.
 *
 * <p><b>RETIRED ON CHAIN 2800, AND EVERYTHING BELOW DESCRIBES A RULE THAT NO LONGER APPLIES THERE
 * (finding D-235, corrected 2026-08-19).</b> This rule stands down at
 * {@code PqAnchorConfig.legacyFalconRuleRetirementBlock()}, which is the anchor block itself
 * ({@code everActive() ? anchorBlock : NEVER}). On chain 2800 the anchor block is 13,014,000 and
 * {@code aere.falcon.forkBlock} is 14,050,000 - the arming height is ABOVE the retirement height,
 * so this rule has never once been in force there, and arming that property changes nothing. What
 * actually carries the post-quantum verdict on 2800 is the pair of V2 anchor rules: at every 32nd
 * height, a certificate of at least K valid Falcon-512 seals under the block hash.
 *
 * <p>The text below is kept because the rule is real code and can be armed on a chain that never
 * reached an anchor block; it is not kept as a description of 2800. Until 2026-08-19 the site, the
 * whitepaper and seven press releases said a per-block 2f+1 Falcon quorum had been blocking since
 * 14,050,000. That claim was withdrawn in public the same day, and the withdrawal is the reason
 * this paragraph exists: an auditor reading the code must not find here the claim we retracted.
 *
 * <p>A Falcon quorum certificate is the set of Falcon-512 seals gossiped by validators on their QBFT
 * commit messages (each a signature over the same commit hash the ECDSA committed seal signs),
 * aggregated by the block assembler into the header's parallel Falcon-seal list.
 *
 * <p><b>AERE audit fix (AUD-CONSENSUS-1 / AUD-CONSENSUS-2, 2026-07-18).</b> Both the Falcon quorum
 * threshold AND the counted-seal set are now bound to ONE well-defined set:
 *
 * <pre>
 *   eligibleSigners = currentValidators (getValidatorsAfterBlock(parent))
 *                     INTERSECT registeredValidatorAddresses (address-bound registry)
 *   quorum          = ceil(2 * |eligibleSigners| / 3)
 *   valid           = # distinct eligible validator addresses whose Falcon seal verifies
 *   accept (blocking) iff eligibleSigners is well-formed AND valid >= quorum
 * </pre>
 *
 * <p>This closes the previous decoupling, where the quorum tracked the DYNAMIC validator-set size N
 * (so a routine add-validator vote raised the quorum above the FIXED registry key count and halted
 * the chain), while seals were counted by REGISTRY membership (so a removed validator's key kept
 * counting). Binding both sides to {@code currentValidators INTERSECT registry} makes a
 * validator-set change LIVE-SAFE (an added-but-unkeyed validator neither raises the Falcon quorum
 * nor contributes to it, so the chain does not halt) and REMOVAL-SAFE (an ex-validator's key is not
 * in the current validator set, so it is excluded from both eligibility and the count).
 *
 * <p><b>ECDSA stays decisive.</b> This rule runs AFTER {@code BftCommitSealsValidationRule}, which
 * independently requires an ECDSA committed-seal quorum of {@code ceil(2N/3)} over the FULL current
 * validator set N. A block is valid iff BOTH quorums pass, so the hybrid chain is a strict subset of
 * the ECDSA-only chain and can never be weaker than ECDSA-only. The Falcon eligible-quorum over a
 * subset of validators is the decisive post-quantum seal in the regime where ECDSA is forgeable; the
 * arming invariant below keeps that subset equal to the full validator set at arm time.
 *
 * <p>Behaviour is fork-gated by {@code aere.falcon.forkBlock} / {@code AERE_FALCON_FORKBLOCK}:
 *
 * <ul>
 *   <li>Before the fork block (or when unconfigured, i.e. fork = Long.MAX_VALUE): the rule is
 *       LOG-ONLY and always returns {@code true}. The decisive seal remains the ECDSA committed-seal
 *       quorum, so a Falcon fault can never halt or split the chain. This preserves the additive,
 *       non-blocking baseline exactly.
 *   <li>At and after the fork block: the rule is BLOCKING. A block is REJECTED unless it carries a
 *       Falcon quorum certificate of at least {@code ceil(2 * |eligibleSigners| / 3)} distinct valid
 *       eligible-signer Falcon seals over the correct commit hash. A registry that is not
 *       address-bound, or an empty eligible set, is a fail-closed REJECT (surfaced at the fork
 *       boundary, i.e. arm time), NEVER an implicit accept.
 * </ul>
 *
 * <p>ARMING INVARIANT (AUD-CONSENSUS-1): blocking should be armed only when the registry COVERS the
 * validator set (every current validator has a Falcon key), so that {@code eligibleSigners ==
 * currentValidators} and the Falcon quorum equals the ECDSA quorum with full fault margin. When
 * coverage is incomplete the rule stays LIVE on the intersection (it does not halt) but logs a LOUD
 * warning that the margin is reduced and a registry re-anchor is required. This is the "either the
 * intersection keeps it live, or it fail-closes at arm time, never as a silent halt" contract.
 *
 * <p>STAGE-2 LATE-ANCHOR activation: when the node is configured with a late-anchor manifest
 * ({@code aere.falcon.manifest} + {@code aere.falcon.anchor.address}) on a chain that launched
 * WITHOUT a genesis manifest, this rule additionally polls the parent block's world state for the
 * anchor contract. Once the contract exists and its storage slot 0 carries a hash equal to
 * keccak256 of the local manifest, the registry activates ({@link
 * FalconSealSupport#activateLateAnchor}); any mismatch is terminal and fail-closed. This is the
 * no-re-genesis activation path for an already-live chain.
 */
public class FalconSealValidationRule implements AttachedBlockHeaderValidationRule {

  private static final Logger LOG = LoggerFactory.getLogger(FalconSealValidationRule.class);

  /**
   * AERE 2026-08-07: how often the LOG-ONLY summary repeats when NOTHING has changed.
   *
   * <p>WHY THIS EXISTS, measured on a live node. The summary was written at INFO on EVERY imported
   * block. On chain 2800 at ~523 ms per block that is <b>2295 lines in twenty minutes, about 165.000
   * a day per node</b>, and every one of them said the same thing: {@code 0 of 0 seals,
   * |eligible|=0, no-eligible-signers}. A line that cannot change carries no information, and seven
   * validators had just come out of a disk emergency.
   *
   * <p>WHAT IS KEPT. Every CHANGE of outcome still logs at INFO immediately, so an operator sees the
   * transition into and out of quorum on the block it happens. Unchanged state logs once per
   * heartbeat, so the line never disappears entirely from a quiet log. Everything else drops to
   * DEBUG, where it is still available on demand.
   *
   * <p>10.000 blocks is about 87 minutes at 523 ms.
   */
  static final long LOG_HEARTBEAT_BLOCKS = 10_000L;

  /**
   * Last outcome logged at INFO, and the height it was logged at. Written from several import
   * threads, so both are volatile and are only ever used to decide a LOG LEVEL. Nothing here can
   * change what this rule returns: the throttle is applied strictly after the verdict is computed.
   */
  private volatile String lastLoggedOutcome = null;

  private volatile long lastLoggedBlock = Long.MIN_VALUE;

  private final QbftExtraDataCodec extraDataCodec = new QbftExtraDataCodec();

  /**
   * AERE ANCORA-V2 (2026-08-01): the height at and after which this rule RETIRES.
   *
   * <p>The V2 anchor scheme replaces this rule; it does not promote it. The reasons are measured and
   * are properties of this file: {@code includeInLightValidation()} returns FALSE, so it never runs
   * on a node that is fast-syncing headers; it returns {@code true} on every path including the
   * exception path, so it has never been able to reject anything below the fork height; and its
   * late-anchor lookup reads historical world state over a window of roughly 510 blocks, which does
   * not exist on a syncing node. Retiring it at exactly the height the two anchor rules take over
   * means exactly one regime is in force at any height, with no overlap and no gap.
   *
   * <p>{@link Long#MAX_VALUE} means "never retire", which is what the no-argument constructor gives,
   * so every existing call site and test keeps today's behaviour unchanged.
   */
  private final long retirementBlock;

  /** Default constructor: the rule never retires, i.e. exactly today's behaviour. */
  public FalconSealValidationRule() {
    this(Long.MAX_VALUE);
  }

  /**
   * Decides whether the LOG-ONLY summary goes out at INFO, and records it if so.
   *
   * <p>Extracted so the throttle can be PROVEN without a log appender: a test that counts real log
   * lines proves the plumbing, but a test on this method proves the rule, and the rule is what can
   * be wrong. The end-to-end count is measured separately, on a live node.
   *
   * <p>Two reasons to log at INFO, and no others:
   *
   * <ul>
   *   <li>the outcome CHANGED since the last INFO, so an operator sees every transition on the block
   *       it happens
   *   <li>{@link #LOG_HEARTBEAT_BLOCKS} have passed, so the line never vanishes from a quiet log
   * </ul>
   *
   * <p>This can only pick a log level. It is called strictly after the verdict is computed and its
   * result is never read by anything that decides validity.
   *
   * @param rezumat a stable key for the outcome; equal keys mean nothing an operator cares about has
   *     changed
   * @param blockNumber the height being validated
   * @return true to log at INFO, false to drop to DEBUG
   */
  boolean shouldLogAtInfo(final String rezumat, final long blockNumber) {
    final boolean hasChanged = !rezumat.equals(lastLoggedOutcome);
    // Long.MIN_VALUE as "never logged" cannot be subtracted from without overflowing, and an
    // overflow here would silently invert the comparison: the first block would take the DEBUG
    // branch and the very first line, the one that tells an operator the rule is alive at all,
    // would never appear.
    final boolean bataieDeInima =
        lastLoggedBlock == Long.MIN_VALUE || blockNumber - lastLoggedBlock >= LOG_HEARTBEAT_BLOCKS;
    if (hasChanged || bataieDeInima) {
      lastLoggedOutcome = rezumat;
      lastLoggedBlock = blockNumber;
      return true;
    }
    return false;
  }

  /**
   * Constructor with an explicit retirement height.
   *
   * @param retirementBlock the height at and after which this rule stands down in favour of the V2
   *     anchor rules; {@link Long#MAX_VALUE} to never retire
   */
  public FalconSealValidationRule(final long retirementBlock) {
    this.retirementBlock = retirementBlock;
  }

  @Override
  public boolean validate(
      final BlockHeader header, final BlockHeader parent, final ProtocolContext protocolContext) {
    // AERE ANCORA-V2: RETIREMENT GATE FIRST, before any singleton touch, any world-state lookup and
    // any decode. From H this rule contributes nothing, and the two anchor rules carry the whole
    // post-quantum verdict. Below H this branch is not taken and behaviour is bit-for-bit as before.
    if (header.getNumber() >= retirementBlock) {
      return true;
    }

    final FalconSealSupport pqc = FalconSealSupport.instance();

    // STAGE-2: opportunistic late-anchor activation from the parent block's world state. Never
    // throws; pre-activation this is a cheap account lookup per imported block until the anchor
    // contract appears on-chain.
    if (pqc.lateAnchorPending()) {
      tryActivateLateAnchor(pqc, parent, protocolContext);
    }

    // AERE FIX-OPRIRE-CONSENS (c): a TERMINALLY FAILED late anchor (an on-chain anchor was observed
    // and did NOT match the local manifest) is a tamper signal, not a "not yet" signal. The old code
    // could not tell the two apart: both left genesisAnchored()==false and lateAnchored()==false, so
    // BLOCKING was simply never armed and the whole PQC layer degraded to LOG-ONLY - it failed OPEN
    // on exactly the input an attacker controls. FAILED now fails CLOSED at and after the fork
    // block, while PENDING keeps the deliberate log-only behaviour that lets a legitimate anchor
    // transaction still land (see AUD-CONSENSUS-4 below).
    final long forkBlock = pqc.forkBlock();
    if (header.getNumber() >= forkBlock && pqc.lateAnchorFailed()) {
      LOG.error(
          "AERE PQC (BLOCKING, FAIL-CLOSED): block {} REJECTED - the late-anchor manifest is "
              + "TERMINALLY FAILED. keccak256(local manifest) did not match the hash in the "
              + "on-chain anchor contract {} slot 0, so the Falcon registry is permanently empty. "
              + "This is a tampered or mismatched anchor, NOT an anchor that has yet to land, and "
              + "it must not silently degrade PQC enforcement to log-only. Re-anchor with the "
              + "correct manifest, or restart the node with the manifest that matches the chain.",
          header.getNumber(),
          pqc.anchorAddress());
      return false;
    }
    // AUD-CONSENSUS-4: entering BLOCKING mode requires BOTH the fork height AND an ACTIVE anchored
    // registry (genesis-anchored, or a late anchor already activated by tryActivateLateAnchor
    // above). If forkBlock is armed at or before the late-anchor observation height, the registry is
    // not yet active when the fork block is validated; blocking there rejects every block (empty
    // registry => no eligible seal) and permanently HALTS the chain before the anchor-deploy
    // transaction can settle. Staying LOG-ONLY until the registry is anchored lets the chain reach
    // the anchor-deploy height, activate just-in-time at validate(D+1), and only THEN enforce the
    // Falcon quorum. This never loses PQC enforcement: with no active registry there are no keys to
    // verify against, so blocking would provide zero safety, only a halt.
    final boolean forkReached = header.getNumber() >= forkBlock;
    final boolean registryActive = pqc.genesisAnchored() || pqc.lateAnchored();
    final boolean blocking = forkReached && registryActive;
    // AERE D-079: leave a MARK, not only a line. The log-only answer below is the right answer for a
    // header rule, and it is also how this condition used to vanish: the node was configured to
    // enforce a post-quantum quorum, enforced nothing, and said so once per block into a file. The
    // counter is readable from a test and from a JMX/diagnostic path; the WARN is emitted only on
    // the first occurrence, because one line per block at a sub-second block period is itself a
    // hazard on this fleet.
    if (forkReached
        && !registryActive
        && pqc.noteBlockingArmedWithoutActiveRegistry(header.getNumber())) {
      LOG.warn(
          "AERE PQC: block {} is at/after the Falcon fork block ({}) but the anchored registry is "
              + "NOT yet active (genesisAnchored={}, lateAnchored={}, lateAnchorPending={}). Staying "
              + "LOG-ONLY so the chain can reach the anchor height and activate; the Falcon quorum "
              + "becomes BLOCKING only once the registry is anchored. If this persists, the "
              + "late-anchor contract has not settled - deploy/observe it before relying on PQC "
              + "enforcement.",
          header.getNumber(),
          forkBlock,
          pqc.genesisAnchored(),
          pqc.lateAnchored(),
          pqc.lateAnchorPending());
    }

    try {
      final BftExtraData extraData = extraDataCodec.decodeRaw(header.getExtraData());
      final Collection<FalconSeal> falconSeals = extraData.getFalconSeals();

      final BftContext bftContext = protocolContext.getConsensusContext(BftContext.class);
      final Collection<Address> validators =
          bftContext.getValidatorProvider().getValidatorsAfterBlock(parent);

      // AERE FIX-OPRIRE-CONSENS (b): feed the authoritative validator set to the seal-ATTACHMENT
      // gate. This is the only place in the QBFT stack that already holds a validator set bound to a
      // height, and it runs on every imported block, i.e. always before the next round's commit.
      // The gate refuses to attach until the anchored registry covers ALL of these addresses.
      pqc.observeValidators(header.getNumber(), validators);

      // AERE audit fix (AUD-CONSENSUS-1 / -2): the eligible-signer set is the intersection of the
      // CURRENT validator set with the address-bound signer registry. BOTH the quorum and the
      // counted-seal set are derived from this ONE set, so neither can drift from the other.
      final Set<Address> registered = pqc.registeredValidatorAddresses();
      final Set<Address> eligible = new LinkedHashSet<>();
      for (final Address v : validators) {
        if (registered.contains(v)) {
          eligible.add(v);
        }
      }
      final int quorum = calculateRequiredValidatorQuorum(eligible.size());

      final Hash commitHash =
          new BftBlockHashing(extraDataCodec).calculateDataHashForCommittedSeal(header);

      // Count DISTINCT ELIGIBLE validator addresses whose Falcon seal verifies over the commit hash.
      // A seal counts only if its registry-bound address is an eligible signer (i.e. a current
      // validator with a registered key); seals from registered-but-removed validators, or from
      // unregistered indices, are excluded.
      // D2 (2026-08-06): resolve the key set AT THE HEIGHT OF THE HEADER CARRYING THE SEAL, not at
      // this node's head. These seals are over THIS header's committed-seal hash, so the height is
      // this header's own - unlike R2, whose certificate commits to the PARENT. The adversarial
      // review measured this rule asking a height-less registry; below the arming height the
      // resolver still answers from the head registry, so the 11.8 million blocks already on chain
      // 2800 are checked exactly as before, but the rule can no longer be the reason a rotation
      // makes history unverifiable.
      final Set<Address> counted = new HashSet<>();
      for (final FalconSeal seal : falconSeals) {
        // D2 (b-v2): the HISTORY door. R1's seals are over THIS header's committed-seal hash,
        // so the height is the header's own; the header still came from outside.
        final Address signer =
            pqc.addressForIndexAtHistoric(header.getNumber(), seal.getValidatorIndex());
        if (signer == null || !eligible.contains(signer) || counted.contains(signer)) {
          continue;
        }
        if (pqc.verifyAtHistoric(
            header.getNumber(),
            seal.getValidatorIndex(),
            commitHash.getBytes(),
            seal.getSignature())) {
          counted.add(signer);
        } else if (blocking) {
          LOG.warn(
              "AERE PQC (BLOCKING): block {} carried a Falcon seal from validator index {} "
                  + "(address {}) that did NOT verify. It does not count toward the quorum.",
              header.getNumber(),
              seal.getValidatorIndex(),
              signer);
        }
      }
      final int valid = counted.size();

      if (blocking) {
        // Fail-closed (arm-time surfaced): a registry that is not address-bound, or a validator set
        // that shares no keyed signer with the registry, cannot carry a genuine eligible Falcon
        // quorum. Reject rather than let ceil(2*0/3)=0 be trivially met (that would be fail-OPEN).
        if (!pqc.addressBound() || eligible.isEmpty()) {
          LOG.error(
              "AERE PQC (BLOCKING): block {} REJECTED (fail-closed): no eligible Falcon signer set "
                  + "(addressBound={}, |eligible|={}, N={}, registrySize={}). Blocking requires an "
                  + "ADDRESS-BOUND registry that covers current validators; re-anchor before arming.",
              header.getNumber(),
              pqc.addressBound(),
              eligible.size(),
              validators.size(),
              pqc.registrySize());
          return false;
        }

        // ARMING INVARIANT (loud, non-halting): if the registry does not cover the full validator
        // set, the chain stays LIVE on the intersection but the two-fault margin is reduced. This is
        // the signal that a validator was added without re-anchoring; it is never a silent halt.
        if (!pqc.registryCoversValidators(validators)) {
          LOG.warn(
              "AERE PQC (BLOCKING): block {} - registry does NOT cover the validator set "
                  + "(|eligible|={} < N={}). Running on the eligible intersection (LIVE, quorum={}), "
                  + "but two-fault liveness margin is reduced. A validator was added without an "
                  + "atomic registry re-anchor: RE-ANCHOR the Falcon manifest for the full validator "
                  + "set (see PQ-CONSENSUS-LIVE-READINESS validator-expansion procedure).",
              header.getNumber(),
              eligible.size(),
              validators.size(),
              quorum);
        }

        if (valid >= quorum) {
          LOG.info(
              "AERE PQC (BLOCKING): block {} Falcon quorum certificate OK: {} distinct valid "
                  + "eligible seal(s) >= quorum {} of |eligible|={} (N={}). Post-quantum seal is "
                  + "consensus-enforced alongside ECDSA.",
              header.getNumber(),
              valid,
              quorum,
              eligible.size(),
              validators.size());
          return true;
        }
        LOG.warn(
            "AERE PQC (BLOCKING): block {} REJECTED: only {} distinct valid eligible Falcon seal(s) "
                + "< quorum {} of |eligible|={} (N={}). A post-fork block MUST carry a Falcon quorum "
                + "certificate over the eligible-signer set.",
            header.getNumber(),
            valid,
            quorum,
            eligible.size(),
            validators.size());
        return false;
      }

      // Pre-fork: log-only, never blocks.
      final String state =
          eligible.isEmpty()
              ? "no-eligible-signers"
              : (valid >= quorum ? "PQC-QUORUM-MET" : "PQC-quorum-not-yet");
      // The verdict is already decided above. Everything below only picks a LOG LEVEL.
      final String rezumat =
          state + "|" + valid + "|" + falconSeals.size() + "|" + eligible.size() + "|" + validators.size();
      final boolean laInfo = shouldLogAtInfo(rezumat, header.getNumber());
      final String message =
          "AERE PQC (LOG-ONLY): block {} -> {} of {} Falcon seal(s) verified over |eligible|={} "
              + "(N={}); 2/3 eligible quorum would be {} [{}]. This check never blocks pre-fork; "
              + "ECDSA committed seals remain decisive.";
      if (laInfo) {
        lastLoggedOutcome = rezumat;
        lastLoggedBlock = header.getNumber();
        LOG.info(
            message,
            header.getNumber(),
            valid,
            falconSeals.size(),
            eligible.size(),
            validators.size(),
            quorum,
            state);
      } else {
        LOG.debug(
            message,
            header.getNumber(),
            valid,
            falconSeals.size(),
            eligible.size(),
            validators.size(),
            quorum,
            state);
      }
      return true;
    } catch (final Exception e) {
      if (blocking) {
        LOG.warn(
            "AERE PQC (BLOCKING): block {} REJECTED due to a Falcon quorum check error: {}",
            header.getNumber(),
            e.toString());
        return false;
      }
      // Pre-fork: NEVER block on a Falcon fault. Log and accept; ECDSA remains decisive.
      LOG.debug("AERE PQC (LOG-ONLY): skipped Falcon check for a block: {}", e.toString());
      return true;
    }
  }

  /**
   * STAGE-2: look up the anchor contract in the parent block's world state; if its storage slot 0
   * is non-zero, attempt registry activation against that hash. Defensive: never throws, never
   * blocks; until the contract exists this is a single account lookup per imported block.
   */
  private void tryActivateLateAnchor(
      final FalconSealSupport pqc, final BlockHeader parent, final ProtocolContext protocolContext) {
    try {
      // AERE-D619 (2026-11-10): the read goes through readLateAnchorSlot0, which CLOSES the world
      // state it opens; see there. Same contract, same slot 0, same activateLateAnchor call.
      final Optional<String> slot0Hex =
          readLateAnchorSlot0(
              protocolContext.getWorldStateArchive(), parent, pqc.anchorAddress());
      if (slot0Hex.isEmpty()) {
        return;
      }
      pqc.activateLateAnchor(slot0Hex.get());
    } catch (final Exception e) {
      LOG.debug(
          "AERE PQC: late-anchor lookup skipped at parent {}: {}",
          parent.getNumber(),
          e.toString());
    }
  }

  /**
   * AERE-D619 (2026-11-10): read slot 0 of the late-anchor contract out of the world state of
   * {@code header}, and CLOSE that world state before returning.
   *
   * <p>Measured on the D-030 reader (a -2i node importing chain 2800 from genesis, 2026-11-10): on
   * Bonsai, {@link WorldStateArchive#get} returns a NEW world state over a layer storage that
   * subscribes to the cached snapshot of that block. The three late-anchor reads (this rule, and the
   * startup read and the AERE-D358 per-block retry in QbftBesuControllerBuilder) never closed it,
   * so every cached snapshot of every block imported while the registry was PENDING stayed
   * subscribed: when the cache scrubbed it, its close was deferred for ever, and it kept its RocksDB
   * snapshot and ReadOptions alive. The heap histogram at 110,000 blocks held 112,210
   * BonsaiWorldStateLayerStorage and 111,629 BonsaiSnapshotWorldStateKeyValueStorage; the heap
   * filled (954 MB at ~730,000 blocks, 2,500 MB at ~2,300,000) and the import stopped without an
   * ERROR. A node from genesis stays PENDING up to its anchor (13,889,290 on 2800).
   *
   * <p>Closing is the upstream pattern (PathBasedWorldStateProvider.getAccountProof): it closes the
   * layer, which unsubscribes from the cached snapshot, which then closes when the cache scrubs it.
   * Closing the HEAD world state (what {@code get} returns for the head when it is not cached) is a
   * no-op, so the head is never closed under the importer. Nothing else changes: same account, same
   * slot 0, empty for no world state / no contract / a zero slot, exceptions propagate to the
   * caller's existing catch exactly as before.
   *
   * @param archive the world state archive
   * @param header the block whose world state is read
   * @param anchorAddress the 0x-hex late-anchor contract address
   * @return slot 0 as unprefixed hex, or empty
   * @throws Exception as the read itself (callers already catch Exception)
   */
  public static Optional<String> readLateAnchorSlot0(
      final WorldStateArchive archive, final BlockHeader header, final String anchorAddress)
      throws Exception {
    final Optional<WorldState> maybeWorldState =
        archive.get(header.getStateRoot(), header.getHash());
    if (maybeWorldState.isEmpty()) {
      return Optional.empty();
    }
    try (WorldState worldState = maybeWorldState.get()) {
      final Account account = worldState.get(Address.fromHexString(anchorAddress));
      if (account == null) {
        return Optional.empty();
      }
      final UInt256 slot0 = account.getStorageValue(UInt256.ZERO);
      if (slot0 == null || slot0.isZero()) {
        return Optional.empty();
      }
      return Optional.of(slot0.toBytes().toUnprefixedHexString());
    }
  }

  /**
   * AERE-D619 (2026-11-10): the late-anchor activation at STARTUP, moved here VERBATIM out of
   * QbftBesuControllerBuilder (which calls it with its own logger, so the log lines are the same
   * lines on the same logger) so that a proof can RUN it: before, it lived in the controller's
   * build method and no test executed it. Same read (readLateAnchorSlot0 of the chain head), same
   * activation, same INFO line, same WARN on an exception.
   *
   * @param blockchain the chain whose head state is read
   * @param protocolContext the protocol context holding the world state archive
   * @param log the caller's logger
   */
  public static void lateAnchorActivateAtStartup(
      final Blockchain blockchain, final ProtocolContext protocolContext, final Logger log) {
    try {
      final BlockHeader aereCap = blockchain.getChainHeadHeader();
      readLateAnchorSlot0(
              protocolContext.getWorldStateArchive(),
              aereCap,
              FalconSealSupport.instance().anchorAddress())
          .ifPresent(
              slot0Hex -> {
                final boolean armat = FalconSealSupport.instance().activateLateAnchor(slot0Hex);
                log.info(
                    "AERE PQC: anchor activation at STARTUP from the chain head state {}: {}. "
                        + "Without it, a simultaneous fleet restart with K>0 deadlocks the chain "
                        + "for good (measured on a seven-node test network, 2026-08-05).",
                    aereCap.getNumber(),
                    armat ? "SUCCEEDED" : "failed, the import path remains the second chance");
              });
    } catch (final Exception e) {
      log.warn(
          "AERE PQC: the anchor activation at startup could not be done ({}); the import path "
              + "remains the second chance, but after a fleet restart with K>0 that path never "
              + "opens again.",
          e.toString());
    }
  }

  /**
   * AERE-D619 (2026-11-10): the body of the AERE-D358 per-block retry observer, moved here VERBATIM
   * out of the lambda QbftBesuControllerBuilder registers with observeBlockAdded (the lambda now
   * only calls this, with its own counter and logger), so that a proof can RUN it on imported
   * blocks: before, no test executed it, and it is the path a node from genesis takes on EVERY
   * block while the registry is PENDING. Same pending check, same read (readLateAnchorSlot0 of the
   * added block), same counter, same activation, same INFO and DEBUG lines.
   *
   * @param event the block-added event
   * @param protocolContext the protocol context holding the world state archive
   * @param retries the retry counter of the observer
   * @param log the caller's logger
   */
  public static void lateAnchorRetryOnBlockAdded(
      final BlockAddedEvent event,
      final ProtocolContext protocolContext,
      final AtomicLong retries,
      final Logger log) {
    final FalconSealSupport pqc = FalconSealSupport.instance();
    if (!pqc.lateAnchorPending()) {
      return;
    }
    try {
      final BlockHeader h = event.getBlock().getHeader();
      readLateAnchorSlot0(protocolContext.getWorldStateArchive(), h, pqc.anchorAddress())
          .ifPresent(
              slot0Hex -> {
                final long n = retries.incrementAndGet();
                final boolean armat = pqc.activateLateAnchor(slot0Hex);
                if (armat || n == 1 || n % 100 == 0) {
                  log.info(
                      "AERE-D358: late-anchor activation retried at block {} (attempt {}): {}",
                      h.getNumber(),
                      n,
                      armat
                          ? "SUCCEEDED"
                          : "still pending (contract present, hash mismatch or refused)");
                }
              });
    } catch (final Exception e) {
      log.debug("AERE-D358: retry could not read the head state ({})", e.toString());
    }
  }

  @Override
  public boolean includeInLightValidation() {
    return false;
  }

  @Override
  public String toString() {
    return "FalconSealValidation(fork-gated blocking, eligible-signer intersection, late-anchor "
        + "capable, retiresAt="
        + (retirementBlock == Long.MAX_VALUE ? "NEVER" : retirementBlock)
        + ")";
  }
}
