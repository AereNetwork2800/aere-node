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

import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongPredicate;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.pqc.crypto.falcon.FalconParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPublicKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconSigner;
import org.hyperledger.besu.datatypes.Address;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * BFT-local, PARALLEL Falcon-512 signer + verifier + registry for the Falcon consensus SEAL: a
 * post-quantum signature carried ALONGSIDE the classical seals.
 *
 * <p>NAMING, and this is not pedantry. This line used to read "for the hybrid post-quantum
 * consensus seal". AERE DOES NOT HAVE POST-QUANTUM CONSENSUS and must never be described as having
 * it: proposer selection and finality are classical secp256k1 ECDSA QBFT, and the post-quantum
 * layer is signature, precompile and account level. Our own audit scope dossier
 * ({@code audit-package-pq-consensus/scope/AUDIT-SCOPE-DOSSIER-2026-07-12.md}, section 3) tells
 * reviewers to FLAG that phrase wherever it appears in code comments. It appeared here.
 *
 * <p>This deliberately does NOT ride the shared secp256k1 {@code NodeKey} / {@code SecurityModule}
 * singleton (that interface returns ECDSA R,S and is used chain-wide for transactions and devp2p).
 * The Falcon key here is a second, consensus-only key.
 *
 * <p>AERE audit fix (AUD-CONSENSUS-1 / AUD-CONSENSUS-2, 2026-07-18): the registry now binds each
 * Falcon-512 public key to a validator ADDRESS, not merely to an index. This is what makes the
 * "eligible signer" set {@code currentValidators INTERSECT registry} well defined, so the blocking
 * rule can compute BOTH the Falcon quorum AND the counted-seal set over the SAME set of validator
 * addresses (see {@code FalconSealValidationRule}). Without the address binding the registry is only
 * a bag of indexed keys with no tie to the live validator set, which is exactly the decoupling that
 * let a routine add-validator vote raise the ECDSA-sized quorum above the fixed key count and halt a
 * post-fork chain, and let a removed validator's key keep counting.
 *
 * <p>Configuration (system property takes precedence over environment variable):
 *
 * <ul>
 *   <li>{@code aere.falcon.key} / {@code AERE_FALCON_KEY}: path to this node's Falcon private key
 *       .properties file with keys {@code index, f, g, F, pk} (hex, low-level BouncyCastle Falcon
 *       components). This is a per-node local SECRET and never appears in any registry.
 *   <li>{@code aere.falcon.genesis} / {@code AERE_FALCON_GENESIS}: path to the chain's genesis file
 *       carrying a GENESIS-ANCHORED validator-to-Falcon-pubkey manifest. Tamper-evident and
 *       immutable from genesis. Highest precedence.
 *   <li>{@code aere.falcon.manifest} / {@code AERE_FALCON_MANIFEST} together with {@code
 *       aere.falcon.anchor.address} / {@code AERE_FALCON_ANCHOR_ADDRESS}: the STAGE-2
 *       LATE-ANCHOR (contract-anchored) registry source for chains that launched WITHOUT a genesis
 *       manifest (i.e. an already-live chain). The manifest file carries the full
 *       index-to-{addr,pk} JSON object; the anchor contract's storage slot 0 must hold
 *       {@code keccak256(canonical manifest)}. The registry stays EMPTY (pending) until consensus
 *       code observes the anchor contract in the chain's world state and calls {@link
 *       #activateLateAnchor}; activation is fail-closed on any hash mismatch. This removes the
 *       re-genesis requirement for activating the hybrid PQC certificate on an existing chain.
 *   <li>{@code aere.falcon.registry} / {@code AERE_FALCON_REGISTRY}: (LEGACY, mutable-file
 *       fallback) path to the validator to Falcon-pubkey registry .properties file. Lowest
 *       precedence; retained for backward compatibility and the upstream unit tests. This legacy
 *       source carries pubkeys ONLY (no validator address), so a registry loaded from it is NOT
 *       address-bound and is NOT eligible to arm blocking (see {@link #addressBound()}).
 *   <li>{@code aere.falcon.forkBlock} / {@code AERE_FALCON_FORKBLOCK}: block number at and after
 *       which the Falcon quorum certificate is BLOCKING. Unset means never blocking (log-only).
 * </ul>
 *
 * <p>Every method is defensive: any load, parse, sign or verify failure is swallowed and logged, so
 * a Falcon fault never THROWS on the consensus path.
 *
 * <p>THAT IS NO LONGER THE SAME THING AS "IT CANNOT HALT THE CHAIN", and the sentence that used to
 * claim so has been removed rather than softened. Not throwing only means the failure is returned
 * as a verdict, and two consumers now turn that verdict into a REJECT: {@code
 * FalconSealValidationRule} once {@code aere.falcon.forkBlock} is reached with an active registry,
 * and {@code PqAnchorSealsRule} (V2 R2) at and above {@code pqAnchorBlock}, which refuses a header
 * whenever {@link #addressForIndex} returns null or {@link #verify} returns false. A node whose
 * registry file fails to load therefore rejects every header carrying a certificate, i.e. it halts
 * itself, and two nodes with DIFFERENT registry files disagree about which headers are valid. That
 * is defect A8 and it is why the registry has to be bound to genesis by {@code pqRegistryHash}
 * before any of this is armed. While both of those gates are unset - which is the state of chain
 * 2800 today - the subsystem is log-only and the old sentence holds; it is not a property of this
 * file, it is a property of the configuration.
 */
public final class FalconSealSupport {

  private static final Logger LOG = LoggerFactory.getLogger(FalconSealSupport.class);

  private static volatile FalconSealSupport instance;

  /**
   * System anchor address whose storage slot 0 holds keccak256 of the canonical Falcon manifest.
   * Because genesis {@code alloc} storage is committed into the genesis stateRoot (and hence the
   * genesis block hash), the manifest hash is bound to the chain identity itself: two nodes that
   * agree on the chain necessarily agree on the manifest hash, and it is independently queryable
   * via {@code eth_getStorageAt(0x..0fa1, 0x0)}. 40-hex, lower-case, no 0x prefix.
   */
  private static final String ANCHOR_ADDRESS = "0000000000000000000000000000000000000fa1";

  /** Storage slot (0) at the anchor address holding the manifest hash. 64-hex, no 0x prefix. */
  private static final String ANCHOR_SLOT =
      "0000000000000000000000000000000000000000000000000000000000000000";

  /** How many seals this node emitted on its own PREPAREs. See {@link #preparesSealed()}. */
  private final java.util.concurrent.atomic.AtomicLong preparesSealed =
      new java.util.concurrent.atomic.AtomicLong();

  /** How many seals this node emitted on its own PROPOSALs since startup. */
  private final java.util.concurrent.atomic.AtomicLong proposalsSealed =
      new java.util.concurrent.atomic.AtomicLong();

  /** How many seals this node emitted on its own ROUND-CHANGEs since startup. */
  private final java.util.concurrent.atomic.AtomicLong roundChangesSealed =
      new java.util.concurrent.atomic.AtomicLong();

  private final boolean signingEnabled;
  private final int localIndex;
  private final FalconPrivateKeyParameters localPrivateKey;

  /**
   * AERE AIP-22 stage 3b-ii: this node's NEXT Falcon keys ({@code aere.falcon.keys.next} /
   * {@code AERE_FALCON_KEYS_NEXT}, comma list of key files in the same format as {@code
   * aere.falcon.key}), for the v3 epochs that rotate its key. From H_k the key and the index this node
   * signs with at a height are the ones of the v3 row that carries one of its keys (see {@link
   * #localAt}); the file's "index" property then means nothing, because indices move between epochs.
   */
  private final java.util.List<FalconPrivateKeyParameters> nextPrivateKeys;

  /** The local key and index resolved per v3 epoch (bindHeight), from H_k. */
  private final Map<Long, java.util.Optional<LocalKey>> localByEpoch = new ConcurrentHashMap<>();

  /**
   * A local signing key with the registry index it signs as.
   *
   * @param key the private key
   * @param index the registry index at the height it was resolved for
   */
  private record LocalKey(FalconPrivateKeyParameters key, int index) {}

  private final Map<Integer, FalconPublicKeyParameters> registry;

  /**
   * Validator ADDRESS bound to each registry index (AUD-CONSENSUS-1 fix). Populated in lockstep
   * with {@link #registry} from an address-bound manifest; empty for the legacy pubkey-only source.
   * This is the map that makes {@code currentValidators INTERSECT registry} computable.
   */
  private final Map<Integer, Address> indexToAddress;

  private final boolean genesisAnchored;

  /**
   * AERE A8: the registry file this node ACTUALLY used, and which of the three sources it came from.
   * Recorded so the consensus-binding guard can re-read exactly that file and hash it, rather than
   * hashing something adjacent to it. Null when no registry is configured at all.
   */
  private final String registrySourcePath;

  private final PqRegistryHash.SourceKind registrySourceKind;

  /** Outcome of the A8 registry-binding guard; NOT_CHECKED equivalent is null until it has run. */
  private volatile PqRegistryHash.GateState registryBindingState;

  /**
   * AERE A8 (per-block half): the schedule the startup guard actually enforced, the registry object
   * it hashed, and the chain id it hashed under. Held so that {@link #registryBindingSatisfiedAt}
   * can answer the SAME question on the per-block consensus path without re-reading a file 61
   * million times a year, and without a second, drifting copy of the decision.
   *
   * <p>Null until the guard has run. Null means the per-block rule is INERT, which is the only safe
   * default: a node whose controller never called the guard (a non-QBFT path, or a unit test) must
   * not start rejecting headers because of a binding nobody configured.
   */
  private volatile PqRegistryHash.Schedule registryBindingSchedule;

  private volatile PqRegistryHash.Registry registryBindingLoaded;

  /**
   * D-081: every registry this node holds, bound to the schedule entry each one satisfies.
   *
   * <p>{@link #registryBindingLoaded} above is the registry for the HEAD, and it is what the node
   * signs with. It is kept because every diagnostic message names it. This field is the whole
   * scheduled history, and it is what the per-block binding question and height-resolved
   * verification are answered from. With no history configured the set holds exactly the one
   * registry above, so both answers are bit-for-bit what they were before D-081.
   */
  private volatile PqRegistryHash.RegistrySet registryBindingSet;

  /** D-081: per (schedule entry, index) Falcon public keys, built on demand from the set. */
  private final Map<String, FalconPublicKeyParameters> historicalKeys = new ConcurrentHashMap<>();

  private volatile long registryBindingChainId;

  /** Highest height at which the per-block binding rule has already shouted, to bound the log. */
  private final java.util.concurrent.atomic.AtomicLong registryBindingLastShout =
      new java.util.concurrent.atomic.AtomicLong(-1L);

  /**
   * AERE OPTIUNI-URGENTA (2026-08-02): the operator has EXPLICITLY asked this node to run even
   * though its Falcon registry does not satisfy the binding genesis requires.
   *
   * <p>WHY THIS EXISTS AT ALL. The A8 guard is a CONFIGURATION guard: it refuses to start a node
   * whose registry file is not the one the chain names. That refusal is correct and it is
   * fail-closed, and it also means a single bad registry file pushed to the fleet takes the fleet
   * down and the only documented way back was to rebuild or to hand-edit a service unit at whatever
   * hour it happened. This flag is the way back. It is read ONCE, in the constructor, from {@value
   * #PROPERTY_REGISTRY_MISMATCH_ALLOW} or its environment form, which is where the command-line
   * option {@code --Xaere-pq-registry-mismatch-allow} writes.
   *
   * <p>WHY IT IS NOT A QUIET ONE. A silent bypass is worse than no bypass, because a fleet can run
   * for months on it and nobody finds out until the property it was supposed to guarantee is needed.
   * So: a full-width banner at startup, and one complete ERROR line at EVERY height at which the
   * bypass actually carries weight, for as long as the node runs.
   */
  private final boolean registryMismatchAllow;

  /**
   * True once the bypass has ACTUALLY suppressed a refusal, at startup or on the block path. Distinct
   * from {@link #registryMismatchAllow}, which only says the operator armed it: a node whose registry
   * is fine must not announce that it is running unverified.
   */
  private volatile boolean registryOverrideEngaged;

  /** Highest height at which the unsafe-override announcement has already been made. */
  private final java.util.concurrent.atomic.AtomicLong registryOverrideLastShout =
      new java.util.concurrent.atomic.AtomicLong(-1L);

  private volatile String manifestHash;

  // ---- STAGE-2 LATE-ANCHOR (contract-anchored) state ----
  /** Parsed-but-not-yet-activated manifest pubkeys (validator index -> Falcon-512 pubkey). */
  private final Map<Integer, FalconPublicKeyParameters> pendingLate;
  /** Parsed-but-not-yet-activated validator addresses (validator index -> address). */
  private final Map<Integer, Address> pendingLateAddresses;
  /** keccak256(canonical pending manifest), 64-hex no 0x; null when no late manifest configured. */
  private final String pendingLateHash;
  /** The on-chain anchor CONTRACT address (0x-hex) whose slot 0 must equal pendingLateHash. */
  private final String anchorContractAddress;

  private volatile boolean lateActivated;
  private volatile boolean lateFailed;

  // ---- AERE FIX-OPRIRE-CONSENS: SEAL-ATTACHMENT GATE ----
  //
  // The halting bug this state exists to prevent: seal ATTACHMENT used to be gated on nothing but
  // key presence. The moment an operator dropped a Falcon key onto one validator and restarted it,
  // that node began emitting Falcon-carrying Commit messages. Every peer still running the stock
  // binary decodes Commit with a STRICT rlpInput.leaveList(), threw MalformedRLPInputException, and
  // DISCARDED the entire Commit - including the decisive ECDSA seal it carried. A rolling
  // key-by-key restart therefore walks the fleet straight through a state where the stock nodes
  // cannot see enough ECDSA commit seals to reach quorum.
  //
  // The gate makes that order impossible: attachment is OFF until an explicitly configured
  // ACTIVATION HEIGHT is reached AND the anchored registry covers every current validator. Both are
  // fleet-wide facts, identical on every node, so all nodes flip together at the same block. Key
  // presence alone now does nothing at all.

  /** Minimum gap required between the attachment height and the blocking fork height. */
  private static final long DEFAULT_MIN_ATTACH_LEAD = 256L;

  /**
   * Minimum validator-set size for which BLOCKING Falcon quorum may be armed. At N=7 the Falcon
   * quorum (5 of 7) equals the ECDSA quorum, so the Falcon layer has ZERO extra fault margin: a
   * single keyed validator whose Falcon key is faulty or whose process is down becomes a new
   * liveness dependency and stops the chain. N&gt;=9 restores a one-fault Falcon margin.
   */
  private static final int MIN_BLOCKING_VALIDATORS = 9;

  // ---- AERE ARMING GUARD (2026-08-01): the CHAIN-RELATIVE half of the attachment guard ----
  //
  // The constructor-time guards below can only check the configuration against ITSELF. They have no
  // chain, so they cannot answer the one question that matters most: is the configured attachment
  // height still AHEAD of us? Measured hole (run P1-PAST-ATTACH-RESTART): a fleet configured exactly
  // per the documented activation order, with aere.falcon.attachBlock UNSET everywhere, emitted
  // nothing for 60 s. One validator was then restarted with aere.falcon.attachBlock=5 while the
  // chain head was 19. It started with no complaint and ARMED at block 21, and each of the four
  // stock peers immediately began discarding its Commit messages. A procedure is not a guard.
  //
  // Two things must be true for the fleet to flip together at one block:
  //   (i)  the height has not already gone by; and
  //   (ii) every node is already PARTICIPATING in consensus before that height arrives, otherwise a
  //        node that is still starting up arms at the first block it commits, which is a different
  //        block from the rest of the fleet. Measured on the scratch fleet: 45.2 s elapse between
  //        the startup config guard and the first commit this node takes part in.
  // The margin below is what makes (ii) true, which is why it is a margin and not a mere > head.

  /**
   * Default number of blocks by which {@code aere.falcon.attachBlock} must LEAD this node's local
   * chain head at startup. Sized from the measured startup-to-first-commit window (45.2 s, i.e. ~46
   * blocks on the 1 s scratch fleet) with a wide safety factor, so that a node which is still
   * opening its database, syncing and joining the network cannot have the activation height arrive
   * underneath it. Chains with a sub-second block period must RAISE this: see
   * GARDA-ACTIVARE-2026-08-01.md for the sizing formula.
   */
  private static final long DEFAULT_MIN_ATTACH_FUTURE_MARGIN = 1024L;

  /**
   * How many blocks back from the chain head the startup guard looks for positive proof that the
   * fleet has ALREADY armed at the configured height (a header carrying at least one Falcon seal).
   * Once the fleet arms, every subsequent block carries seals, so the evidence is at the head; the
   * lookback only absorbs a short tail.
   */
  private static final int ACTIVATION_EVIDENCE_LOOKBACK = 128;

  /**
   * File written inside the node's data directory when the startup guard ADMITS an attachment height
   * that was safely in the future. Its only job is to tell a later restart "this node was already
   * admitted with this exact activation height, on this exact registry", so that a crash during an
   * activation window is not turned into a permanent refusal to start.
   */
  private static final String ADMISSION_RECEIPT_FILE = "aere-falcon-activation.receipt";

  /**
   * D-081: the registries this node holds for SCHEDULED HEIGHTS IT IS NO LONGER AT, as a
   * comma-separated list of files. Env: {@code AERE_FALCON_REGISTRY_HISTORY}.
   *
   * <p>WHY A SECOND PROPERTY AND NOT A LIST IN THE FIRST. {@code aere.falcon.registry} names the
   * registry this node SIGNS with, and there can only ever be one of those. This names the ones it
   * must still be able to VERIFY against, and there is one per rotation the chain has ever done.
   * Keeping them apart means a rotation adds a file to this list and changes the first property, and
   * neither operation can be confused with the other.
   *
   * <p>The list is never pruned. Cosmos ADR-016 may bound its rotation history by the unbonding
   * period; chain 2800 has no unbonding period and a node syncing from genesis verifies every block
   * ever produced, so every registry ever scheduled has to stay here forever.
   */
  public static final String PROPERTY_REGISTRY_HISTORY = "aere.falcon.registry.history";

  /**
   * AERE OPTIUNI-URGENTA: system property behind the command-line option {@code
   * --Xaere-pq-registry-mismatch-allow}. Env: {@code AERE_PQ_REGISTRY_MISMATCH_ALLOW}. Setting it
   * lets this node start and keep running with a Falcon registry that does NOT satisfy the binding
   * genesis requires, at the price of one full ERROR line at every height where that matters.
   */
  public static final String PROPERTY_REGISTRY_MISMATCH_ALLOW = "aere.pq.registry.mismatchAllow";

  /** Environment-variable form of {@link #PROPERTY_REGISTRY_MISMATCH_ALLOW}. */
  public static final String ENV_REGISTRY_MISMATCH_ALLOW = "AERE_PQ_REGISTRY_MISMATCH_ALLOW";

  /**
   * AERE D-079: the DECLARED height at or after which the on-chain late-anchor registry contract is
   * expected to be observable. Mandatory whenever a blocking fork height is armed over a late-anchor
   * registry that is still pending; see {@link #validateAnchorObservationHeightOrAbort}.
   */
  public static final String PROPERTY_ANCHOR_OBSERVE_BLOCK = "aere.falcon.anchor.block";

  /** Environment-variable form of {@link #PROPERTY_ANCHOR_OBSERVE_BLOCK}. */
  public static final String ENV_ANCHOR_OBSERVE_BLOCK = "AERE_FALCON_ANCHOR_BLOCK";

  /** Activation height for seal ATTACHMENT; Long.MAX_VALUE means NEVER attach. */
  private final long attachBlock;

  /**
   * AERE D-079: the BLOCKING height, resolved and validated exactly ONCE, at construction, and
   * owned thereafter. Long.MAX_VALUE means never blocking.
   *
   * <p>It used to be a property read on every call to {@link #forkBlock()}, with a
   * NumberFormatException swallowed into "never blocking, log-only" plus one WARN line. The startup
   * guard added for AUD-CONSENSUS-3 validated the property but did not TAKE it, so the one value the
   * whole PQC layer is gated on could still turn itself off after the guard had passed, at any call,
   * on any input the guard never saw. A value that is checked at the boundary and re-parsed at every
   * use is not checked. It is parsed here, once, or the node does not start.
   */
  private final long forkBlock;

  /**
   * AERE D-079: the height at and after which the on-chain LATE-ANCHOR registry contract is expected
   * to be observable, as DECLARED by the operator. Long.MAX_VALUE when undeclared.
   *
   * <p>This value does not activate anything. It exists because without it the ordering that the
   * whole late-anchor activation depends on cannot be stated, and therefore cannot be checked: the
   * registry becomes usable at a height that only the chain knows, while blocking arms at a height
   * only the configuration knows. Declaring it is what lets the two be compared before the node
   * joins the network.
   */
  private final long anchorObserveBlock;

  /**
   * AERE D-079: first height at which this node validated a header at or after the blocking height
   * while the anchored registry was NOT active, or -1 if that has never happened.
   *
   * <p>This is the residual the configuration guard cannot close: an operator may declare the
   * observation height correctly and the anchor transaction may still fail to land. The header rule
   * deliberately stays LOG-ONLY there rather than halt the chain (see AUD-CONSENSUS-4), which is the
   * right trade and is also exactly how the condition used to disappear: log-only, one line, nothing
   * a command could ever read. Now it leaves a mark.
   */
  private final AtomicLong blockingArmedWithoutRegistrySince = new AtomicLong(-1L);

  /** Outcome of the chain-relative startup guard; NOT_CHECKED until it has run. */
  private volatile ChainRelativeGateState chainRelativeState = ChainRelativeGateState.NOT_CHECKED;

  /** Height at which activation evidence was found on chain, or -1. */
  private volatile long armedEvidenceHeight = -1L;

  /** Latest validator set observed from the header-validation path, or null if never observed. */
  private volatile Set<Address> observedValidators;

  /** Height at which {@link #observedValidators} was captured. */
  private volatile long observedValidatorsHeight = -1L;

  /** One-shot latches so the gate diagnostics do not spam one line per block. */
  private final AtomicBoolean loggedAttachmentOff = new AtomicBoolean(false);

  private final AtomicBoolean loggedAttachmentOn = new AtomicBoolean(false);

  private final AtomicBoolean loggedCoverageBlocked = new AtomicBoolean(false);

  /**
   * D2 HARDENING (b): the once-only latch for the refusal to resolve keys at an armed height with no
   * height-to-registry binding. One line per block at a 523 ms period is a hazard, not a diagnostic.
   */
  private final AtomicBoolean loggedUnboundArmedHeight = new AtomicBoolean(false);

  /**
   * AERE D-078 (2026-08-02): the last coverage situation this node reported, as "N/R", so the
   * coverage line is emitted exactly when the situation CHANGES and not once per block. Null means
   * nothing has been reported yet.
   */
  private volatile String lastCoverageSignature;

  private FalconSealSupport() {
    int idx = -1;
    FalconPrivateKeyParameters priv = null;
    final Map<Integer, FalconPublicKeyParameters> reg = new ConcurrentHashMap<>();
    final Map<Integer, Address> regAddr = new ConcurrentHashMap<>();
    String mHash = null;
    boolean anchored = false;
    Map<Integer, FalconPublicKeyParameters> late = null;
    Map<Integer, Address> lateAddr = null;
    String lateHash = null;
    String anchorAddr = null;

    // Registry source resolution order:
    //   1) GENESIS-ANCHORED manifest (aere.falcon.genesis) - tamper-evident, immutable, preferred.
    //   2) LATE-ANCHOR manifest + contract (aere.falcon.manifest + aere.falcon.anchor.address) -
    //      Stage-2 activation path for an ALREADY-LIVE chain: pending until the anchor contract is
    //      observed on-chain and the manifest hash matches (fail-closed).
    //   3) LEGACY shared .properties file (aere.falcon.registry) - backward-compatible fallback.
    final String genesisPath = resolve("aere.falcon.genesis", "AERE_FALCON_GENESIS");
    final String manifestPath = resolve("aere.falcon.manifest", "AERE_FALCON_MANIFEST");
    final String anchorProp = resolve("aere.falcon.anchor.address", "AERE_FALCON_ANCHOR_ADDRESS");
    final String registryPath = resolve("aere.falcon.registry", "AERE_FALCON_REGISTRY");
    if (genesisPath != null) {
      mHash = loadGenesisAnchoredRegistry(genesisPath, reg, regAddr);
      anchored = mHash != null;
    } else if (manifestPath != null && anchorProp != null) {
      final Map<Integer, FalconPublicKeyParameters> pend = new HashMap<>();
      final Map<Integer, Address> pendAddr = new HashMap<>();
      lateHash = loadPendingLateManifest(manifestPath, pend, pendAddr);
      if (lateHash != null) {
        late = pend;
        lateAddr = pendAddr;
        anchorAddr = anchorProp.trim();
        LOG.info(
            "AERE PQC: LATE-ANCHOR manifest loaded from {} ({} entries, address-bound={}), "
                + "keccak256(manifest)=0x{}; registry PENDING until the on-chain anchor contract "
                + "{} (slot 0) is observed to match. Fail-closed on mismatch.",
            manifestPath,
            pend.size(),
            !pendAddr.isEmpty() && pendAddr.size() == pend.size(),
            lateHash,
            anchorAddr);
      } else {
        LOG.error(
            "AERE PQC: failed to load LATE-ANCHOR manifest from {}; registry EMPTY (fail-closed).",
            manifestPath);
      }
    } else if (registryPath != null) {
      // AERE A8 REPAIR (2026-08-02): the properties source the design prescribed was measured to
      // HALT EVERY NODE at the activation height. Not by being mutable, and not by disagreeing with
      // a hash: by carrying public keys and NO ADDRESSES. addressForIndex() then returns null for
      // every index, and the V2 seals rule (R2) refuses every header that carries a certificate.
      // Measured on three observers with the data directory wiped, on the SAME honest chain:
      // genesis-anchored address-bound registry reached head 374 with R1=0 R2=0, while this source
      // stopped at head 19 with R2=4 rejections, indistinguishable from having no registry at all.
      //
      // The repair is in two halves and both are needed. FIRST, this loader now reads the optional
      // "<i>.addr=0x<20 bytes>" row, exactly the shape PqRegistryHash.loadPropertiesRegistry
      // already accepts, so the prescribed source CAN be address-bound and CAN carry the fleet past
      // activation. SECOND, armingReadinessDiagnostic() below no longer merely logs when an
      // activation is configured over a registry that is still pubkey-only: it refuses to start.
      // A loud refusal at startup and a silent fleet-wide halt at the activation height are not the
      // same event, and only one of them is survivable.
      try (InputStream in = new FileInputStream(registryPath)) {
        final Properties p = new Properties();
        p.load(in);
        final Map<Integer, Address> propAddr = new java.util.TreeMap<>();
        for (final String name : p.stringPropertyNames()) {
          if ("count".equals(name)) {
            continue;
          }
          try {
            final String key = name.trim();
            if (key.endsWith(".addr")) {
              final int i = Integer.parseInt(key.substring(0, key.length() - ".addr".length()));
              final byte[] a = Bytes.fromHexStringLenient(p.getProperty(name).trim()).toArray();
              if (a.length != 20) {
                throw new IllegalArgumentException(
                    "address is " + a.length + " bytes, expected exactly 20");
              }
              // Built through the canonical hex of the VALIDATED 20 bytes, not from the raw string
              // and not through Address.wrap: the lenient hex parser above accepts shapes the
              // strict one does not, so re-rendering the checked bytes is the only spelling that
              // cannot disagree with the length check that just passed.
              propAddr.put(i, Address.fromHexString(Bytes.wrap(a).toHexString()));
            } else {
              final int i = Integer.parseInt(key);
              final byte[] h = Bytes.fromHexStringLenient(p.getProperty(name).trim()).toArray();
              reg.put(i, new FalconPublicKeyParameters(FalconParameters.falcon_512, h));
            }
          } catch (final RuntimeException e) {
            LOG.warn("Skipping malformed Falcon registry entry '{}': {}", name, e.toString());
          }
        }
        // Address binding is ALL-OR-NOTHING. A half-bound registry is worse than an unbound one:
        // some indices would resolve and some would not, so the fleet would reject a header that
        // one operator can verify and another cannot, which is defect A8 wearing a different hat.
        final boolean fullyBound = !reg.isEmpty() && propAddr.keySet().equals(reg.keySet());
        if (fullyBound) {
          regAddr.putAll(propAddr);
        } else if (!propAddr.isEmpty()) {
          LOG.error(
              "AERE PQC A8: LEGACY registry file {} carries {} '<i>.addr' rows for {} keys. A "
                  + "PARTIALLY address-bound registry is refused as a binding source (all-or-"
                  + "nothing): some indices would resolve to a validator address and some would "
                  + "not, so two nodes would disagree about which headers are valid. Treating this "
                  + "registry as pubkey-only.",
              registryPath,
              propAddr.size(),
              reg.size());
        }
        LOG.info(
            "AERE PQC: loaded Falcon validator registry ({} entries, address-bound={}) from LEGACY "
                + "file {} (mutable; superseded by aere.falcon.genesis / aere.falcon.manifest). "
                + "{}",
            reg.size(),
            fullyBound,
            registryPath,
            fullyBound
                ? "Address-bound, so the eligible-signer intersection is computable and this "
                    + "registry CAN carry the fleet past an activation height; it is still bound to "
                    + "consensus only if config.pqRegistryHash names its hash."
                : "PUBKEY-ONLY, so addressForIndex() returns null for every index and EVERY header "
                    + "carrying a certificate would be rejected at the activation height. NOT "
                    + "eligible to arm blocking.");
      } catch (final Exception e) {
        LOG.warn(
            "AERE PQC: failed to load Falcon registry from {}: {}", registryPath, e.toString());
      }
    } else {
      LOG.info(
          "AERE PQC: no Falcon registry configured (aere.falcon.genesis/aere.falcon.manifest/"
              + "aere.falcon.registry); hybrid seal verification will be a no-op.");
    }

    // Load this node's Falcon private key (only present on validators that should sign).
    final String keyPath = resolve("aere.falcon.key", "AERE_FALCON_KEY");
    if (keyPath != null) {
      try (InputStream in = new FileInputStream(keyPath)) {
        final Properties p = new Properties();
        p.load(in);
        idx = Integer.parseInt(p.getProperty("index").trim());
        final byte[] f = Bytes.fromHexStringLenient(p.getProperty("f").trim()).toArray();
        final byte[] g = Bytes.fromHexStringLenient(p.getProperty("g").trim()).toArray();
        final byte[] bigF = Bytes.fromHexStringLenient(p.getProperty("F").trim()).toArray();
        final byte[] pk = Bytes.fromHexStringLenient(p.getProperty("pk").trim()).toArray();
        priv = new FalconPrivateKeyParameters(FalconParameters.falcon_512, f, g, bigF, pk);
        LOG.info(
            "AERE PQC: loaded local Falcon signing key for validator index {} from {}",
            idx,
            keyPath);
      } catch (final Exception e) {
        LOG.warn("AERE PQC: failed to load Falcon signing key from {}: {}", keyPath, e.toString());
        idx = -1;
        priv = null;
      }
    }

    // AERE AIP-22 stage 3b-ii: the next keys, same file format; a file that does not load refuses
    // startup, because a validator that silently lacks its rotated key goes mute at the rotation epoch
    final java.util.List<FalconPrivateKeyParameters> next = new java.util.ArrayList<>();
    final String nextPaths = resolve("aere.falcon.keys.next", "AERE_FALCON_KEYS_NEXT");
    if (nextPaths != null) {
      for (final String np : com.google.common.base.Splitter.on(',').omitEmptyStrings().trimResults().split(nextPaths)) {
        if (np.isBlank()) {
          continue;
        }
        try (InputStream in = new FileInputStream(np.trim())) {
          final Properties p = new Properties();
          p.load(in);
          next.add(
              new FalconPrivateKeyParameters(
                  FalconParameters.falcon_512,
                  Bytes.fromHexStringLenient(p.getProperty("f").trim()).toArray(),
                  Bytes.fromHexStringLenient(p.getProperty("g").trim()).toArray(),
                  Bytes.fromHexStringLenient(p.getProperty("F").trim()).toArray(),
                  Bytes.fromHexStringLenient(p.getProperty("pk").trim()).toArray()));
          LOG.info("AERE PQC: loaded a NEXT Falcon signing key from {} (AIP-22 stage 3b-ii)", np.trim());
        } catch (final Exception e) {
          throw new IllegalStateException(
              "AERE-PQC-KEY-NEXT-01: cannot load the next Falcon key from '"
                  + np.trim()
                  + "': "
                  + e.getMessage());
        }
      }
    }
    this.nextPrivateKeys = java.util.List.copyOf(next);
    this.registry = reg;
    this.indexToAddress = regAddr;
    this.localIndex = idx;
    this.localPrivateKey = priv;
    this.signingEnabled = priv != null && idx >= 0;
    this.manifestHash = mHash;
    this.genesisAnchored = anchored;
    this.pendingLate = late;
    this.pendingLateAddresses = lateAddr;
    this.pendingLateHash = lateHash;
    this.anchorContractAddress = anchorAddr;

    // AERE A8: remember WHICH file the registry came from, so the consensus-binding guard hashes
    // the file this node is really running on and not a different one that happens to be nearby.
    if (genesisPath != null) {
      this.registrySourcePath = genesisPath;
      this.registrySourceKind = PqRegistryHash.SourceKind.GENESIS_MANIFEST;
    } else if (manifestPath != null && anchorProp != null) {
      this.registrySourcePath = manifestPath;
      this.registrySourceKind = PqRegistryHash.SourceKind.MANIFEST_JSON;
    } else if (registryPath != null) {
      this.registrySourcePath = registryPath;
      this.registrySourceKind = PqRegistryHash.SourceKind.LEGACY_PROPERTIES;
    } else {
      this.registrySourcePath = null;
      this.registrySourceKind = PqRegistryHash.SourceKind.NONE;
    }

    // AERE OPTIUNI-URGENTA (2026-08-02): read the registry bypass ONCE, here, so that every later
    // decision reads one immutable field rather than re-resolving a property that could have been
    // changed underneath it. Announced immediately, whether or not it ends up carrying weight,
    // because "somebody armed the bypass on this node" is itself something an operator must be able
    // to see in the first screen of the log.
    this.registryMismatchAllow =
        Boolean.parseBoolean(
            resolve(PROPERTY_REGISTRY_MISMATCH_ALLOW, ENV_REGISTRY_MISMATCH_ALLOW));
    if (this.registryMismatchAllow) {
      LOG.warn(
          "AERE PQC EMERGENCY [AERE-PQC-EMG-REGALLOW-01]: the Falcon registry binding bypass is "
              + "ARMED on this node ({}). If the registry this node holds does NOT satisfy what "
              + "genesis requires, this node will START ANYWAY and will keep importing headers "
              + "whose certificates it cannot correctly verify, and it will say so at every height "
              + "where that is true. This is a RECOVERY setting. It is not a configuration to leave "
              + "in place: remove it as soon as the correct registry is installed.",
          PROPERTY_REGISTRY_MISMATCH_ALLOW);
    }

    // AERE audit fix (AUD-CONSENSUS-3): fail-closed on a MALFORMED fork-block config at startup,
    // before anything else. A present-but-unparseable aere.falcon.forkBlock must not silently
    // degrade to never-blocking (log-only); it aborts node init here (config time, NOT the per-block
    // consensus path).
    // AERE D-079: the result is TAKEN, not merely checked. Nothing re-reads the property afterwards.
    this.forkBlock = validateForkBlockConfigOrAbort();

    // AERE FIX-OPRIRE-CONSENS (b): resolve and validate the ATTACHMENT gate. Every inconsistent
    // combination aborts here, at config time, before the node joins the network - never as a
    // surprise mid-chain.
    this.attachBlock = validateAndResolveAttachBlockOrAbort(this.forkBlock);

    // AERE D-079: the ORDER between the blocking height and the height at which the registry that
    // backs it can become active. Aborts here, at config time, for the same reason as everything
    // above it: after the node has joined, the same error is a silent degradation to log-only.
    this.anchorObserveBlock =
        validateAnchorObservationHeightOrAbort(this.forkBlock, this.attachBlock);

    // AERE audit fix (AUD-CONSENSUS-1): fail-closed ARMING diagnostic at config/startup time.
    // If a fork block is configured (blocking is intended) but the manifest that WILL back it is
    // not address-bound, the eligible-signer intersection cannot be formed and every post-fork
    // block will fail closed. Surface that LOUDLY here, at arm/config time, rather than as a silent
    // block-production halt later. (Late-anchor: the pending manifest is checked; the live registry
    // is still empty until activation, which is expected.)
    armingReadinessDiagnostic();

    // AERE D-146 (2026-08-06): the SECOND arming question, and the one AERE-PQC-REG-ARM-01 cannot
    // answer. Address-bound says every index has SOME address next to it. It does not say that the
    // validator at that address ever held the Falcon key filed under it. Measured on the real
    // verification path on 2026-08-06: a registry with two rows' public keys swapped - no duplicate
    // key, no duplicate address, so no uniqueness check would have seen it - produced an ACCEPTED
    // header, and one key placed at two indices satisfied a threshold of two on its own.
    requireRegistryBindingProofsOrAbort();

    // AERE D-078 (2026-08-03): the arm-time comparison the repair above NAMED and did not make.
    // armingReadinessDiagnostic() answers "is the manifest address-bound"; it never asks whether the
    // threshold the fleet is about to arm is one the fleet can be guaranteed to MEET.
    validateThresholdReachabilityOrAbort();
  }

  /**
   * AERE audit fix (AUD-CONSENSUS-3): distinguish an UNSET fork block from a MALFORMED configured
   * one. {@link #forkBlock()} on the per-block path deliberately never throws (it falls back to
   * {@link Long#MAX_VALUE}); on its own that means a typo'd fork block fails OPEN to never-blocking,
   * asymmetric with the manifest / anchor loaders that all fail CLOSED. This startup guard closes
   * that gap: if the property/env IS present but does not parse as a NON-NEGATIVE block number, we
   * ABORT node init (fail-closed). This runs at construction (node init), not during block
   * validation, so it never throws on the consensus path. An UNSET value keeps the safe
   * never-blocking log-only default.
   *
   * <p>AERE D-079 (2026-08-03): it now RETURNS the validated height and the constructor keeps it in
   * a final field. Validating a value and then re-reading its source on every use leaves the
   * original defect intact one level down, which is exactly where it was found.
   *
   * @return the validated blocking height, or {@link Long#MAX_VALUE} when unset
   */
  private long validateForkBlockConfigOrAbort() {
    final String v = resolve("aere.falcon.forkBlock", "AERE_FALCON_FORKBLOCK");
    if (v == null) {
      return Long.MAX_VALUE; // unset: safe never-blocking default, nothing to validate
    }
    final long parsed;
    try {
      parsed = Long.parseLong(v.trim());
    } catch (final NumberFormatException e) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-03",
          "AERE PQC: aere.falcon.forkBlock is set to a MALFORMED value '"
              + v
              + "' (not an integer block number). Refusing to start (fail-closed): a malformed fork "
              + "block must not silently degrade to never-blocking / log-only. Set a valid "
              + "non-negative block number, or UNSET the property to run the additive log-only "
              + "baseline.");
    }
    if (parsed < 0) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-04",
          "AERE PQC: aere.falcon.forkBlock '"
              + v
              + "' is negative. Refusing to start (fail-closed): set a valid non-negative block "
              + "number, or UNSET the property to run the additive log-only baseline.");
    }
    return parsed;
  }

  /**
   * AERE D-079: the ordering guard between the BLOCKING height and the height at which the registry
   * that backs it can first be active.
   *
   * <p>THE HOLE THIS CLOSES, in the words of the code that documented it and did nothing about it.
   * {@code FalconSealValidationRule} says: "If forkBlock is armed at or before the late-anchor
   * observation height, the registry is not yet active when the fork block is validated". Its answer
   * is to stay LOG-ONLY, which is the correct answer for a header rule - blocking over an empty
   * registry provides zero safety and only a halt. But it means the misconfiguration has no
   * consequence a node can be stopped by and no consequence a command can read: the operator asked
   * for a post-quantum quorum, the node said yes, and the quorum is never enforced.
   *
   * <p>The check cannot be made against the chain, because the height at which an anchor contract
   * lands is not knowable at config time. It is therefore made against a DECLARED height, {@code
   * aere.falcon.anchor.block}, in the same spirit as EIP-7910's {@code eth_config}: state the fork
   * parameters explicitly so they can be compared, instead of inferring them and finding out at the
   * boundary. Declaring the height is mandatory whenever blocking is armed over a registry that is
   * still pending, because a value nobody stated is a value nobody can check.
   *
   * <p>Only two rules are needed, and the second one implies what the finding is named after:
   *
   * <ol>
   *   <li>a blocking height over a PENDING late anchor with no declared observation height aborts;
   *   <li>{@code attachBlock < anchorObserveBlock} aborts. Because {@code forkBlock - attachBlock >=
   *       minAttachLead} is already enforced above, this makes {@code forkBlock > anchorObserveBlock
   *       + minAttachLead} a THEOREM rather than a third rule that could drift out of step with the
   *       other two.
   * </ol>
   *
   * <p>Genesis-anchored and legacy-file registries are exempt on purpose: both are active from block
   * 0, so there is no observation height to compare against and demanding one would break the
   * deployment path that {@link #armingReadinessDiagnostic()} names as the remedy.
   *
   * @param fork the validated blocking height
   * @param attach the validated attachment height
   * @return the declared observation height, or {@link Long#MAX_VALUE} when undeclared
   */
  private long validateAnchorObservationHeightOrAbort(final long fork, final long attach) {
    final String raw = resolve(PROPERTY_ANCHOR_OBSERVE_BLOCK, ENV_ANCHOR_OBSERVE_BLOCK);
    final long observe;
    if (raw == null) {
      observe = Long.MAX_VALUE;
    } else {
      final long parsed;
      try {
        parsed = Long.parseLong(raw.trim());
      } catch (final NumberFormatException e) {
        throw new ActivationConfigException(
            ActivationConfigException.Kind.SYNTAX,
            "AERE-PQC-CFG-SYNTAX-09",
            "AERE PQC: "
                + PROPERTY_ANCHOR_OBSERVE_BLOCK
                + " is set to a MALFORMED value '"
                + raw
                + "' (not an integer block number). Refusing to start (fail-closed): every "
                + "aere.falcon.* height fails closed on a syntax error, uniformly, because a "
                + "half-fail-closed property set is worse than either extreme - nobody can predict "
                + "which half they are in.");
      }
      if (parsed < 0) {
        throw new ActivationConfigException(
            ActivationConfigException.Kind.SYNTAX,
            "AERE-PQC-CFG-SYNTAX-10",
            "AERE PQC: "
                + PROPERTY_ANCHOR_OBSERVE_BLOCK
                + " '"
                + raw
                + "' is negative. Refusing to start (fail-closed).");
      }
      observe = parsed;
    }

    // Nothing blocking is configured, or the registry is already active at block 0. In both cases
    // there is no ordering to violate.
    if (fork == Long.MAX_VALUE || genesisAnchored || anchorContractAddress == null) {
      return observe;
    }

    if (raw == null) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.UNSAFE,
          "AERE-PQC-CFG-UNSAFE-06",
          "AERE PQC: aere.falcon.forkBlock is set to "
              + fork
              + " (Falcon quorum BLOCKING) over a LATE-ANCHOR registry that is still PENDING (anchor "
              + "contract "
              + anchorContractAddress
              + "), and "
              + PROPERTY_ANCHOR_OBSERVE_BLOCK
              + " is UNDECLARED. Refusing to start (fail-closed). WHY THIS IS REFUSED RATHER THAN "
              + "WARNED: if the anchor is observed at or after the blocking height, the registry is "
              + "empty when the fork block is validated, and the header rule then stays LOG-ONLY "
              + "forever - correctly, because blocking over an empty registry would only halt the "
              + "chain. The result is a node that was told to enforce a post-quantum quorum, "
              + "reported no error, and enforces nothing. Nothing on the node can detect that, "
              + "because the height the registry becomes usable at is known only to the chain and "
              + "the height blocking arms at is known only to this configuration. Declare "
              + PROPERTY_ANCHOR_OBSERVE_BLOCK
              + " as the height at or after which the anchor contract is expected to be observable, "
              + "and set aere.falcon.attachBlock at or after it.");
    }

    if (attach < observe) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.UNSAFE,
          "AERE-PQC-CFG-UNSAFE-07",
          "AERE PQC: aere.falcon.attachBlock ("
              + attach
              + ") is BEFORE "
              + PROPERTY_ANCHOR_OBSERVE_BLOCK
              + " ("
              + observe
              + "), with aere.falcon.forkBlock="
              + fork
              + ". Refusing to start (fail-closed): until the anchor is observed the registry is "
              + "empty, so no node can emit a Falcon seal, so the LOG-ONLY soak window between "
              + "attachment and blocking observes nothing and proves nothing. Order the three "
              + "heights "
              + PROPERTY_ANCHOR_OBSERVE_BLOCK
              + " <= aere.falcon.attachBlock, and aere.falcon.forkBlock at least "
              + minAttachLead()
              + " blocks after aere.falcon.attachBlock; that ordering is also the only thing that "
              + "keeps the blocking height strictly AFTER the observation height, which is the "
              + "configuration this guard exists to refuse.");
    }

    LOG.info(
        "AERE PQC: activation ORDER accepted: {}={} <= attachBlock={}, forkBlock={} (lead {} >= "
            + "{}). Blocking arms {} block(s) after the earliest height at which the anchored "
            + "registry can be active.",
        PROPERTY_ANCHOR_OBSERVE_BLOCK,
        observe,
        attach,
        fork,
        fork - attach,
        minAttachLead(),
        fork - observe);
    return observe;
  }

  /**
   * AERE FIX-OPRIRE-CONSENS (b): resolve and validate the seal-ATTACHMENT height. Runs at
   * construction (node init), never on the consensus path. Every inconsistent combination ABORTS
   * here, so a fleet can never be started into a configuration that halts it later.
   *
   * <p>Rules enforced:
   *
   * <ol>
   *   <li>a present but MALFORMED or negative attachBlock aborts (no silent degrade);
   *   <li>configuring BLOCKING ({@code aere.falcon.forkBlock}) without an attachBlock aborts: seals
   *       would never be emitted, so every post-fork block would fail closed and the chain would
   *       stop;
   *   <li>{@code attachBlock > forkBlock} aborts: blocking would arm before any seal exists;
   *   <li>{@code forkBlock - attachBlock} below the minimum lead aborts: the fleet needs a
   *       log-only window in which seals are demonstrably flowing and verifying before the quorum
   *       becomes decisive;
   *   <li>arming BLOCKING with a validator set smaller than {@link #MIN_BLOCKING_VALIDATORS}
   *       aborts, because at N&lt;9 the Falcon quorum has no fault margin over the ECDSA quorum
   *       (see the N=7 zero-margin finding). Isolated test networks opt out explicitly with
   *       {@code aere.falcon.testnetAllowSmallFleet=true}, which logs an ERROR every start.
   * </ol>
   *
   * @param fork the already-validated blocking height (AERE D-079: passed in rather than re-parsed
   *     from the property, so this method and {@link #forkBlock()} cannot disagree about it)
   * @return the resolved attachment height, or {@link Long#MAX_VALUE} when unset
   */
  private long validateAndResolveAttachBlockOrAbort(final long fork) {
    final String rawAttach = resolve("aere.falcon.attachBlock", "AERE_FALCON_ATTACHBLOCK");

    if (rawAttach == null) {
      if (fork == Long.MAX_VALUE && signingEnabled) {
        // The rolling-restart case: an operator dropped a Falcon key on this node and restarted it.
        // Say plainly, at startup, that this does NOT arm anything.
        LOG.warn(
            "AERE PQC: this node HOLDS a Falcon signing key (index {}) but seal ATTACHMENT is NOT "
                + "configured (aere.falcon.attachBlock unset), so NO Falcon-carrying Commit will be "
                + "emitted. This is the safe default: emitting one while any peer still runs a "
                + "binary with a strict Commit decoder would make that peer DISCARD the whole "
                + "Commit, ECDSA seal included.",
            localIndex);
      }
      if (fork != Long.MAX_VALUE) {
        throw new ActivationConfigException(
            ActivationConfigException.Kind.UNSAFE,
            "AERE-PQC-CFG-UNSAFE-01",
            "AERE PQC: aere.falcon.forkBlock is set to "
                + fork
                + " (Falcon quorum BLOCKING) but aere.falcon.attachBlock is UNSET. Refusing to "
                + "start (fail-closed): with attachment off, no node ever emits a Falcon seal, so "
                + "every block at or after the fork block would be rejected for want of a quorum "
                + "certificate and the chain would STOP. Set aere.falcon.attachBlock to a height at "
                + "least "
                + minAttachLead()
                + " blocks BEFORE the fork block, and only after the whole fleet runs a binary that "
                + "can parse a Falcon-carrying Commit.");
      }
      return Long.MAX_VALUE;
    }

    final long attach;
    try {
      attach = Long.parseLong(rawAttach.trim());
    } catch (final NumberFormatException e) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-01",
          "AERE PQC: aere.falcon.attachBlock is set to a MALFORMED value '"
              + rawAttach
              + "' (not an integer block number). Refusing to start (fail-closed).");
    }
    if (attach < 0) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-02",
          "AERE PQC: aere.falcon.attachBlock '" + rawAttach + "' is negative. Refusing to start.");
    }

    if (fork != Long.MAX_VALUE) {
      if (attach > fork) {
        throw new ActivationConfigException(
            ActivationConfigException.Kind.UNSAFE,
            "AERE-PQC-CFG-UNSAFE-02",
            "AERE PQC: aere.falcon.attachBlock ("
                + attach
                + ") is AFTER aere.falcon.forkBlock ("
                + fork
                + "). Refusing to start (fail-closed): the Falcon quorum would become blocking "
                + "before any Falcon seal is ever attached, rejecting every block.");
      }
      final long lead = fork - attach;
      if (lead < minAttachLead()) {
        throw new ActivationConfigException(
            ActivationConfigException.Kind.UNSAFE,
            "AERE-PQC-CFG-UNSAFE-03",
            "AERE PQC: only "
                + lead
                + " block(s) between aere.falcon.attachBlock ("
                + attach
                + ") and aere.falcon.forkBlock ("
                + fork
                + "); the minimum lead is "
                + minAttachLead()
                + ". Refusing to start (fail-closed): the fleet needs a LOG-ONLY window in which "
                + "seals are observably flowing and verifying before the quorum becomes decisive.");
      }
      final int fleet = expectedFleetSize();
      final boolean smallFleetAllowed =
          Boolean.parseBoolean(
              String.valueOf(
                  resolve("aere.falcon.testnetAllowSmallFleet", "AERE_FALCON_TESTNET_SMALL_FLEET")));
      if (fleet < MIN_BLOCKING_VALIDATORS && !smallFleetAllowed) {
        throw new ActivationConfigException(
            ActivationConfigException.Kind.UNSAFE,
            "AERE-PQC-CFG-UNSAFE-04",
            "AERE PQC: BLOCKING Falcon quorum is configured (forkBlock="
                + fork
                + ") for a fleet of "
                + fleet
                + " validator(s), below the minimum of "
                + MIN_BLOCKING_VALIDATORS
                + ". Refusing to start (fail-closed): at N<"
                + MIN_BLOCKING_VALIDATORS
                + " the Falcon quorum equals the ECDSA quorum, so the Falcon layer carries ZERO "
                + "extra fault margin and any single keyed validator that is down or holds a faulty "
                + "Falcon key becomes a new liveness dependency that stops the chain. Grow the "
                + "validator set to at least "
                + MIN_BLOCKING_VALIDATORS
                + " first. Isolated test networks may set aere.falcon.testnetAllowSmallFleet=true.");
      }
      if (fleet < MIN_BLOCKING_VALIDATORS) {
        LOG.error(
            "AERE PQC: aere.falcon.testnetAllowSmallFleet=true - BLOCKING armed on a fleet of {} "
                + "(< {}). ZERO Falcon fault margin. This setting MUST NOT be used on mainnet.",
            fleet,
            MIN_BLOCKING_VALIDATORS);
      }
    }

    LOG.info(
        "AERE PQC: seal-ATTACHMENT gate configured: attachBlock={}, forkBlock={}, minLead={}. "
            + "Holding a Falcon key does NOT by itself emit a Falcon-carrying Commit.",
        attach,
        fork == Long.MAX_VALUE ? "unset" : Long.toString(fork),
        minAttachLead());
    return attach;
  }

  /**
   * Minimum number of blocks between the attachment height and the blocking fork height.
   *
   * <p>AERE ARMING GUARD: this used to swallow a malformed value and silently return the default.
   * That is the same silent-degrade defect the attachBlock guard exists to prevent, one level down:
   * an operator who typed the margin wrong would believe a long soak window was enforced when the
   * default was. Every {@code aere.falcon.*} value now fails closed on a syntax error, uniformly. A
   * half-fail-closed property set is worse than either extreme, because nobody can predict which
   * half they are in.
   */
  private long minAttachLead() {
    final String v = resolve("aere.falcon.minAttachLead", "AERE_FALCON_MIN_ATTACH_LEAD");
    if (v == null) {
      return DEFAULT_MIN_ATTACH_LEAD;
    }
    final long parsed;
    try {
      parsed = Long.parseLong(v.trim());
    } catch (final NumberFormatException e) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-07",
          "AERE PQC: aere.falcon.minAttachLead is set to a MALFORMED value '"
              + v
              + "' (not an integer number of blocks). Refusing to start: a soak-window length that "
              + "silently reverted to its default would leave the operator believing a longer soak "
              + "is enforced than actually is.");
    }
    if (parsed < 0) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-07",
          "AERE PQC: aere.falcon.minAttachLead '" + v + "' is negative. Refusing to start.");
    }
    return parsed;
  }

  /**
   * Best available estimate of the validator-set size at config time, used only for the N&gt;=9
   * blocking guard. The registry (or the pending late manifest) is address-bound one entry per
   * validator, so its size is the fleet the operator intends to arm.
   */
  private int expectedFleetSize() {
    final String v = resolve("aere.falcon.validatorCount", "AERE_FALCON_VALIDATOR_COUNT");
    if (v != null) {
      try {
        return Integer.parseInt(v.trim());
      } catch (final NumberFormatException e) {
        throw new ActivationConfigException(
            ActivationConfigException.Kind.SYNTAX,
            "AERE-PQC-CFG-SYNTAX-08",
            "AERE PQC: aere.falcon.validatorCount is set to a MALFORMED value '"
                + v
                + "' (not an integer). Refusing to start: falling through to the registry-derived "
                + "size would silently apply the N>=9 blocking guard to a fleet size the operator "
                + "did not state.");
      }
    }
    if (!registry.isEmpty()) {
      return registry.size();
    }
    return pendingLate == null ? 0 : pendingLate.size();
  }

  // ---- AERE ARMING GUARD (2026-08-01): CHAIN-RELATIVE STARTUP GUARD ----

  /** Outcome of the chain-relative attachment-height guard. Exposed for tests and diagnostics. */
  public enum ChainRelativeGateState {
    /** The guard has not run yet. */
    NOT_CHECKED,
    /** No attachment height is configured, so there is nothing to check. */
    NOT_APPLICABLE,
    /** The attachment height leads the local chain head by at least the required margin. */
    FUTURE,
    /** The height has passed and the chain itself proves the fleet armed at it. */
    RESUMED_ACTIVATED,
    /** This node was previously admitted with this exact height while it was still in the future. */
    RESUMED_ADMITTED,
    /** An operator named this exact height in an explicit acknowledgement property. */
    OPERATOR_ACKNOWLEDGED
  }

  /**
   * Thrown to ABORT node startup on a Falcon activation configuration that must not be allowed to
   * run. The {@link Kind} separates the two cases an operator has to treat differently.
   *
   * <p>A {@link Kind#SYNTAX} failure is a value this code could not parse at all. It can never be
   * correct anywhere, it is local to this node, and the fix is to correct the string on this node
   * and restart. A {@link Kind#UNSAFE} failure is a value that parsed perfectly and describes a
   * configuration that would damage the fleet. It is usually NOT local: the same value is probably
   * on the other validators too, and "fixing" it on this node alone can be exactly the wrong move.
   * Keeping the two apart is the difference between a one-node typo and a fleet-wide decision.
   */
  public static final class ActivationConfigException extends IllegalStateException {

    private static final long serialVersionUID = 1L;

    /** Whether the value could not be parsed, or parsed and is dangerous. */
    public enum Kind {
      /** The configured value is not parseable. A typo. Local to this node. */
      SYNTAX,
      /** The configured value parses but the resulting activation would be unsafe. */
      UNSAFE
    }

    private final Kind kind;
    private final String code;

    ActivationConfigException(final Kind kind, final String code, final String message) {
      super("[" + code + "] " + message);
      this.kind = kind;
      this.code = code;
    }

    /**
     * The failure class.
     *
     * @return SYNTAX for an unparseable value, UNSAFE for a dangerous one
     */
    public Kind kind() {
      return kind;
    }

    /**
     * The stable machine-readable code, e.g. {@code AERE-PQC-CFG-UNSAFE-05}.
     *
     * @return the code
     */
    public String code() {
      return code;
    }
  }

  /**
   * CHAIN-RELATIVE half of the seal-attachment guard: refuse to start when {@code
   * aere.falcon.attachBlock} is not comfortably AHEAD of this node's chain head, unless there is
   * positive evidence that this is a legitimate resumption rather than a misconfiguration.
   *
   * <p>Call this exactly once during node startup, from the first point at which a chain head
   * exists and BEFORE the network and the consensus state machine are started, so that a refusal is
   * a clean refusal to start rather than a mid-flight abort.
   *
   * <p>The hole this closes, measured: {@link #attachmentArmed(long)} only ever required {@code
   * blockNumber >= attachBlock}. Nothing required {@code attachBlock} to be in the future, so a
   * single validator restarted with an already-passed height began emitting Falcon-carrying Commit
   * messages on its first commit, into a fleet that was otherwise correctly configured.
   *
   * <p>The failure mode this guard introduces, and how it is handled: a node that CRASHES and
   * restarts after the attachment height has legitimately passed must still be able to come back. A
   * guard that refuses that restart is itself a halt risk, and on the scratch fleet losing one of
   * seven validators stalled the chain for 61 s. Three independent pieces of evidence therefore
   * distinguish "this height was configured in the past, which is a misconfiguration" from "this
   * height passed normally while we were running, which is expected":
   *
   * <ol>
   *   <li>ON-CHAIN, strongest and fleet-wide: a header at or after the attachment height carries a
   *       Falcon seal. The fleet demonstrably armed. Nothing local is trusted for this.
   *   <li>LOCAL ADMISSION RECEIPT: this node was already admitted, by this same guard, with this
   *       exact height and this exact registry, at a time when the height was safely in the future.
   *       This is what rescues a crash in the window BEFORE the height arrives, where no on-chain
   *       evidence can exist yet.
   *   <li>EXPLICIT OPERATOR ACKNOWLEDGEMENT naming the exact height. The escape hatch for a node
   *       restored from a backup that predates the activation and lost its receipt.
   * </ol>
   *
   * @param chainHeadNumber this node's local chain head at startup
   * @param headerCarriesFalconSeal true iff the header at that height carries >= 1 Falcon seal; may
   *     be null, in which case on-chain evidence is treated as unavailable (fail-closed)
   * @param dataDirectory the node data directory in which the admission receipt lives; may be null
   * @throws ActivationConfigException with {@link ActivationConfigException.Kind#UNSAFE} when the
   *     configured height is not safely ahead and no evidence of a legitimate activation exists
   */
  public void verifyAttachHeightAgainstChainHeadOrAbort(
      final long chainHeadNumber,
      final LongPredicate headerCarriesFalconSeal,
      final Path dataDirectory) {

    if (attachBlock == Long.MAX_VALUE) {
      chainRelativeState = ChainRelativeGateState.NOT_APPLICABLE;
      LOG.info(
          "AERE PQC: chain-relative attachment guard NOT APPLICABLE - aere.falcon.attachBlock is "
              + "unset, so seal attachment is OFF at every height (safe default).");
      return;
    }

    final long margin = minAttachFutureMargin();
    final long head = Math.max(0L, chainHeadNumber);
    final long lead = attachBlock - head;

    if (lead >= margin) {
      chainRelativeState = ChainRelativeGateState.FUTURE;
      LOG.info(
          "AERE PQC: attachment-height guard PASSED - aere.falcon.attachBlock={} leads this node's "
              + "chain head {} by {} block(s); required margin aere.falcon.minAttachFutureMargin={}."
              + " Recording an admission receipt so that a crash-restart inside the activation "
              + "window is not refused.",
          attachBlock,
          head,
          lead,
          margin);
      writeAdmissionReceipt(dataDirectory, head);
      return;
    }

    // The height is at, behind, or uncomfortably close to the head. Refuse UNLESS something
    // positively proves this is a resumption. Absence of evidence is treated as evidence of
    // misconfiguration: that direction is the fail-closed one.

    final long evidenceFloor = Math.max(attachBlock, head - ACTIVATION_EVIDENCE_LOOKBACK + 1);
    if (fleetAlreadyArmed(head, evidenceFloor, headerCarriesFalconSeal)) {
      chainRelativeState = ChainRelativeGateState.RESUMED_ACTIVATED;
      LOG.warn(
          "AERE PQC: attachment height {} is already PASSED at this node's chain head {} (lead={}, "
              + "margin={}), but block {} carries a Falcon seal, so the fleet demonstrably ARMED at "
              + "this height and this is a legitimate RESTART, not a misconfiguration. Starting "
              + "normally; this node will attach seals immediately, which is what its peers already "
              + "do.",
          attachBlock,
          head,
          lead,
          margin,
          armedEvidenceHeight);
      writeAdmissionReceipt(dataDirectory, head);
      return;
    }

    if (admissionReceiptMatches(dataDirectory)) {
      chainRelativeState = ChainRelativeGateState.RESUMED_ADMITTED;
      LOG.warn(
          "AERE PQC: attachment height {} is not {} block(s) ahead of this node's chain head {} "
              + "(lead={}), and no block at or after {} carries a Falcon seal yet, BUT this node "
              + "holds an admission receipt for exactly this height and registry, i.e. this same "
              + "guard already accepted this configuration while the height was safely in the "
              + "future. This is a RESTART inside the activation window, not a misconfiguration. "
              + "Starting normally.",
          attachBlock,
          margin,
          head,
          lead,
          evidenceFloor);
      return;
    }

    if (operatorAcknowledgedPastAttachBlock()) {
      chainRelativeState = ChainRelativeGateState.OPERATOR_ACKNOWLEDGED;
      LOG.error(
          "AERE PQC: OPERATOR OVERRIDE - aere.falcon.attachBlockAcknowledgePast={} matches "
              + "aere.falcon.attachBlock, so the chain-relative guard is being bypassed even though "
              + "the height is not {} block(s) ahead of the chain head {} (lead={}) and no on-chain "
              + "activation evidence was found. This node WILL attach Falcon seals as soon as it "
              + "commits. Use this ONLY to restore a validator into an activation that has genuinely "
              + "already happened. REMOVE the property after the node is back.",
          attachBlock,
          margin,
          head,
          lead);
      writeAdmissionReceipt(dataDirectory, head);
      return;
    }

    throw new ActivationConfigException(
        ActivationConfigException.Kind.UNSAFE,
        "AERE-PQC-CFG-UNSAFE-05",
        "AERE PQC: aere.falcon.attachBlock="
            + attachBlock
            + " is NOT safely ahead of this node's chain head "
            + head
            + " (lead="
            + lead
            + " block(s); required aere.falcon.minAttachFutureMargin="
            + margin
            + "). Refusing to start (fail-closed). An attachment height that this chain has already "
            + "passed - or that will pass while this node is still starting up and not yet taking "
            + "part in consensus - makes THIS node begin emitting Falcon-carrying Commit messages at "
            + "a block the rest of the fleet did not arm at. Every peer whose Commit decoder is "
            + "strict then discards the whole Commit, decisive ECDSA seal included, and the "
            + "committing set silently shrinks. No evidence of a legitimate activation was found: no "
            + "header in ["
            + evidenceFloor
            + ","
            + head
            + "] carries a Falcon seal, and this node holds no admission receipt for attachBlock="
            + attachBlock
            + ". REMEDY: if the fleet HAS legitimately activated at this height and this node lost "
            + "its data directory, restart once with "
            + "-Daere.falcon.attachBlockAcknowledgePast="
            + attachBlock
            + " (the value must equal aere.falcon.attachBlock exactly). Otherwise set "
            + "aere.falcon.attachBlock to a height at least "
            + margin
            + " blocks ahead of the fleet's head, ON EVERY VALIDATOR, and restart the fleet.");
  }

  /**
   * Look for on-chain proof that the fleet has already armed: a header at or after the attachment
   * height carrying at least one Falcon seal. Fails CLOSED - an unreadable or undecodable header is
   * not evidence.
   */
  private boolean fleetAlreadyArmed(
      final long head, final long evidenceFloor, final LongPredicate headerCarriesFalconSeal) {
    if (headerCarriesFalconSeal == null || attachBlock > head) {
      return false;
    }
    for (long n = head; n >= evidenceFloor && n >= 0; n--) {
      try {
        if (headerCarriesFalconSeal.test(n)) {
          armedEvidenceHeight = n;
          return true;
        }
      } catch (final RuntimeException e) {
        LOG.warn(
            "AERE PQC: could not inspect header {} for Falcon seals ({}); treating on-chain "
                + "activation evidence as UNAVAILABLE (fail-closed).",
            n,
            e.toString());
        return false;
      }
    }
    return false;
  }

  /**
   * Identity of the registry this node is configured against, so an admission receipt written for
   * one chain or one manifest can never admit a different one.
   */
  private String registryIdentity() {
    if (manifestHash != null) {
      return manifestHash;
    }
    if (pendingLateHash != null) {
      return pendingLateHash;
    }
    return "none";
  }

  /** Path of the admission receipt inside the node data directory, or null if unavailable. */
  private Path admissionReceiptPath(final Path dataDirectory) {
    return dataDirectory == null ? null : dataDirectory.resolve(ADMISSION_RECEIPT_FILE);
  }

  /**
   * Record that this guard ADMITTED this attachment height. Deliberately best-effort: a data
   * directory that cannot be written must not stop a validator from starting. It is logged at ERROR
   * because the consequence is real - without the receipt, a crash-restart before the activation
   * height would be refused and would need the acknowledgement property.
   */
  private void writeAdmissionReceipt(final Path dataDirectory, final long head) {
    final Path p = admissionReceiptPath(dataDirectory);
    if (p == null) {
      return;
    }
    final Properties props = new Properties();
    props.setProperty("attachBlock", Long.toString(attachBlock));
    props.setProperty("registryIdentity", registryIdentity());
    props.setProperty("admittedAtChainHead", Long.toString(head));
    props.setProperty("admittedAtEpochMillis", Long.toString(System.currentTimeMillis()));
    try {
      Files.createDirectories(p.getParent());
      try (OutputStream out = Files.newOutputStream(p)) {
        props.store(
            out,
            "AERE PQC activation admission receipt. Written by the chain-relative attachment guard "
                + "when it accepted this attachment height. Presence of this file lets a later "
                + "restart tell a legitimate resumption from a past-height misconfiguration. It "
                + "contains no key material.");
      }
    } catch (final Exception e) {
      LOG.error(
          "AERE PQC: could NOT write the activation admission receipt to {} ({}). Startup "
              + "continues, but if this node restarts before block {} it will have no local proof "
              + "that this activation height was already accepted, and the chain-relative guard "
              + "will refuse to start it until either the fleet has visibly armed on chain or "
              + "-Daere.falcon.attachBlockAcknowledgePast={} is set.",
          p,
          e.toString(),
          attachBlock,
          attachBlock);
    }
  }

  /** True iff a receipt exists recording an earlier admission of this exact height and registry. */
  private boolean admissionReceiptMatches(final Path dataDirectory) {
    final Path p = admissionReceiptPath(dataDirectory);
    if (p == null || !Files.isRegularFile(p)) {
      return false;
    }
    try (InputStream in = Files.newInputStream(p)) {
      final Properties props = new Properties();
      props.load(in);
      final String a = props.getProperty("attachBlock");
      final String id = props.getProperty("registryIdentity");
      final boolean match =
          a != null
              && id != null
              && Long.parseLong(a.trim()) == attachBlock
              && id.trim().equals(registryIdentity());
      if (!match) {
        LOG.warn(
            "AERE PQC: an activation admission receipt exists at {} but does NOT match the current "
                + "configuration (receipt attachBlock={}, registryIdentity={}; configured "
                + "attachBlock={}, registryIdentity={}). It is being IGNORED, which is the "
                + "fail-closed direction: a receipt for a different activation must never admit "
                + "this one.",
            p,
            a,
            id,
            attachBlock,
            registryIdentity());
      }
      return match;
    } catch (final Exception e) {
      LOG.warn(
          "AERE PQC: could not read the activation admission receipt at {} ({}); treating it as "
              + "ABSENT (fail-closed).",
          p,
          e.toString());
      return false;
    }
  }

  /**
   * The explicit operator escape hatch. The acknowledgement must NAME the exact attachment height,
   * so it cannot be a blanket "true" that survives across activations and quietly disarms this
   * guard forever. An acknowledgement naming a DIFFERENT height is itself an abort: it means the
   * operator is acknowledging an activation this node is not configured for.
   */
  private boolean operatorAcknowledgedPastAttachBlock() {
    final String v =
        resolve("aere.falcon.attachBlockAcknowledgePast", "AERE_FALCON_ATTACHBLOCK_ACK_PAST");
    if (v == null) {
      return false;
    }
    final long ack;
    try {
      ack = Long.parseLong(v.trim());
    } catch (final NumberFormatException e) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-05",
          "AERE PQC: aere.falcon.attachBlockAcknowledgePast is set to a MALFORMED value '"
              + v
              + "' (not an integer block number). Refusing to start. This property is not a "
              + "boolean: it must repeat the exact aere.falcon.attachBlock value being acknowledged "
              + "("
              + attachBlock
              + ").");
    }
    if (ack != attachBlock) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.UNSAFE,
          "AERE-PQC-CFG-UNSAFE-06",
          "AERE PQC: aere.falcon.attachBlockAcknowledgePast="
              + ack
              + " does not match aere.falcon.attachBlock="
              + attachBlock
              + ". Refusing to start (fail-closed): an acknowledgement that names a different "
              + "height is a stale acknowledgement left over from an earlier activation, and it "
              + "must never silently authorise the current one.");
    }
    return true;
  }

  /**
   * Highest legal value for {@code aere.falcon.attachInterval}.
   *
   * <p>This is NOT a taste limit, it is {@link #ACTIVATION_EVIDENCE_LOOKBACK}. A validator that
   * loses its data directory and restarts past an attachment height proves the fleet is already
   * armed by finding a header carrying at least one seal within the last {@value
   * #ACTIVATION_EVIDENCE_LOOKBACK} blocks; with a wider interval that window can contain no
   * seal-bearing header at all, the evidence search comes up empty, and the node refuses to start
   * with AERE-PQC-CFG-UNSAFE-05. The failure would arrive days later, on an unrelated restart, on
   * whichever node happened to lose its disk. Refusing the interval at configuration time is the
   * only place the operator can still see the connection.
   */
  private static final int MAX_ATTACH_INTERVAL = ACTIVATION_EVIDENCE_LOOKBACK;

  /**
   * Write the Falcon certificate only on every Nth block, counted from {@code
   * aere.falcon.attachBlock}. Configurable via {@code aere.falcon.attachInterval} / {@code
   * AERE_FALCON_ATTACHINTERVAL}.
   *
   * <p>WHY THIS EXISTS, measured on chain 2800 on 2026-08-08. Attachment was armed on all seven
   * validators and the header went from 525 to 3844 bytes, five Falcon seals on EVERY block, about
   * 200 GB per node per year, weeks of disk on the validators of the time. The anchor producer
   * already has both an interval and a seal cap, but the assembler reached when the anchor is NOT
   * armed has neither, and that assembler is the one that runs before the activation height. So the
   * cheap-by-design path was unreachable precisely during the window it was needed.
   *
   * <p>Unset means EVERY block, which is exactly today's behaviour. A node that writes fewer
   * certificates than its neighbours is a behaviour change on a live chain and has to be asked for,
   * never delivered as a default.
   *
   * <p>There is no consensus coupling here and that is deliberate: below the anchor activation
   * height no rule reads element 6 to refuse anything, so two nodes with different intervals still
   * agree on exactly which headers are valid. That stops being true at the activation height, where
   * PqAnchorDigestRule binds the certificate to the vanity digest, and from there the anchor's own
   * interval governs.
   *
   * @return the interval in blocks, or empty for every block
   */
  public OptionalInt attachInterval() {
    final String v = resolve("aere.falcon.attachInterval", "AERE_FALCON_ATTACHINTERVAL");
    if (v == null) {
      return OptionalInt.empty();
    }
    final int parsed;
    try {
      parsed = Integer.parseInt(v.trim());
    } catch (final NumberFormatException e) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-09",
          "AERE PQC: aere.falcon.attachInterval is set to a MALFORMED value '"
              + v
              + "' (not an integer number of blocks). Refusing to start: an interval that silently "
              + "reverted to 'every block' would leave the operator believing a disk control is in "
              + "force when it is not, and the disk would fill anyway.");
    }
    if (parsed < 1 || parsed > MAX_ATTACH_INTERVAL) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.UNSAFE,
          "AERE-PQC-CFG-UNSAFE-09",
          "AERE PQC: aere.falcon.attachInterval "
              + parsed
              + " is outside the legal range 1.."
              + MAX_ATTACH_INTERVAL
              + ". Refusing to start. The upper bound is the "
              + ACTIVATION_EVIDENCE_LOOKBACK
              + "-block window in which a restarting validator looks for proof that the fleet is "
              + "already armed; a wider interval can leave that window with no seal-bearing header, "
              + "and the node would then refuse to start with AERE-PQC-CFG-UNSAFE-05 days later, "
              + "on whichever node happened to lose its data directory.");
    }
    return OptionalInt.of(parsed);
  }

  /**
   * Largest number of seals this node writes into a certificate on the pre-activation assembly
   * path. Configurable via {@code aere.falcon.attachMaxSeals} / {@code
   * AERE_FALCON_ATTACHMAXSEALS}; unset means no cap, which is today's behaviour.
   *
   * <p>This is the twin of {@code aere.pq.anchor.maxSeals}, which caps the anchor producer. K is a
   * FLOOR, not a ceiling: nodes attach as many seals as reach them in time, not as many as any
   * threshold asks for. Measured on 2026-08-08, five seals per block arrived with seven validators
   * attaching.
   *
   * <p>Unlike the anchor cap there is no minimum tied to a K schedule, because below the activation
   * height no rule counts these seals. The only floor is 1: a certificate of zero seals is not a
   * cheaper certificate, it is an absent one, and the caller should unset attachment instead.
   *
   * @return the cap, or empty for no cap
   */
  public OptionalInt attachMaxSeals() {
    final String v = resolve("aere.falcon.attachMaxSeals", "AERE_FALCON_ATTACHMAXSEALS");
    if (v == null) {
      return OptionalInt.empty();
    }
    final int parsed;
    try {
      parsed = Integer.parseInt(v.trim());
    } catch (final NumberFormatException e) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-10",
          "AERE PQC: aere.falcon.attachMaxSeals is set to a MALFORMED value '"
              + v
              + "' (not an integer). Refusing to start rather than silently carrying no cap.");
    }
    if (parsed < 1) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.UNSAFE,
          "AERE-PQC-CFG-UNSAFE-10",
          "AERE PQC: aere.falcon.attachMaxSeals "
              + parsed
              + " is below 1. Refusing to start: a cap of zero produces an absent certificate, not "
              + "a cheaper one. To stop writing certificates, unset aere.falcon.attachBlock.");
    }
    return OptionalInt.of(parsed);
  }

  /**
   * Whether the pre-activation assembler should write a certificate into THIS block's header.
   *
   * <p>Counted from {@code attachBlock} so that every node in the fleet picks the same heights
   * without any agreement protocol: the two inputs are a configured constant and the block number.
   * Nodes with different intervals disagree about which blocks carry a certificate, and that is
   * harmless below the activation height for the reason given on {@link #attachInterval()}.
   *
   * @param blockNumber the height being sealed
   * @return true if a certificate should be written at this height
   */
  public boolean attachesCertificateAt(final long blockNumber) {
    return attachmentArmed(blockNumber) && isAttachHeight(blockNumber, attachBlock, attachInterval());
  }

  /**
   * The height arithmetic of {@link #attachesCertificateAt}, with no dependency on instance state.
   *
   * <p>Kept separate and package-private so it can be measured on its own. The surrounding gate
   * needs a fully constructed node with a loaded registry, a signing key and an armed attachment
   * height, which is a great deal of scaffolding around one modulo; a proof that has to build all
   * of that in order to ask "is 12,900,100 an attachment height" ends up measuring the scaffolding.
   *
   * @param blockNumber the height being sealed
   * @param from the configured attachment height
   * @param every the configured interval, or empty for every block
   * @return true if a certificate belongs at this height
   */
  static boolean isAttachHeight(final long blockNumber, final long from, final OptionalInt every) {
    if (blockNumber < from) {
      return false;
    }
    if (every.isEmpty()) {
      return true;
    }
    return (blockNumber - from) % every.getAsInt() == 0;
  }

  /**
   * Minimum number of blocks by which the attachment height must lead this node's chain head at
   * startup. Configurable via {@code aere.falcon.minAttachFutureMargin} /
   * {@code AERE_FALCON_MIN_ATTACH_FUTURE_MARGIN}; a malformed or negative value aborts startup
   * rather than silently reverting to the default, so an operator can never believe a margin is in
   * force when it is not.
   *
   * @return the required margin in blocks
   */
  public long minAttachFutureMargin() {
    final String v =
        resolve("aere.falcon.minAttachFutureMargin", "AERE_FALCON_MIN_ATTACH_FUTURE_MARGIN");
    if (v == null) {
      return DEFAULT_MIN_ATTACH_FUTURE_MARGIN;
    }
    final long parsed;
    try {
      parsed = Long.parseLong(v.trim());
    } catch (final NumberFormatException e) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-06",
          "AERE PQC: aere.falcon.minAttachFutureMargin is set to a MALFORMED value '"
              + v
              + "' (not an integer number of blocks). Refusing to start: a safety margin that "
              + "silently reverted to its default would leave the operator believing a margin is in "
              + "force when it is not.");
    }
    if (parsed < 0) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-SYNTAX-06",
          "AERE PQC: aere.falcon.minAttachFutureMargin '"
              + v
              + "' is negative. Refusing to start.");
    }
    return parsed;
  }

  /**
   * Outcome of the chain-relative startup guard.
   *
   * @return the gate state, NOT_CHECKED until the guard has run
   */
  public ChainRelativeGateState chainRelativeState() {
    return chainRelativeState;
  }

  // ---- AERE A8 (2026-08-01): BIND THE REGISTRY TO CONSENSUS ----

  /**
   * A8 GUARD: refuse to start when the Falcon registry this node loaded is not the one the chain
   * requires at this height.
   *
   * <p>THE DEFECT, read out of the constructor above and not guessed at. The registry that answers
   * "which Falcon public key is validator index i" can come from {@code aere.falcon.registry}, a
   * plain local properties file with no binding to anything. Two nodes handed two different files
   * disagree about who index i is, so one and the same certificate verifies on one node and fails on
   * the other. That splits the network with no attacker in it. The two anchored sources do check a
   * hash, but their fail-closed action is to leave the registry EMPTY and log; the process still
   * STARTS, so a node can run for days as a validator that can verify nothing and report itself
   * healthy while doing it.
   *
   * <p>WHAT THIS GUARD DOES. It re-reads the registry file this node actually used, computes its
   * canonical hash, and compares it against {@code config.pqRegistryHash} in genesis, which is a
   * height-indexed schedule. Below the first scheduled height nothing is enforced, so the roughly
   * 11.8 million blocks already on chain 2800 are untouched. At and above it, a mismatch throws and
   * the node does not start; the refusal names the hash expected, the hash found, the file, the
   * source kind and a fingerprint per registry row.
   *
   * <p>Call this from the same place as {@link #verifyAttachHeightAgainstChainHeadOrAbort}: after a
   * chain head exists and before the network and the QBFT state machine are started, so a refusal is
   * a clean refusal to start rather than a mid-flight abort.
   *
   * <p>The genesis file is located from {@code aere.pq.genesis} / {@code AERE_PQ_GENESIS}, falling
   * back to {@code aere.falcon.genesis} / {@code AERE_FALCON_GENESIS}. When neither is set there is
   * no schedule to read, nothing is enforced, and that fact is logged at WARN rather than passed
   * over: a binding everybody believes is on and is not is worse than no binding at all.
   *
   * @param chainHeadNumber this node's local chain head at startup
   * @param chainId the chain id, which is part of the canonical pre-image
   * @return the gate state
   * @throws PqRegistryHash.RegistryConfigException when a binding is active and is not satisfied
   */
  public PqRegistryHash.GateState verifyRegistryBindingOrAbort(
      final long chainHeadNumber, final long chainId) {

    final String genesisForSchedule =
        resolve("aere.pq.genesis", "AERE_PQ_GENESIS") != null
            ? resolve("aere.pq.genesis", "AERE_PQ_GENESIS")
            : resolve("aere.falcon.genesis", "AERE_FALCON_GENESIS");

    final PqRegistryHash.Schedule schedule;
    if (genesisForSchedule == null) {
      LOG.warn(
          "AERE PQC A8: no genesis file is reachable to read config.pqRegistryHash from (neither "
              + "aere.pq.genesis nor aere.falcon.genesis is set), so the Falcon registry on this "
              + "node is NOT bound to consensus. The registry in use is {} ({}). Two nodes holding "
              + "different registry files would disagree about which public key validator index i "
              + "has, and the same certificate would verify on one and fail on the other.",
          registrySourcePath == null ? "(none)" : registrySourcePath,
          registrySourceKind);
      schedule = PqRegistryHash.emptySchedule();
    } else {
      schedule = PqRegistryHash.loadScheduleFromGenesis(Paths.get(genesisForSchedule));
    }

    return verifyRegistryBindingOrAbort(chainHeadNumber, chainId, schedule);
  }

  /**
   * AERE A8, the form the caller should actually use: verify the registry binding against a
   * schedule that came from the genesis configuration BESU ITSELF PARSED AND BOOTED WITH.
   *
   * <p>WHY THIS OVERLOAD EXISTS, and it is not tidiness. The single-argument form above reads
   * {@code config.pqRegistryHash} out of a genesis FILE whose path comes from a system property.
   * That is a local file named by local configuration, which is the exact shape of the defect this
   * guard was written to close. A node pointed at a stale copy of genesis would enforce a stale
   * binding, or none, and would say nothing. Handing the schedule down from {@code
   * GenesisConfigOptions} removes the second file entirely: the value enforced is read out of the
   * same genesis object that produced this node's genesis hash, so a node that disagrees about the
   * schedule already disagrees about the chain and is not on it.
   *
   * @param chainHeadNumber this node's local chain head at startup
   * @param chainId the chain id, which is part of the canonical pre-image
   * @param schedule the schedule parsed from the booted genesis configuration
   * @return the gate state
   * @throws PqRegistryHash.RegistryConfigException when a binding is active and is not satisfied
   */
  public PqRegistryHash.GateState verifyRegistryBindingOrAbort(
      final long chainHeadNumber, final long chainId, final PqRegistryHash.Schedule schedule) {

    PqRegistryHash.Registry loaded = null;
    if (registrySourcePath != null) {
      loaded = PqRegistryHash.loadAuto(Paths.get(registrySourcePath));
    }

    // D-081: build the height-resolved set BEFORE anything is published, from the registry this
    // node signs with plus every registry named in the history list. With no history configured the
    // set holds exactly the one registry and every answer below is what it was before D-081.
    //
    // AERE D-A (2026-08-06). THIS BLOCK USED TO SIT 41 LINES LOWER, AND THAT WAS THE DEFECT. The
    // startup guard below was handed the single primary registry and threw
    // AERE-PQC-REG-MISMATCH-01 before this code ever ran, so a node holding exactly the right files
    // - the post-rotation registry as its own, the pre-rotation one as history - refused to start
    // with a correct configuration. Re-confirmed 2026-08-06 with head at 2554. Consequence: after
    // the first rotation, no node could be restarted without hand intervention.
    //
    // MOVING IT UP ADDS NO WORK ON AN UNCONFIGURED NODE: resolve() returns null, and
    // parseRegistryPaths(null) returns an empty list, so nothing is opened that was not opened
    // before. On chain 2800 the schedule is empty, buildSet's loop has zero iterations, and this
    // whole block costs one map lookup.
    final List<PqRegistryHash.Registry> held = new ArrayList<>();
    held.add(loaded);
    final String history = resolve(PROPERTY_REGISTRY_HISTORY, "AERE_FALCON_REGISTRY_HISTORY");
    for (final java.nio.file.Path p : PqRegistryHash.parseRegistryPaths(history)) {
      held.add(PqRegistryHash.loadAuto(p));
    }
    final PqRegistryHash.RegistrySet set = PqRegistryHash.buildSet(schedule, held, chainId);

    PqRegistryHash.GateState state;
    try {
      state = PqRegistryHash.verifyOrAbort(schedule, set, chainHeadNumber, chainId);
      requireAnchorHeightIsASignedHeightOrAbort(schedule, set);
    } catch (final PqRegistryHash.RegistryConfigException e) {
      // AERE OPTIUNI-URGENTA (2026-08-02): THE WAY BACK, and the only one that does not need a
      // build. Without it, a registry file that is wrong in one byte takes down every node it was
      // pushed to, and the documented recovery was to edit a unit file or rebuild. With it, the
      // recovery is a restart with one flag - and the node spends the whole time it runs saying, at
      // every height, that it is running unverified.
      //
      // NOT bypassed here, deliberately: AERE-PQC-REG-ARM-01, the refusal to arm over a registry
      // with no validator addresses. That refusal is not a configuration mismatch, it is a
      // guarantee that the fleet is about to halt at the activation height, and starting anyway
      // would only move the halt a few blocks later. The way out of THAT one is to disarm the
      // anchor, which is a different option and is why there are three and not one.
      if (!registryMismatchAllow) {
        throw e;
      }
      registryOverrideEngaged = true;
      LOG.error(
          "AERE PQC EMERGENCY [AERE-PQC-REG-UNSAFE-01]: STARTING ANYWAY WITH AN UNVERIFIED FALCON "
              + "REGISTRY. The A8 registry-binding guard REFUSED this node ({}), and {} is set, so "
              + "the refusal has been overridden BY EXPLICIT OPERATOR REQUEST. What that means, "
              + "stated plainly: from the first height at which genesis requires a registry hash, "
              + "this node cannot correctly decide whether a header's Falcon certificate is valid, "
              + "and it will import those headers anyway. It is NOT a validating node for the "
              + "post-quantum layer while this is set. WHAT TO DO: install the registry whose hash "
              + "genesis names and restart WITHOUT this option. The refusal that was overridden "
              + "follows in full.\n{}",
          e.code(),
          PROPERTY_REGISTRY_MISMATCH_ALLOW,
          e.getMessage());
      state = PqRegistryHash.GateState.OVERRIDDEN_UNSAFE;
    }
    if (schedule.enforced() && !set.coversWholeSchedule()) {
      // NOT a refusal here, and the reason is measured, not aesthetic. This method is also the
      // path a node takes when it is being started BELOW the first scheduled height, where nothing
      // is enforced yet and an operator legitimately holds only one file. The per-block rule
      // refuses at exactly the heights that are uncovered, which is the narrowest fail-closed
      // action that still names the problem. What must never happen is silence.
      LOG.error(
          "AERE PQC D-081: this node holds {} registry file(s) and the chain's pqRegistryHash "
              + "schedule has {} entr(ies), of which the heights {} are covered by NOTHING this "
              + "node holds. Every header at or after such a height will be REFUSED, and a node "
              + "syncing from genesis will stop there. Name the missing registry file(s) in {} "
              + "(comma-separated). The list is never pruned: one file per rotation the chain has "
              + "ever performed, kept forever, because a node acquiring history has to verify every "
              + "block that was ever produced.",
          set.count(),
          schedule.entries().size(),
          set.uncoveredEntryBlocks(),
          PROPERTY_REGISTRY_HISTORY);
    }
    this.registryBindingState = state;
    // Publish the inputs the per-block half needs. Order matters: the schedule is written LAST, and
    // registryBindingSatisfiedAt() reads it FIRST and returns true when it is null, so a rule that
    // runs while this is being assembled sees "inert" and never sees a half-built gate.
    this.registryBindingLoaded = loaded;
    this.registryBindingSet = set;
    this.historicalKeys.clear();
    this.registryBindingChainId = chainId;
    this.registryBindingSchedule = schedule;
    return state;
  }

  /**
   * AERE D-B (2026-08-06), THE LOCAL HALF. The height this node ARMS at must be a height the fleet
   * actually signed a registry for.
   *
   * <p>WHY THIS CANNOT BE THE SAME KIND OF GUARD AS THE ONE ABOVE, and the difference is the whole
   * honest limitation of D-B. {@code aere.pq.anchorBlock} is a SYSTEM PROPERTY, set per node through
   * {@code BESU_OPTS}. It is in no genesis. Nothing in the document the validators hold
   * byte-identically constrains it. So the agreement of the nodes on an arming height CANNOT BE
   * ENFORCED by any code that runs on one node - it can only be DETECTED locally, and that is what
   * this does. Enforcement would require the height to move into genesis, which is a change to the
   * chain's configuration and not to this class. That is written here as a limitation, not as a
   * to-do, because a reader must not mistake this for a consensus rule.
   *
   * <p>WHAT IT COMPARES. The arming height A against the {@code block} values of
   * {@code config.pqRegistryHash}. A registry row's possession proof and validator claim both sign
   * the bind height; the schedule entry that puts a registry in force names the same number (that is
   * {@code AERE-PQC-REG-BIND-08}, enforced above). If A is not one of those heights, the moment at
   * which certificates begin to carry weight is a number no validator ever put a signature on.
   * Measured 2026-08-06 on a network of seven with A moved from 40 to 70: seven of seven started,
   * head reached 95, agreement 7 of 7, zero refusals.
   *
   * <p>WHY IT CANNOT FIRE ON CHAIN 2800 OR ON ANY NODE RUNNING TODAY. Three independent gates, any
   * one of which returns first: the anchor is not armed ({@code aere.pq.anchorBlock} unset, so
   * {@code anchorArmedFrom()} is {@link Long#MAX_VALUE}); {@code config.pqRegistryHash} is in no
   * genesis this fleet runs, so the schedule is not enforced; and the held registry is v1, carrying
   * no signatures over any height at all.
   *
   * @param schedule the schedule parsed from the booted genesis
   * @param set the registries this node holds
   * @throws PqRegistryHash.RegistryConfigException with {@code AERE-PQC-REG-BIND-09}
   */
  private void requireAnchorHeightIsASignedHeightOrAbort(
      final PqRegistryHash.Schedule schedule, final PqRegistryHash.RegistrySet set) {
    final long armedFrom = anchorArmedFrom();
    if (armedFrom == Long.MAX_VALUE || !schedule.enforced()) {
      return;
    }
    final PqRegistryHash.Registry primary = set.primary();
    if (primary == null || !primary.proofBound()) {
      // Nothing here signed a height. A v1 registry on an armed node is already refused, louder and
      // for a better reason, by AERE-PQC-REG-ARM-02 in the constructor; this must not take that
      // message over.
      return;
    }
    for (final PqRegistryHash.ScheduleEntry e : schedule.entries()) {
      if (e.block() == armedFrom) {
        return;
      }
    }
    final StringBuilder heights = new StringBuilder();
    for (final PqRegistryHash.ScheduleEntry e : schedule.entries()) {
      if (heights.length() > 0) {
        heights.append(", ");
      }
      heights.append(e.block());
    }
    throw new PqRegistryHash.RegistryConfigException(
        "AERE-PQC-REG-BIND-09",
        "AERE PQC D-B: REFUSING TO START - this node arms at a height no validator signed for.\n"
            + "  FIELD:  aere.pq.anchorBlock (system property, per node, read through "
            + "PqAnchorConfig) versus the 'block' values of config.pqRegistryHash in genesis ("
            + schedule.source()
            + ").\n"
            + "  READ:      aere.pq.anchorBlock = "
            + armedFrom
            + "\n"
            + "             config.pqRegistryHash heights = ["
            + heights
            + "]\n"
            + "  EXPECTED:  the arming height is ONE of those heights. Every row of the registry "
            + "carries a Falcon possession proof and an ECDSA claim by that validator's own "
            + "consensus key, and both signatures cover a single bind height. From the arming "
            + "height a header's Falcon certificate carries consensus weight; if that height is not "
            + "one the fleet signed, the day the chain starts enforcing post-quantum seals is a "
            + "number one operator typed.\n"
            + "  WHY NOTHING ELSE CATCHES IT: aere.pq.anchorBlock is not in genesis. It is not in "
            + "the document every node holds identically, so no node can hold another node to "
            + "it. This refusal is DETECTION on this node only. Two nodes with different "
            + "aere.pq.anchorBlock still do not disagree about a header until the lower of the two "
            + "heights, and this guard cannot see the other node's value.\n"
            + "  WHAT TO DO: EITHER set aere.pq.anchorBlock to one of the heights above, on every "
            + "node and in the same change - a node armed alone validates differently from "
            + "the rest. OR, if the activation day genuinely moved, re-run the key ceremony for the "
            + "new height, put the re-signed registry's NEW hash in config.pqRegistryHash at that "
            + "height, and roll it to the whole fleet. Moving the day is 14 signatures. It is "
            + "supposed to be.\n"
            + "  CHECK THE WHOLE FLEET BEFORE RESTARTING ANYTHING: this property is per node and "
            + "is in no genesis, so two nodes can disagree about it silently. Compare it across "
            + "every validator and treat a split state as a fault, not as a detail.");
  }

  /**
   * AERE A8, the PER-BLOCK half: does the registry this node is running on satisfy the binding the
   * chain requires AT THIS HEIGHT? Never throws.
   *
   * <p>WHY A STARTUP GUARD IS NOT ENOUGH, measured as a gap and not assumed. The startup guard
   * answers the question once, against the chain head that existed at startup. A node that is
   * already running when a ROTATION height in the schedule passes underneath it is never asked
   * again: it keeps validating with a registry the chain has moved off, and it keeps reporting
   * itself healthy while doing it. That is the same failure mode A8 was opened for, arriving by a
   * different door. With a schedule of one entry the two guards are equivalent; with two or more,
   * only this one covers the interval after the second entry.
   *
   * <p>WHAT IT DOES ON MISMATCH. It returns false, and the header rule that calls it refuses the
   * header. That is deliberate and it is fail-closed: a node whose registry no longer matches what
   * the chain requires cannot verify the certificates in the headers it is being offered, so
   * importing them would mean asserting a check it did not perform. It stops instead, loudly, at
   * the first header past the rotation. It does NOT touch proposer selection or finality.
   *
   * @param blockNumber the height of the header being validated
   * @return true when no binding is active at that height, or the registry satisfies it
   */
  public boolean registryBindingSatisfiedAt(final long blockNumber) {
    final PqRegistryHash.Schedule schedule = this.registryBindingSchedule;
    if (schedule == null) {
      return true; // guard never ran on this node: inert, exactly as before this change
    }
    final Optional<PqRegistryHash.ScheduleEntry> required =
        PqRegistryHash.requiredHashAt(schedule, blockNumber);
    if (required.isEmpty()) {
      return true; // below the first scheduled height: the 11.8 million existing blocks are untouched
    }
    final PqRegistryHash.Registry loaded = this.registryBindingLoaded;
    // D-081: ask the whole scheduled history, not only the entry in force at the head. Before this
    // change a node held one registry, so one rotation left NO configuration that satisfied both
    // the pre-rotation interval and the head, and the chain became permanently unjoinable.
    final boolean ok =
        PqRegistryHash.matchesAt(
            schedule, this.registryBindingSet, blockNumber, this.registryBindingChainId);
    if (!ok) {
      // AERE OPTIUNI-URGENTA: the per-block half of the bypass. It has to consult the ARMED flag
      // and not only the ENGAGED one, because the case this rule exists for is precisely the one
      // the startup guard never saw: a rotation height passing underneath a node that started
      // clean. In that case nothing was overridden at startup and there is nothing engaged yet.
      if (registryMismatchAllow) {
        registryOverrideEngaged = true;
        shoutRegistryOverrideUnsafe(blockNumber, required.get(), loaded);
        return true;
      }
      shoutRegistryBindingMismatch(blockNumber, required.get(), loaded);
    }
    return ok;
  }

  /**
   * AERE OPTIUNI-URGENTA: is this node ACTUALLY running on a suppressed registry refusal?
   *
   * @return true once the bypass has suppressed a real refusal, at startup or on the block path
   */
  public boolean registryOverrideEngaged() {
    return registryOverrideEngaged;
  }

  /**
   * AERE OPTIUNI-URGENTA: has an operator armed the registry bypass on this node?
   *
   * @return true iff the bypass property or environment variable is set
   */
  public boolean registryMismatchAllowArmed() {
    return registryMismatchAllow;
  }

  /**
   * One complete ERROR line per height, for as long as the bypass carries weight. Bounded to one per
   * height for the same reason the refusal is: at a 0.5 s block period an unbounded line would bury
   * the first and most useful occurrence. Bounded per height is NOT bounded once: the mission for
   * this option was that the node shouts at EVERY block, and one line per height is what "every
   * block" means on a path that is asked about a height more than once.
   */
  private void shoutRegistryOverrideUnsafe(
      final long blockNumber,
      final PqRegistryHash.ScheduleEntry required,
      final PqRegistryHash.Registry loaded) {
    if (registryOverrideLastShout.getAndSet(blockNumber) == blockNumber) {
      return;
    }
    LOG.error(
        "AERE PQC EMERGENCY [AERE-PQC-REG-UNSAFE-02]: height {} ACCEPTED UNVERIFIED. This chain "
            + "requires registry hash {} from height {}, the registry this node holds hashes to {}, "
            + "and the header was imported anyway because {} is set. This node is NOT checking the "
            + "post-quantum certificates in the headers it accepts. Registry in use: {} ({}, {} "
            + "entries, address-bound={}). WHAT TO DO: install the registry whose hash is {} and "
            + "restart WITHOUT the bypass. THIS LINE REPEATS AT EVERY HEIGHT, BY DESIGN.",
        blockNumber,
        required.hash(),
        required.block(),
        // A8: this used to print hashV1 next to `required.hash()`, which is computed with hashFor.
        // Two numbers set side by side to be compared, but computed differently: for a registry
        // that carries proofs the two can NEVER match, and the message sends the operator hunting
        // for the defect where it is not. Measured on a fleet of seven on 2026-08-06.
        loaded == null
            ? "(no registry loaded)"
            : PqRegistryHash.hashFor(loaded, registryBindingChainId),
        PROPERTY_REGISTRY_MISMATCH_ALLOW,
        loaded == null ? "(none)" : loaded.sourcePath(),
        loaded == null ? "(none)" : loaded.kind(),
        loaded == null ? 0 : loaded.count(),
        loaded != null && loaded.addressBound(),
        required.hash());
  }

  /**
   * One loud, complete line per height, at most. Bounded because this sits on the header path and a
   * mismatched node is offered a header roughly twice a second; an unbounded log would bury the
   * first and most useful occurrence.
   */
  private void shoutRegistryBindingMismatch(
      final long blockNumber,
      final PqRegistryHash.ScheduleEntry required,
      final PqRegistryHash.Registry loaded) {
    if (registryBindingLastShout.getAndSet(blockNumber) == blockNumber) {
      return;
    }
    LOG.error(
        "AERE PQC A8 [AERE-PQC-REG-BLOCK-01]: REFUSING header at height {} (fail-closed). The "
            + "chain requires registry hash {} from height {} (schedule source {}), and the "
            + "registry this node is running has hash {}. Registry in use: {} ({}), {} entries, "
            + "address-bound={}. WHY THIS FIRES NOW AND NOT AT STARTUP: this node started under an "
            + "earlier entry of the same schedule and a ROTATION height has passed underneath it. "
            + "The startup guard cannot see that; this rule can. WHAT TO DO: install the registry "
            + "whose hash is {} and restart. Per-row fingerprints of the registry in use: {}",
        blockNumber,
        required.hash(),
        required.block(),
        this.registryBindingSchedule == null ? "(none)" : this.registryBindingSchedule.source(),
        // A8, same reason as above: this is compared against required.hash(), which is computed
        // with hashFor.
        loaded == null ? "(no registry loaded)" : PqRegistryHash.hashFor(loaded, registryBindingChainId),
        loaded == null ? "(none)" : loaded.sourcePath(),
        loaded == null ? "(none)" : loaded.kind(),
        loaded == null ? 0 : loaded.count(),
        loaded != null && loaded.addressBound(),
        required.hash(),
        rowFingerprints(loaded));
  }

  private String rowFingerprints(final PqRegistryHash.Registry loaded) {
    if (loaded == null) {
      return "(none)";
    }
    final StringBuilder sb = new StringBuilder();
    for (int i = 0; i < loaded.count(); i++) {
      if (i > 0) {
        sb.append(' ');
      }
      sb.append('[').append(i).append(']').append(PqRegistryHash.fingerprint(loaded, i));
    }
    return sb.toString();
  }

  /**
   * Outcome of the A8 registry-binding guard.
   *
   * @return the gate state, or null when the guard has not run
   */
  public PqRegistryHash.GateState registryBindingState() {
    return registryBindingState;
  }

  /**
   * Parse a Falcon manifest JSON node ({@code count} plus {@code 0..N-1} entries) into {@code
   * outPub} / {@code outAddr} and return the keccak256 of the canonical pre-image, or {@code null}
   * on any failure.
   *
   * <p>Each entry is EITHER an address-bound object {@code {"addr": "0x..", "pk": "hex"}} (the
   * audit-fixed form that binds the Falcon key to a validator address) OR a bare pubkey hex string
   * (legacy, pubkey-only). A manifest must be uniformly one or the other; a mixed manifest is
   * rejected (fail-closed). The canonical pre-image is the concatenation, in ascending
   * validator-index order, of {@code addr(20) || pk} when address-bound, or {@code pk} when legacy.
   */
  private static String parseManifest(
      final JsonNode cfg, final Map<Integer, byte[]> outPub, final Map<Integer, Address> outAddr) {
    if (cfg == null || cfg.isMissingNode() || !cfg.has("count")) {
      return null;
    }
    final int count = cfg.get("count").asInt();
    if (count <= 0) {
      return null;
    }
    Boolean addressBoundMode = null; // decided by the first entry, then enforced uniformly
    for (int i = 0; i < count; i++) {
      final JsonNode e = cfg.get(Integer.toString(i));
      if (e == null) {
        return null;
      }
      final boolean bound = e.isObject();
      if (addressBoundMode == null) {
        addressBoundMode = bound;
      } else if (addressBoundMode != bound) {
        return null; // mixed manifest -> fail-closed
      }
      if (bound) {
        final JsonNode addrNode = e.get("addr");
        final JsonNode pkNode = e.get("pk");
        if (addrNode == null || !addrNode.isTextual() || pkNode == null || !pkNode.isTextual()) {
          return null;
        }
        final Address addr;
        try {
          addr = Address.fromHexString(addrNode.asText().trim());
        } catch (final RuntimeException ex) {
          return null;
        }
        if (addr == null) {
          return null;
        }
        outAddr.put(i, addr);
        outPub.put(i, Bytes.fromHexStringLenient(pkNode.asText().trim()).toArray());
      } else {
        if (!e.isTextual()) {
          return null;
        }
        outPub.put(i, Bytes.fromHexStringLenient(e.asText().trim()).toArray());
      }
    }
    final KeccakDigest kd = new KeccakDigest(256);
    for (int i = 0; i < count; i++) {
      if (Boolean.TRUE.equals(addressBoundMode)) {
        // Base Besu d2032017: Address extends BytesHolder (not a Tuweni Bytes), so obtain the raw
        // 20 address bytes via getBytes().toArray(). Byte-identical to the intended pre-image
        // (addr20 || pk). Reconciled during PQ-CONSENSUS-BUILDTEST-2026-07-18 (compiles clean).
        final byte[] a = outAddr.get(i).getBytes().toArray();
        kd.update(a, 0, a.length);
      }
      final byte[] h = outPub.get(i);
      kd.update(h, 0, h.length);
    }
    final byte[] digest = new byte[32];
    kd.doFinal(digest, 0);
    return Bytes.wrap(digest).toUnprefixedHexString();
  }

  /**
   * Load the STAGE-2 late-anchor manifest file (a bare JSON object {@code {"count": N, "0": {...},
   * ...}}) into a PENDING pubkey + address map. The registry is NOT populated here; activation
   * happens only via {@link #activateLateAnchor} once the on-chain anchor contract has been
   * observed.
   *
   * @param manifestPath path to the manifest JSON file
   * @param pend out-param pending pubkey map
   * @param pendAddr out-param pending validator-address map
   * @return keccak256(canonical manifest) 64-hex no 0x, or null on any failure
   */
  private static String loadPendingLateManifest(
      final String manifestPath,
      final Map<Integer, FalconPublicKeyParameters> pend,
      final Map<Integer, Address> pendAddr) {
    try {
      final byte[] raw = Files.readAllBytes(Paths.get(manifestPath));
      final JsonNode root = new ObjectMapper().readTree(raw);
      final Map<Integer, byte[]> pub = new HashMap<>();
      final Map<Integer, Address> addr = new HashMap<>();
      final String computed = parseManifest(root, pub, addr);
      if (computed == null) {
        return null;
      }
      for (final Map.Entry<Integer, byte[]> e : pub.entrySet()) {
        pend.put(
            e.getKey(), new FalconPublicKeyParameters(FalconParameters.falcon_512, e.getValue()));
      }
      pendAddr.putAll(addr);
      return computed;
    } catch (final Exception e) {
      LOG.error(
          "AERE PQC: failed to parse late-anchor manifest {}: {} (fail-closed).",
          manifestPath,
          e.toString());
      return null;
    }
  }

  /**
   * Load the validator-to-Falcon-pubkey registry from a GENESIS-ANCHORED manifest and verify it
   * against the on-chain-committed manifest hash.
   *
   * <p>Fail-CLOSED: if the manifest is absent, malformed, or its keccak256 does not equal the
   * on-chain anchor (i.e. a tampered pubkey or address), the registry is left EMPTY and {@code
   * null} is returned. With an empty registry every Falcon seal fails to verify, so a post-fork
   * BLOCKING chain rejects the block - a manifest tamper is therefore detected and cannot be
   * silently accepted.
   *
   * @param genesisPath path to the genesis file
   * @param reg out-param registry map to populate on success
   * @param regAddr out-param validator-address map to populate on success
   * @return the verified manifest hash (64-hex, no 0x) on success, or {@code null} on any failure
   */
  private static String loadGenesisAnchoredRegistry(
      final String genesisPath,
      final Map<Integer, FalconPublicKeyParameters> reg,
      final Map<Integer, Address> regAddr) {
    try {
      final byte[] raw = Files.readAllBytes(Paths.get(genesisPath));
      final JsonNode root = new ObjectMapper().readTree(raw);
      final JsonNode cfg = root.path("config").path("aereFalconRegistry");
      final Map<Integer, byte[]> pub = new HashMap<>();
      final Map<Integer, Address> addr = new HashMap<>();
      final String computed = parseManifest(cfg, pub, addr);
      if (computed == null) {
        LOG.error(
            "AERE PQC: genesis {} has no valid config.aereFalconRegistry manifest; registry EMPTY "
                + "(fail-closed).",
            genesisPath);
        return null;
      }

      final String anchored = readAnchoredHash(root);
      if (anchored == null) {
        LOG.error(
            "AERE PQC: genesis {} has no on-chain anchored manifest hash at alloc 0x{} slot 0; "
                + "registry EMPTY (fail-closed).",
            genesisPath,
            ANCHOR_ADDRESS);
        return null;
      }
      if (!computed.equalsIgnoreCase(anchored)) {
        LOG.error(
            "AERE PQC: GENESIS MANIFEST TAMPER DETECTED - keccak256(manifest)=0x{} != "
                + "genesis-anchored hash 0x{} (alloc 0x{} slot 0). Registry REJECTED / EMPTY "
                + "(fail-closed); post-fork blocks will not verify.",
            computed,
            anchored,
            ANCHOR_ADDRESS);
        return null;
      }

      for (final Map.Entry<Integer, byte[]> e : pub.entrySet()) {
        reg.put(
            e.getKey(), new FalconPublicKeyParameters(FalconParameters.falcon_512, e.getValue()));
      }
      regAddr.putAll(addr);
      LOG.info(
          "AERE PQC: loaded GENESIS-ANCHORED Falcon registry ({} entries, address-bound={}) from "
              + "{}; manifestHash=0x{} MATCHES on-chain anchor (alloc 0x{} slot 0, committed in the "
              + "genesis stateRoot / block hash). Registry is immutable from genesis.",
          reg.size(),
          !regAddr.isEmpty() && regAddr.size() == reg.size(),
          genesisPath,
          computed,
          ANCHOR_ADDRESS);
      return computed;
    } catch (final Exception e) {
      LOG.error(
          "AERE PQC: failed to load genesis-anchored Falcon registry from {}: {} "
              + "(registry EMPTY, fail-closed).",
          genesisPath,
          e.toString());
      return null;
    }
  }

  /** Read the anchored manifest hash from genesis alloc[ANCHOR].storage[slot0]; null if absent. */
  private static String readAnchoredHash(final JsonNode root) {
    final JsonNode alloc = root.path("alloc");
    if (alloc.isMissingNode()) {
      return null;
    }
    final Iterator<Map.Entry<String, JsonNode>> it = alloc.fields();
    while (it.hasNext()) {
      final Map.Entry<String, JsonNode> en = it.next();
      if (!norm(en.getKey(), 40).equals(ANCHOR_ADDRESS)) {
        continue;
      }
      final JsonNode storage = en.getValue().path("storage");
      if (storage.isMissingNode()) {
        return null;
      }
      final Iterator<Map.Entry<String, JsonNode>> sit = storage.fields();
      while (sit.hasNext()) {
        final Map.Entry<String, JsonNode> entry = sit.next();
        if (norm(entry.getKey(), 64).equals(ANCHOR_SLOT)) {
          return norm(entry.getValue().asText(), 64);
        }
      }
    }
    return null;
  }

  /** Normalise a hex string: strip 0x, lower-case, left-pad with zeros to {@code width} chars. */
  private static String norm(final String hex, final int width) {
    String s = hex == null ? "" : hex.trim();
    if (s.startsWith("0x") || s.startsWith("0X")) {
      s = s.substring(2);
    }
    s = s.toLowerCase(Locale.ROOT);
    final StringBuilder b = new StringBuilder();
    for (int i = s.length(); i < width; i++) {
      b.append('0');
    }
    b.append(s);
    return b.toString();
  }

  /**
   * Process-wide lazy singleton.
   *
   * @return the shared instance
   */
  public static FalconSealSupport instance() {
    if (instance == null) {
      synchronized (FalconSealSupport.class) {
        if (instance == null) {
          instance = new FalconSealSupport();
        }
      }
    }
    return instance;
  }

  /**
   * D-177 (2026-08-28): every legacy {@code aere.falcon.*} switch now has a first-class
   * algorithm-neutral twin, {@code aere.pq.sig.*} (env {@code AERE_PQ_SIG_*}). The protocol
   * surface an operator touches must not name a primitive: the founder's next step is the
   * Falcon+SPHINCS+ hybrid, and a second algorithm must not mean a second set of sixteen
   * parallel switches. Precedence, and why it is shaped this way:
   *
   * <ul>
   *   <li>the NEUTRAL name wins when only it is set - new fleets never need the legacy name;
   *   <li>the LEGACY name still works alone - the live fleet keeps running untouched;
   *   <li>both set to the SAME value is fine - that is what a migration window looks like;
   *   <li>both set to DIFFERENT values REFUSES to start. A node that silently prefers one
   *       spelling turns a typo into a consensus divergence, and on 2026-08-09 a silent
   *       property rewrite already cost this fleet a live fork for two days.
   * </ul>
   */
  static String resolve(final String sysProp, final String envVar) {
    final String neutralProp =
        sysProp.startsWith("aere.falcon.")
            ? "aere.pq.sig." + sysProp.substring("aere.falcon.".length())
            : null;
    final String neutralEnv =
        envVar.startsWith("AERE_FALCON_")
            ? "AERE_PQ_SIG_" + envVar.substring("AERE_FALCON_".length())
            : null;
    final String neutral = firstNonBlank(
        neutralProp == null ? null : System.getProperty(neutralProp),
        neutralEnv == null ? null : System.getenv(neutralEnv));
    final String legacy = firstNonBlank(System.getProperty(sysProp), System.getenv(envVar));
    if (neutral != null && legacy != null && !neutral.trim().equals(legacy.trim())) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-CFG-DUAL-NAME-01",
          "AERE PQC: "
              + neutralProp
              + " and its legacy twin "
              + sysProp
              + " are BOTH set, to DIFFERENT values ('"
              + neutral
              + "' vs '"
              + legacy
              + "'). Refusing to start: a node that silently prefers one spelling turns a typo "
              + "into a consensus divergence. Set exactly one, or both to the same value.");
    }
    return neutral != null ? neutral : legacy;
  }

  private static String firstNonBlank(final String a, final String b) {
    if (a != null && !a.isBlank()) {
      return a;
    }
    if (b != null && !b.isBlank()) {
      return b;
    }
    return null;
  }

  // ---- STAGE-2 LATE-ANCHOR API ----

  /**
   * Whether a late-anchor manifest is configured, parsed, and still awaiting on-chain activation.
   * Returns false once activated, terminally failed, or when late-anchor mode is not configured.
   *
   * @return true iff consensus code should keep looking for the on-chain anchor contract
   */
  public boolean lateAnchorPending() {
    return anchorContractAddress != null && !lateActivated && !lateFailed;
  }

  /**
   * The configured on-chain anchor contract address for the late-anchor registry source.
   *
   * @return the 0x-hex contract address, or null when late-anchor mode is not configured
   */
  public String anchorAddress() {
    return anchorContractAddress;
  }

  /**
   * Whether the registry has been activated from the late-anchor (contract-anchored) source.
   *
   * @return true iff late-anchor activation succeeded
   */
  public boolean lateAnchored() {
    return lateActivated;
  }

  /**
   * Whether the late anchor is TERMINALLY FAILED, i.e. an on-chain anchor was observed and its hash
   * did NOT match the local manifest (tamper, or a wrong manifest shipped to this node).
   *
   * <p>AERE FIX-OPRIRE-CONSENS (c): this is the state the old code had no way to express. {@link
   * #lateAnchorPending()} returns false both while a legitimate anchor has simply not landed yet AND
   * after a tampered anchor was rejected, and the validation rule keyed BLOCKING off {@code
   * genesisAnchored() || lateAnchored()} alone. A tampered anchor therefore silently degraded the
   * whole PQC layer to LOG-ONLY: it failed OPEN. PENDING and terminally FAILED are now distinct, and
   * the rule fails CLOSED on FAILED.
   *
   * @return true iff a manifest/anchor mismatch was detected and the registry is permanently empty
   */
  public boolean lateAnchorFailed() {
    return lateFailed;
  }

  /**
   * STAGE-2: activate the pending late-anchor registry against the manifest hash observed in the
   * anchor contract's storage slot 0 in the chain's world state.
   *
   * <p>Idempotent and fail-closed: on a hash match the pending manifest becomes the live registry;
   * on a mismatch the registry stays EMPTY and the late-anchor path is terminally failed (so a
   * post-fork BLOCKING chain rejects blocks rather than accepting an unverified manifest).
   *
   * @param onChainHash the 32-byte hash read from the anchor contract's slot 0 (hex, 0x optional)
   * @return true iff the registry is (now) activated from the late anchor
   */
  public synchronized boolean activateLateAnchor(final String onChainHash) {
    if (lateActivated) {
      return true;
    }
    if (lateFailed || anchorContractAddress == null || pendingLateHash == null) {
      return false;
    }
    final String observed = norm(onChainHash, 64);
    if (!pendingLateHash.equalsIgnoreCase(observed)) {
      LOG.error(
          "AERE PQC: LATE-ANCHOR MANIFEST TAMPER DETECTED - keccak256(local manifest)=0x{} != "
              + "on-chain anchor 0x{} at contract {} slot 0. Registry REJECTED / EMPTY "
              + "(fail-closed); post-fork blocks will not verify.",
          pendingLateHash,
          observed,
          anchorContractAddress);
      lateFailed = true;
      return false;
    }
    registry.putAll(pendingLate);
    if (pendingLateAddresses != null) {
      indexToAddress.putAll(pendingLateAddresses);
    }
    manifestHash = pendingLateHash;
    lateActivated = true;
    LOG.info(
        "AERE PQC: LATE-ANCHOR ACTIVATED - Falcon registry ({} entries, address-bound={}) is now "
            + "live; keccak256(manifest)=0x{} MATCHES the on-chain anchor at contract {} slot 0 "
            + "(readable via eth_getStorageAt). Hybrid PQC certificate can now be verified on an "
            + "already-live chain with NO re-genesis.",
        registry.size(),
        addressBound(),
        pendingLateHash,
        anchorContractAddress);
    return true;
  }

  /**
   * Whether this node holds a Falcon signing key and should attach a parallel seal.
   *
   * @return true if signing is enabled
   */
  public boolean signingEnabled() {
    return signingEnabled;
  }

  /**
   * AERE AIP-22 stage 3b-ii. The key this node signs with at a height, and the index it signs as.
   * Below H_k (and disarmed): the key of aere.falcon.key and its file index, exactly as before. From
   * H_k: the v3 row of the epoch in force whose Falcon key is the public key of one of this node's
   * keys (the base key or a next key); indices move between epochs, so the index is that row's. No
   * row carries any of this node's keys: null, so nothing is signed (the startup guard {@link
   * #verifyLocalKeysCoverV3EpochsOrAbort} refuses a validator that would end up there).
   */
  private LocalKey localAt(final long height) {
    if (!AerePqIdentity.keysFromV3(height)) {
      return localPrivateKey == null ? null : new LocalKey(localPrivateKey, localIndex);
    }
    final long bind =
        AerePqIdentity.epochAt(height).map(PqRegistryV3.Registry::bindHeight).orElse(-1L);
    return localByEpoch
        .computeIfAbsent(
            bind,
            b -> {
              final java.util.List<FalconPrivateKeyParameters> mine = new java.util.ArrayList<>();
              if (localPrivateKey != null) {
                mine.add(localPrivateKey);
              }
              mine.addAll(nextPrivateKeys);
              for (final FalconPrivateKeyParameters k : mine) {
                final java.util.Optional<Integer> i =
                    AerePqIdentity.v3IndexOfKey(height, "falcon-512", k.getPublicKey());
                if (i.isPresent()) {
                  return java.util.Optional.of(new LocalKey(k, i.get()));
                }
              }
              return java.util.Optional.empty();
            })
        .orElse(null);
  }

  /**
   * AERE AIP-22 stage 3b-ii. The registry index this node signs as at a height (the index of every
   * other scheme's seal of this node too: an SLH-DSA seal must sit at the index of its Falcon seal).
   *
   * @param height the height
   * @return the index, or -1 when this node holds no key of that height
   */
  public int localIndexAt(final long height) {
    final LocalKey lk = localAt(height);
    return lk == null ? -1 : lk.index();
  }

  /**
   * AERE AIP-22 stage 3b-ii, THE STARTUP GUARD of the local keys: in every v3 epoch from H_k in which
   * this node's identity is registered, this node must hold the Falcon key of its row, otherwise it
   * refuses to start. A validator whose rotated key is missing would sign nothing from the rotation
   * epoch on: mute, while every gate that asks "is it configured?" stays green (D-307).
   *
   * <p>AERE AIP-22 stage E, draft 10.9 "Key registration" (package E06, 2026-11-01): the guard no longer SKIPS a
   * validator whose node key resolves to no row. The own identity is the node key's id at the height ({@link
   * AerePqIdentity#local}, by the inherited link), so a node that holds the Falcon key of a row of an epoch while its
   * node key does not resolve to that row's id there (a row admitted without a link, a change of node key without a new
   * link, a link a newer epoch gave to another address) is a validator that does not recognize itself in the set: it
   * would emit nothing, or vote with no author, at every height of that epoch (the shape of D-307). Until this date the
   * loop went on in silence ({@code continue}); now it refuses to start ({@link #keyNext02Refusal}).
   *
   * @param thisNodeAddress this node's own validator (ECDSA) address
   */
  public void verifyLocalKeysCoverV3EpochsOrAbort(final Address thisNodeAddress) {
    final java.util.Optional<AerePqIdentity.Config> c = AerePqIdentity.installed();
    if (c.isEmpty() || c.get().keysFrom() == AerePqIdentity.NEVER || thisNodeAddress == null) {
      return;
    }
    final java.util.Optional<String> refusal =
        keyNext02Refusal(thisNodeAddress, c.get(), this::localIndexAt);
    if (refusal.isPresent()) {
      throw new IllegalStateException(refusal.get());
    }
    for (final PqRegistryV3.Registry e : c.get().epochs().tailMap(c.get().keysFrom(), true).values()) {
      final int index = localIndexAt(e.bindHeight());
      if (index >= 0) {
        LOG.info("AERE PQC: local Falcon key covers the v3 epoch bound at {} (index {}).", e.bindHeight(), index);
      }
    }
  }

  /**
   * AERE-PQC-KEY-NEXT-02 over every v3 epoch from H_k, without the instance (package E06, 2026-11-01): the loop of {@link
   * #verifyLocalKeysCoverV3EpochsOrAbort}, which the probes call on epochs they build.
   *
   * @param thisNodeAddress this node's own validator (ECDSA) address
   * @param c the installed identity configuration
   * @param localIndexAt the index of the row whose Falcon key this node holds at a height, or -1 ({@link #localIndexAt})
   * @return the first refusal, or empty
   */
  static java.util.Optional<String> keyNext02Refusal(
      final Address thisNodeAddress,
      final AerePqIdentity.Config c,
      final java.util.function.LongToIntFunction localIndexAt) {
    for (final PqRegistryV3.Registry e : c.epochs().tailMap(c.keysFrom(), true).values()) {
      final int index = localIndexAt.applyAsInt(e.bindHeight());
      final java.util.Optional<String> who = keyNext02IdentityRefusal(thisNodeAddress, c, e, index);
      if (who.isPresent()) {
        return who;
      }
      final Address me = AerePqIdentity.author(thisNodeAddress, e.bindHeight());
      if (e.rowOf(me.getBytes().toArrayUnsafe()).isPresent() && index < 0) {
        return java.util.Optional.of(
            "AERE-PQC-KEY-NEXT-02: REFUSING TO START. This node ("
                + thisNodeAddress
                + ", id "
                + me
                + ") is registered in the v3 epoch bound at "
                + e.bindHeight()
                + " but holds no Falcon key of its row there (aere.falcon.key / aere.falcon.keys.next);"
                + " from that height it would sign nothing.");
      }
    }
    return java.util.Optional.empty();
  }

  /**
   * AERE-PQC-KEY-NEXT-02, the part draft 10.9 adds (package E06, 2026-11-01): when this node holds the Falcon-512 key of a
   * row of the epoch (its configured index there), its node key must resolve, by the inherited link at the epoch's bind
   * height ({@link AerePqIdentity#author}), to that row's id; otherwise it refuses to start instead of skipping. Shared by
   * the Falcon guard and the hybrid guard ({@code HybridSealSupport.keyNext02Refusal}), so the two cannot diverge. A node
   * that holds no key of a row of the epoch is not judged here (a reader, or a validator the epoch removed).
   *
   * <p>THE SUCCESSOR OF A NODE-KEY CHANGE (derived 2026-11-01, written so it can be judged): the loop judges every epoch
   * from H_k, past ones included, as the coverage guard always has; a validator that changed its node key WITH a new
   * link (10.9 names the operation) holds its row's Falcon-512 key in the older epoch too, where the link still names its
   * OLD node key. Refusing there would refuse every legitimate node-key change for ever. So a mismatch in an epoch is
   * excused when a LATER installed epoch links this node key to that same id (this node is the row's successor node; the
   * older epoch is its predecessor's). Not excused: a row admitted without a link, a node-key change without a new link
   * (the inherited link names the old key), the old node key once a newer epoch linked the id to another address, a key
   * of one row with a node key linked to another row. A successor started BEFORE its link is in force does not recognize
   * itself until then (mute until that epoch binds): a liveness choice of the operator, not a safety one, and visible.
   *
   * @param thisNodeAddress this node's own validator (ECDSA) address
   * @param c the installed identity configuration (its later epochs are read for the successor's link)
   * @param epoch the v3 epoch
   * @param localIndex the index of the row of that epoch whose Falcon-512 key this node holds, or -1
   * @return the refusal, or empty
   */
  static java.util.Optional<String> keyNext02IdentityRefusal(
      final Address thisNodeAddress,
      final AerePqIdentity.Config c,
      final PqRegistryV3.Registry epoch,
      final int localIndex) {
    if (localIndex < 0) {
      return java.util.Optional.empty();
    }
    final long bind = epoch.bindHeight();
    final Address me = AerePqIdentity.author(thisNodeAddress, bind);
    final java.util.Optional<PqRegistryV3.Row> mine = epoch.rowOf(me.getBytes().toArrayUnsafe());
    if (mine.isPresent() && mine.get().index() == localIndex) {
      return java.util.Optional.empty();
    }
    final boolean known = localIndex < epoch.rows().size();
    final String rowId =
        known ? Address.wrap(Bytes.wrap(epoch.rows().get(localIndex).id())).toString() : "none (no such row)";
    if (known) {
      final byte[] id = epoch.rows().get(localIndex).id();
      for (final PqRegistryV3.Registry later : c.epochs().tailMap(bind, false).values()) {
        if (java.util.Arrays.equals(
            AerePqIdentity.author(thisNodeAddress, later.bindHeight()).getBytes().toArrayUnsafe(), id)) {
          return java.util.Optional.empty(); // the successor of a node-key change: its link binds later
        }
      }
    }
    return java.util.Optional.of(
        "AERE-PQC-KEY-NEXT-02: REFUSING TO START. This node holds the Falcon key of row "
            + localIndex
            + " (id "
            + rowId
            + ") of the v3 epoch bound at "
            + bind
            + ", but its node key "
            + thisNodeAddress
            + " does not resolve to that id there (it resolves to "
            + (mine.isPresent() ? "the id of row " + mine.get().index() : "no row: " + me)
            + "). Its own identity is the node key's id at the height, so it would not recognize itself in the set"
            + " (AIP-22 10.9, Key registration). Link the row to this node key (ecdsa) in an epoch at or below "
            + bind
            + ", or run the row with the node key it is linked to.");
  }

  /**
   * This node's validator index in the Falcon registry.
   *
   * @return the local validator index, or -1 if signing is disabled
   */
  public int localIndex() {
    return localIndex;
  }

  /**
   * Number of validators in the Falcon registry.
   *
   * @return the registry size
   */
  public int registrySize() {
    return registry.size();
  }

  // ---- AERE audit fix (AUD-CONSENSUS-1 / -2): address binding + eligible-signer set ----

  /**
   * Whether the active registry binds every one of its Falcon keys to a validator ADDRESS. Only an
   * address-bound registry can produce a well-defined {@code currentValidators INTERSECT registry}
   * eligible-signer set, so ONLY an address-bound registry may arm blocking. The legacy pubkey-only
   * {@code aere.falcon.registry} file and an empty (pending / unconfigured) registry both return
   * false, so a post-fork block over such a registry fails closed.
   *
   * @return true iff the registry is non-empty and every registry index has a bound validator
   *     address
   */
  public boolean addressBound() {
    return !registry.isEmpty() && indexToAddress.size() == registry.size();
  }

  /**
   * The validator ADDRESS bound to a registry index, or {@code null} if the index is unregistered
   * or the registry is not address-bound.
   *
   * @param validatorIndex the registry index carried by a Falcon seal
   * @return the bound validator address, or null
   */
  public Address addressForIndex(final int validatorIndex) {
    return indexToAddress.get(validatorIndex);
  }

  /**
   * AERE 2026-08-07. Refuses to start when the Falcon key this node loaded belongs to a DIFFERENT
   * validator, i.e. when the registry binds the key's index to an address that is not this node's.
   *
   * <p>WHY THIS EXISTS, and it is a measurement not a worry. Seven test nodes, one variable changed:
   * node 0 was handed index 1's key file. It started clean and logged {@code loaded local Falcon
   * signing key for validator index 1} - the very same line the node that really is index 1 logs.
   * Zero refusals, zero mismatch lines. The chain then crossed the K=3 threshold height without a
   * pause, to height 86, with zero rejected blocks on the healthy nodes and zero divergence, because
   * the seals VERIFY: it is genuinely index 1's key. What was silently lost is that index 0
   * disappeared from the signer set and index 1 was duplicated. The N=7, K=3, f=2 margin is computed
   * over SEVEN DISTINCT signers; you have six and nothing tells you.
   *
   * <p>Nothing else catches it. Not startup, not the log, not the block rhythm, not rejections, not
   * the divergence detector - every node agrees, because the certificate is valid. Until today the
   * only guard was a PROCEDURE step run by hand on each target, and a procedure step can be skipped.
   * The runbook claimed it "shows up as R2 rejections at the anchor height"; measured, it does not.
   *
   * <p>WHY IT IS SAFE TO REFUSE HERE. Same argument as the other startup guards: this runs before
   * the network and the QBFT state machine start, so it is a clean refusal to start rather than a
   * mid-flight halt. It is INERT unless a Falcon key is configured AND the registry is address-bound,
   * so on chain 2800 as it stands today - no {@code aere.falcon.key} anywhere - it cannot fire.
   *
   * <p>A null bound address is NOT treated as a failure: that means a pubkey-only registry, which is
   * already refused elsewhere for the paths that matter, and turning it into a second refusal here
   * would move the operator's attention to the wrong place.
   *
   * @param thisNodeAddress this node's own validator address, derived from its node key
   */
  public void verifyLocalKeyBelongsToThisNodeOrAbort(final Address thisNodeAddress) {
    if (localIndex < 0 || localPrivateKey == null) {
      return; // no local Falcon key: nothing to bind
    }
    if (thisNodeAddress == null) {
      LOG.warn(
          "AERE PQC KEY-ADDR: this node holds Falcon key index {} but its own validator address "
              + "could not be derived, so the key-to-machine binding was NOT checked. This is the "
              + "one failure mode that stays invisible afterwards.",
          localIndex);
      return;
    }
    final Address bound = indexToAddress.get(localIndex);
    if (bound == null) {
      LOG.warn(
          "AERE PQC KEY-ADDR: this node holds Falcon key index {} and the registry binds NO address "
              + "to that index (pubkey-only registry), so the key-to-machine binding cannot be "
              + "checked. A key placed on the wrong machine would not be detectable here.",
          localIndex);
      return;
    }
    if (bound.equals(thisNodeAddress)) {
      LOG.info(
          "AERE PQC KEY-ADDR: local Falcon key index {} is bound by the registry to {}, which is "
              + "this node's own validator address. Key and machine agree.",
          localIndex,
          bound);
      return;
    }
    throw new ActivationConfigException(
        ActivationConfigException.Kind.UNSAFE,
        "AERE-PQC-KEY-ADDR-01",
        "AERE PQC: REFUSING TO START (fail-closed). The local Falcon key index does not map to "
            + "this node.\n"
            + "  READ:   aere.falcon.key carries index "
            + localIndex
            + ", and the registry binds that index to validator "
            + bound
            + ".\n"
            + "  BUT:    this node's own validator address is "
            + thisNodeAddress
            + ".\n"
            + "  MEANING: this machine was handed ANOTHER validator's Falcon key. If it started, it "
            + "would sign as "
            + bound
            + ", so that index would be produced by two machines while this node's own index would "
            + "never appear in any certificate. The quorum would be silently one signer short: the "
            + "N/K/f margin is computed over DISTINCT signers.\n"
            + "  WHY YOU WOULD NOT HAVE NOTICED: measured 2026-08-07 on seven nodes, this exact "
            + "mistake produces a chain that crosses the threshold height with no pause, no rejected "
            + "blocks, no divergence and no error line anywhere.\n"
            + "  FIX: put the key whose index the registry binds to "
            + thisNodeAddress
            + " on this machine, and run the on-target check "
            + "(VerificaPotrivireaCheilor) before starting.");
  }

  /**
   * D2 HARDENING (a). THIS NODE's own signing identity, which is the one place in the stack that
   * legitimately has no height.
   *
   * <p>WHY IT IS A SEPARATE METHOD AND NOT {@code addressForIndex(localIndex())}. The adversarial
   * review of 2026-08-02 (D2) found the verification path asking the registry questions with no
   * height. Deleting the height-less pair from {@link PqSignerRegistry} left exactly one honest
   * caller behind: {@code QbftBlockCreatorAdaptor} asking "am I, right now, an eligible signer",
   * before signing with the single private key this process holds. There is no historical question
   * in that, and inventing a height for it would be a lie dressed as rigour. Giving it its own name
   * means the two uses can no longer be confused by a future reader, which is how D2 arrived in the
   * first place.
   *
   * @return this node's registry-bound address, or null when it holds no key or the registry is not
   *     address-bound
   */
  public Address localSigningAddress() {
    return indexToAddress.get(localIndex);
  }

  /**
   * D2 HARDENING (b). The height at and above which this node is ARMED, i.e. from which a header's
   * Falcon certificate carries consensus weight.
   *
   * <p>WHY THE HEIGHT-RESOLVED LOOKUPS NEED IT. Before this, {@code keyAt} and {@code
   * addressForIndexAt} fell back to the HEAD registry whenever no {@code config.pqRegistryHash}
   * entry was in force - and {@code pqRegistryHash} is in no genesis this fleet runs (measured
   * 2026-08-05: {@code grep -rn pqRegistryHash --include=*.json deploy/ monitoring/} returns
   * nothing). So the whole D-081 machinery was inert and the answer above the arming height was
   * still "verify this year-old header against today's keys", which IS D2/T2, unrepaired. Falling
   * back is correct BELOW the arming height, where no certificate is being judged; at and above it,
   * the honest answer to "which keys were in force here" is a refusal, not a guess.
   *
   * <p>Read through {@link PqAnchorProducer#config()} so the value is the same one the producer and
   * the R1/R2 rules use, memoised there. Never throws: a broken anchor configuration already fails
   * closed at construction, and this method must not be the thing that turns a diagnostic into an
   * exception on the per-block path.
   *
   * <p>INERT ON CHAIN 2800 AS IT STANDS. {@code aere.pq.anchorBlock} is unset on the live fleet, so
   * {@code everActive()} is false, this returns {@link Long#MAX_VALUE}, no height is at or above it,
   * and every answer below is byte-for-byte what it was before. This code cannot stop a validator
   * that is running today.
   *
   * @return the arming height, or {@link Long#MAX_VALUE} when the anchor is not configured
   */
  private long anchorArmedFrom() {
    try {
      final PqAnchorConfig cfg =
          org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.config();
      return cfg.everActive() ? cfg.anchorBlock() : Long.MAX_VALUE;
    } catch (final RuntimeException e) {
      // An unreadable anchor configuration is already a refusal to start elsewhere. Here, the
      // conservative answer is "armed from nowhere", because claiming armed would refuse headers on
      // a node whose only fault is a diagnostic that threw.
      return Long.MAX_VALUE;
    }
  }

  /**
   * The set of validator addresses that have a Falcon key in the registry. This is the "signer
   * registry" side of the eligible-signer intersection {@code currentValidators INTERSECT
   * registry}.
   *
   * @return an immutable snapshot of the registered validator addresses (possibly empty)
   */
  public Set<Address> registeredValidatorAddresses() {
    return Set.copyOf(indexToAddress.values());
  }

  /**
   * Whether the registry covers the given (current) validator set, i.e. every current validator has
   * a Falcon key in the registry. This is the ARMING INVARIANT (AUD-CONSENSUS-1): blocking should be
   * armed only when coverage is complete, so the eligible-signer set equals the full validator set
   * and the Falcon quorum matches the ECDSA quorum. When coverage is incomplete the blocking rule
   * stays LIVE on the intersection (it never silently halts) but warns that the margin is reduced
   * and a registry re-anchor is required.
   *
   * @param validators the current QBFT validator set
   * @return true iff the registry is address-bound and contains every current validator
   */
  public boolean registryCoversValidators(final Collection<Address> validators) {
    if (!addressBound()) {
      return false;
    }
    final Set<Address> registered = registeredValidatorAddresses();
    return registered.containsAll(validators);
  }

  /**
   * Whether the registry was resolved from a verified GENESIS-ANCHORED manifest (as opposed to the
   * late-anchor path, the legacy mutable file, or no registry at all).
   *
   * @return true iff the registry is genesis-anchored and its hash matched the on-chain anchor
   */
  public boolean genesisAnchored() {
    return genesisAnchored;
  }

  /**
   * The verified keccak256 of the canonical anchored manifest (genesis-anchored or late-anchored),
   * or {@code null} when no anchored registry is active.
   *
   * @return the manifest hash as 64-hex (no 0x prefix), or null
   */
  public String registryManifestHash() {
    return manifestHash;
  }

  /**
   * The block number at and after which the LEGACY per-block Falcon rule
   * ({@link org.hyperledger.besu.consensus.qbft.headervalidationrules.FalconSealValidationRule})
   * becomes blocking. Configured via {@code aere.falcon.forkBlock} / {@code AERE_FALCON_FORKBLOCK};
   * defaults to {@link Long#MAX_VALUE} (never blocking, pure log-only) so an unconfigured node
   * behaves exactly like the additive baseline.
   *
   * <p><b>ON CHAIN 2800 THIS ARMS A RULE THAT IS ALREADY RETIRED, so setting it changes nothing
   * (finding D-235, corrected 2026-08-19).</b> The legacy rule stands down at
   * {@code PqAnchorConfig.legacyFalconRuleRetirementBlock()} = the anchor block, 13,014,000, and
   * this property is set to 14,050,000 - above it. Until 2026-08-19 our own public texts said a
   * per-block 2f+1 Falcon quorum had been blocking since that height; the claim was withdrawn the
   * same day. What is defensible: at every 32nd height a certificate of at least K valid Falcon-512
   * seals sits under the block hash, and without it that block does not finalize.
   *
   * <p>AERE D-079 (2026-08-03): this used to re-read the property on every call and swallow a
   * NumberFormatException into {@link Long#MAX_VALUE} with a WARN line. That is the finding, in one
   * method: the single value the entire post-quantum enforcement layer is gated on could silently
   * become "never blocking", and the only trace was a log line nothing reads. The value is now
   * resolved once, in the constructor, by {@link #validateForkBlockConfigOrAbort()}, which ABORTS on
   * anything it cannot parse. There is no longer any input to this method and therefore no longer
   * any way for it to fail open.
   *
   * @return the fork block, or {@link Long#MAX_VALUE} if unconfigured
   */
  public long forkBlock() {
    return forkBlock;
  }

  /**
   * AERE D-079: the DECLARED height at or after which the on-chain late-anchor registry contract is
   * expected to be observable, or {@link Long#MAX_VALUE} when undeclared.
   *
   * @return the declared anchor observation height
   */
  public long anchorObserveBlock() {
    return anchorObserveBlock;
  }

  /**
   * AERE D-079: the first height at which this node validated a header at or after the blocking
   * height while the anchored registry was NOT active, or -1 if that has never happened.
   *
   * <p>The configuration guard refuses the misconfiguration that CAUSES this. It cannot refuse the
   * accident: a correctly declared observation height whose anchor transaction never lands. From
   * that height on, the node runs log-only while its operator believes the Falcon quorum is
   * enforced. This counter is the difference between that situation being visible and it being a
   * warning in a file.
   *
   * @return the first such height, or -1
   */
  public long blockingArmedWithoutRegistrySince() {
    return blockingArmedWithoutRegistrySince.get();
  }

  /**
   * Record that the blocking height has been reached with no active anchored registry. Never throws;
   * called from the header-validation path.
   *
   * @param blockNumber the height at which the condition was observed
   * @return true iff this is the FIRST height at which it was observed, so the caller can log once
   *     instead of once per block (a per-block line at a sub-second block period is a disk hazard,
   *     measured on this fleet in a different form on 2026-08-02)
   */
  public boolean noteBlockingArmedWithoutActiveRegistry(final long blockNumber) {
    final boolean first = blockingArmedWithoutRegistrySince.compareAndSet(-1L, blockNumber);
    if (first) {
      LOG.error(
          "AERE PQC [AERE-PQC-ARM-INERT-01]: block {} is at or after the Falcon BLOCKING height {} "
              + "and the anchored registry is NOT active, so the Falcon quorum is NOT being "
              + "enforced and will not be until the anchor lands. Declared observation height was "
              + "{}. This node is running the additive LOG-ONLY baseline while configured to "
              + "enforce a post-quantum quorum. Deploy or re-observe the anchor contract {}.",
          blockNumber,
          forkBlock,
          anchorObserveBlock == Long.MAX_VALUE ? "undeclared" : Long.toString(anchorObserveBlock),
          anchorContractAddress == null ? "(none configured)" : anchorContractAddress);
    }
    return first;
  }

  /**
   * AERE audit fix (AUD-CONSENSUS-1) fail-closed ARMING diagnostic, emitted once at construction.
   * If a fork block is configured (blocking is intended) but the manifest that will back it is not
   * address-bound, the {@code currentValidators INTERSECT registry} eligible-signer set cannot be
   * formed and post-fork blocks will fail closed. We log this LOUDLY here (arm/config time) rather
   * than let it surface as a silent block-production halt later. We deliberately do NOT throw: this
   * class must never throw on the consensus path, so the guarantee is loud-diagnostic-plus-fail-
   * closed-reject (in the rule), not process abort.
   */
  private void armingReadinessDiagnostic() {
    final long fork = forkBlock();
    if (fork == Long.MAX_VALUE) {
      return; // blocking not configured; nothing to arm
    }
    final boolean pendingAddressBound =
        pendingLate != null
            && pendingLateAddresses != null
            && !pendingLate.isEmpty()
            && pendingLateAddresses.size() == pendingLate.size();
    if (addressBound() || (anchorContractAddress != null && pendingAddressBound)) {
      LOG.info(
          "AERE PQC: blocking configured (forkBlock={}); backing manifest is ADDRESS-BOUND, so the "
              + "eligible-signer set (currentValidators INTERSECT registry) is well defined.",
          fork);
      return;
    }
    // AERE A8 REPAIR (2026-08-02). This used to be LOG.error and nothing else, and the comment
    // above still says "diagnostic only". That was measured to be the wrong trade. A node that
    // starts here does not stay harmless: it joins the fleet, reaches the activation height, and
    // from that height rejects every header that carries a certificate. Measured on three
    // observers: head 19 with R2=4 rejections, against head 374 with R1=0 R2=0 for the
    // address-bound source on the same honest chain. A whole fleet configured this way stops, and
    // stops in the shape of a consensus failure rather than a configuration error, which is the
    // most expensive shape a configuration error can take.
    //
    // So it now REFUSES TO START. The reasons this is safe to do HERE, and only here: this is the
    // constructor, i.e. config time, on the same path as validateForkBlockConfigOrAbort() and
    // validateAndResolveAttachBlockOrAbort(), which already abort; the network is not up; the QBFT
    // state machine has not been created; and no header has been offered to anybody. The promise
    // that this class never throws is a promise about the PER-BLOCK path, and it is kept: nothing
    // below this constructor throws.
    //
    // The refusal is inert on chain 2800 as it stands today, because forkBlock is unset there, so
    // this code cannot stop a live validator that is running now.
    throw new ActivationConfigException(
        ActivationConfigException.Kind.UNSAFE,
        "AERE-PQC-REG-ARM-01",
        "AERE PQC A8: REFUSING TO START (fail-closed). Falcon blocking is "
            + "configured at forkBlock="
            + fork
            + " but the active Falcon registry is NOT ADDRESS-BOUND"
            + " (registrySize="
            + registry.size()
            + ", indexToAddress="
            + indexToAddress.size()
            + ", source="
            + (registrySourcePath == null ? "(none)" : registrySourcePath)
            + " ["
            + registrySourceKind
            + "], late-anchor pending="
            + (anchorContractAddress != null)
            + "). WHAT THIS MEANS: addressForIndex() returns null for every index, so the "
            + "eligible-signer set (currentValidators INTERSECT registry) is empty and EVERY block "
            + "at or above the activation height would be rejected by the seals rule. Measured, "
            + "this is not a degradation, it is a fleet-wide halt: three observers replaying the "
            + "same honest chain reached head 374 with an address-bound registry and stopped at "
            + "head 19 with this one. WHAT TO DO: re-anchor the registry in an ADDRESS-BOUND form "
            + "- a genesis manifest at config.aereFalconRegistry with {\"addr\",\"pk\"} entries, or "
            + "a properties file carrying a '<i>.addr=0x<20 bytes>' row for every index - and set "
            + "config.pqRegistryHash to its hash, before configuring aere.falcon.forkBlock. To "
            + "start this node unchanged for diagnosis, unset aere.falcon.forkBlock; the node is "
            + "then log-only and cannot halt anything.");
  }

  /**
   * AERE D-146 (2026-08-06). REFUSE TO START when this node is ARMED and the registry it will be
   * held to carries no binding proofs.
   *
   * <p>WHAT IT ADDS OVER {@code AERE-PQC-REG-ARM-01}. That guard asks whether the registry is
   * ADDRESS-BOUND, i.e. whether index {@code i} has an address at all. This one asks the question
   * that decides who a seal is CREDITED to: does row {@code i} carry a Falcon possession proof over
   * its own {@code (chainId, bindHeight, count, i, address, publicKey)} pre-image, and an ECDSA
   * claim over the same bytes signed by that validator's own consensus key. Without both, whoever
   * writes the registry file decides attribution, and the threshold itself becomes fiction: two
   * indices carrying the same key satisfy K=2 with a single private key.
   *
   * <p>WHY UNIQUENESS IS NOT ENOUGH, and this is measured rather than argued. Swapping the public
   * keys of two rows leaves four distinct keys and four distinct addresses, so every uniqueness
   * check passes and the forged header is ACCEPTED. Uniqueness repairs the THRESHOLD. Only a
   * signature by the validator repairs ATTRIBUTION.
   *
   * <p>WHEN IT FIRES. Only when this node is armed: {@code aere.falcon.forkBlock} is configured, or
   * the certificate anchor is active per {@link #anchorArmedFrom()}. Both are unset on chain 2800 as
   * it stands, so this refusal is INERT on the live fleet exactly as AERE-PQC-REG-ARM-01 is, and it
   * cannot stop a validator that is running today. That inertness is not asserted here, it is
   * measured by {@code PqInertBinaryTest}, which drives a node with no {@code aere.pq.*}
   * and no {@code aere.falcon.forkBlock} property at all through this constructor.
   *
   * <p>WHAT IT DOES NOT JUDGE. A node armed with NO registry file at all returns without a word.
   * D-146 is about a row that credits a seal to the wrong validator, and a registry with no rows
   * credits nobody; that condition belongs to AERE-PQC-REG-ARM-01 and AERE-PQC-CFG-UNSAFE-08, which
   * own it and name the numbers. See the comment at the return itself for what was measured when
   * this guard tried to own it too.
   *
   * <p>WHY IT IS NOT BEHIND THE EMERGENCY BYPASS. {@code aere.falcon.registry.mismatch.allow}
   * overrides the A8 hash gate, which answers "is this the file genesis named" - a question about
   * configuration drift, recoverable by installing the right file. This one answers "can this
   * registry be trusted to say who signed", and the anchor contract is IMMUTABLE once written: a
   * fleet armed over unbound rows carries D-146 for the life of the chain. The way out of THIS one
   * is the same as for AERE-PQC-REG-ARM-01 - do not arm, or disarm: unset {@code
   * aere.falcon.forkBlock}, or set {@code aere.pq.anchor.disable=true}, which makes {@link
   * #anchorArmedFrom()} return {@link Long#MAX_VALUE} and leaves {@code PqEmergencyShoutRule}
   * shouting at every height.
   *
   * <p>WHY IT MAY THROW HERE. Same path, same reasoning and same precedent as
   * AERE-PQC-REG-ARM-01 and AERE-PQC-CFG-UNSAFE-04 directly around it: this is the constructor, the
   * network is not up, the QBFT state machine does not exist and no header has been offered to
   * anybody. The promise that this class never throws is a promise about the PER-BLOCK path, and it
   * is kept.
   *
   * <p>NOT MEASURED, and written rather than hidden: when the anchor configuration itself cannot be
   * read, {@link #anchorArmedFrom()} answers {@link Long#MAX_VALUE} and this guard therefore does
   * not fire. That case is owned by the anchor loader, which refuses to start on its own account
   * (AERE-PQC-ANCHOR-CONF-01); that the refusal always reaches the operator BEFORE this constructor
   * runs has not been measured here.
   *
   * @throws PqRegistryHash.RegistryConfigException with code {@code AERE-PQC-REG-ARM-02} when this
   *     node is armed over a registry with no binding proofs
   */
  private void requireRegistryBindingProofsOrAbort() {
    if (forkBlock() == Long.MAX_VALUE && anchorArmedFrom() == Long.MAX_VALUE) {
      return; // nothing armed on this node; inert, exactly as on chain 2800 today
    }
    if (registrySourcePath == null) {
      // AN ARMED NODE WITH NO REGISTRY AT ALL IS NOT A D-146 DEFECT, and this return is the
      // difference between a guard and a blanket. D-146 is mis-ATTRIBUTION: a row that credits a
      // seal to a validator who never held the key on it. That requires ROWS. With no registry
      // there are no rows, indexToAddress is empty, the eligible-signer set is empty, and nobody
      // can be credited with anything - there is nothing for a forged binding to say.
      //
      // The "armed over nothing" condition is real and it is already owned, twice, by guards that
      // say more than this one could: AERE-PQC-REG-ARM-01 immediately above (when
      // aere.falcon.forkBlock is set) and AERE-PQC-CFG-UNSAFE-08 immediately below, which refuses
      // a positive threshold that the anchored key count cannot guarantee and names the two
      // numbers. MEASURED 2026-08-06: refusing here instead took over both of those messages -
      // PqForkThresholdReachabilityTest#aPositiveThresholdWithNoAnchoredKeysMustRefuseToStart got
      // AERE-PQC-REG-ARM-02 where it must get AERE-PQC-CFG-UNSAFE-08 - and additionally refused
      // the K=0 warm-up regime, which is the regime the fleet is meant to arm INTO. A guard that
      // breaks the intended activation procedure is not fail-closed, it is just closed.
      //
      // KNOWN AND NOT CLOSED HERE: aere.falcon.testnetAllowSmallFleet waives
      // AERE-PQC-CFG-UNSAFE-08, so on a fleet that sets it, armed + no registry + K>0 still
      // starts. That is an explicitly named isolated-network waiver and it is deliberately not
      // re-litigated by this guard.
      return;
    }
    // Deliberately re-read from the source file rather than from the parsed maps: the proofs are
    // per-ROW and the in-memory index-to-key / index-to-address maps have already thrown them away.
    // A guard that judged the maps would be judging what survived the loader, not what was written.
    PqRegistryHash.requireBindingsOrThrow(PqRegistryHash.loadAuto(Paths.get(registrySourcePath)));
  }

  /**
   * AERE D-078 (2026-08-03). REFUSE TO START when the armed Falcon threshold K is above the number of
   * anchored-key holders this fleet is GUARANTEED to have among a block's ECDSA committers.
   *
   * <p>WHY THIS EXISTS. The 2026-08-02 repair correctly removed the fleet-wide coverage question from
   * the per-commit attachment gate, because answering it with "stop attaching" is what stopped the
   * chain. In its place the javadoc of {@link #attachmentArmed} promised that the same protection was
   * still there, one level up: "an arm-time decision, and it is made at arm time by
   * armingReadinessDiagnostic() and by the operator". Measured on 2026-08-03: {@code
   * armingReadinessDiagnostic()} tests ADDRESS-BOUNDNESS and nothing else. It does not read the fleet
   * size, the keyed count, or K. The protection named there did not exist. This method is it.
   *
   * <p>WHAT IT COMPARES. K is the highest threshold the staged schedule ever reaches, because that is
   * the one the chain will eventually be held to; the guarantee is {@link #worstCaseKeyedSigners}
   * over the DECLARED fleet size and the anchored key count. Both numbers are known at config time,
   * on every node, without a chain and without a vote. The emergency ceiling is deliberately ignored:
   * it can only LOWER K later, and a guard must not be satisfied by a lever an operator may not pull.
   *
   * <p>WHY IT MAY THROW HERE. Same reasoning, same path and same precedent as AERE-PQC-CFG-UNSAFE-04
   * and the A8 refusal directly above: this is the constructor, the network is not up, the QBFT state
   * machine does not exist, and no header has been offered to anyone. The promise that this class
   * never throws is a promise about the PER-BLOCK path, and it is kept.
   *
   * <p>WHY IT IS NOT A RUNTIME CHECK. A per-block version of this comparison would be exactly the
   * defect of D-078 rebuilt: a fleet-wide fact, false on every node at the same height after an
   * ordinary vote, answered with a halting action. The runtime half stays a REPORT, in {@link
   * #reportRegistryCoverage}, and decides nothing.
   *
   * <p>INERT ON CHAIN 2800 as it stands: {@code aere.pq.anchorBlock} is unset there, so there is no
   * threshold and no comparison. This code cannot stop a validator that is running now.
   */
  private void validateThresholdReachabilityOrAbort() {
    final PqAnchorConfig anchor;
    try {
      anchor = PqAnchorConfig.fromSystemConfiguration();
    } catch (final RuntimeException e) {
      // The anchor loader already fails closed on its own account and logs why. A guard must not be
      // the thing that turns an anchor-config fault into an unexplained startup failure here.
      LOG.warn(
          "AERE PQC: threshold-reachability guard SKIPPED - the anchor configuration could not be "
              + "read ({}). This is NOT a statement that the threshold is reachable.",
          e.toString());
      return;
    }
    if (!anchor.everActive()) {
      return;
    }
    int k = 0;
    for (final Integer step : anchor.minSealsSchedule().values()) {
      if (step != null && step > k) {
        k = step;
      }
    }
    if (k <= 0) {
      return;
    }

    final int keyed = anchoredKeyCount();
    final int fleet = Math.max(expectedFleetSize(), keyed);
    final int guaranteed = worstCaseKeyedSigners(fleet, keyed);
    final int deficit = thresholdDeficit(fleet, keyed, k);
    if (deficit == 0) {
      LOG.info(
          "AERE PQC: Falcon threshold K={} is REACHABLE - a fleet of {} with {} anchored key "
              + "holder(s) guarantees {} keyed signer(s) among a block's committers.",
          k,
          fleet,
          keyed,
          guaranteed);
      return;
    }

    final boolean waived =
        Boolean.parseBoolean(
            String.valueOf(
                resolve("aere.falcon.testnetAllowSmallFleet", "AERE_FALCON_TESTNET_SMALL_FLEET")));
    if (waived) {
      LOG.error(
          "AERE PQC: aere.falcon.testnetAllowSmallFleet=true - arming Falcon threshold K={} on a "
              + "fleet of {} with only {} anchored key holder(s), which guarantees {}. A proposer "
              + "can legitimately fail to assemble a certificate. This setting MUST NOT be used on "
              + "mainnet.",
          k,
          fleet,
          keyed,
          guaranteed);
      return;
    }

    throw new ActivationConfigException(
        ActivationConfigException.Kind.UNSAFE,
        "AERE-PQC-CFG-UNSAFE-08",
        "AERE PQC D-078: REFUSING TO START (fail-closed). The Falcon anchor is armed at height "
            + anchor.anchorBlock()
            + " with a staged threshold that reaches K="
            + k
            + ", but this fleet is guaranteed to produce only "
            + guaranteed
            + " Falcon seal(s) per block: "
            + fleet
            + " validator(s), of which "
            + keyed
            + " hold an anchored Falcon key, need ceil(2N/3)="
            + BftHelpers.calculateRequiredValidatorQuorum(fleet)
            + " ECDSA committers, and the unluckiest committer set takes every UNKEYED validator "
            + "first. Short by "
            + deficit
            + ". WHAT THIS MEANS: with every node honest and every node up, a proposer can fail to "
            + "assemble a certificate, and it fails on every node at once because the validator set "
            + "is consensus state - the chain stops in a state where the re-anchoring transaction "
            + "that would repair it can no longer be carried by any block. That is D-078. WHAT TO "
            + "DO: re-anchor the manifest so that every validator holds a key (this is what makes "
            + "the standing 'grow to N>=9 before arming' order safe - the manifest has to grow WITH "
            + "the set, not after it), or lower the "
            + PqAnchorConfig.PROPERTY_MIN_SEALS
            + " schedule to at most "
            + guaranteed
            + ", or declare the true fleet size in aere.falcon.validatorCount if it is wrong here. "
            + "Isolated test networks may set aere.falcon.testnetAllowSmallFleet=true.");
  }

  /**
   * AERE D-078: how many validators hold an anchored Falcon key, counting a late anchor that has not
   * landed yet the same way {@link #expectedFleetSize()} does, so the two numbers being compared are
   * read at the same moment from the same manifest.
   *
   * @return the anchored key count
   */
  private int anchoredKeyCount() {
    if (!registry.isEmpty()) {
      return registry.size();
    }
    return pendingLate == null ? 0 : pendingLate.size();
  }

  // ---- AERE FIX-OPRIRE-CONSENS (b): SEAL-ATTACHMENT GATE ----

  /**
   * The block number at and after which this node may ATTACH a Falcon seal to its Commit messages.
   * Configured via {@code aere.falcon.attachBlock} / {@code AERE_FALCON_ATTACHBLOCK}; defaults to
   * {@link Long#MAX_VALUE}, i.e. NEVER attach.
   *
   * <p>This is deliberately a separate, EARLIER height than {@link #forkBlock()}. The safe ordering
   * is: every validator binary upgraded (keyless) -&gt; fleet confirmed on the new binary -&gt;
   * attachment height reached, seals start flowing and are verified LOG-ONLY -&gt; only then the fork
   * height, where the Falcon quorum becomes blocking.
   *
   * @return the attachment height, or {@link Long#MAX_VALUE} when attachment is not configured
   */
  public long attachBlock() {
    return attachBlock;
  }

  /**
   * Record the validator set seen by the header-validation path. This is the "does the anchored
   * registry cover the WHOLE fleet" input to the attachment gate, captured from the one place that
   * already has an authoritative validator set for a given height.
   *
   * @param blockNumber the height the set was read at
   * @param validators the validator set at that height
   */
  public void observeValidators(final long blockNumber, final Collection<Address> validators) {
    if (validators == null || validators.isEmpty() || blockNumber < observedValidatorsHeight) {
      return;
    }
    this.observedValidators = new LinkedHashSet<>(validators);
    this.observedValidatorsHeight = blockNumber;
  }

  /**
   * AERE D-078: the height at which a validator set was last observed, or {@code -1} when none ever
   * was. Diagnostic, and the only way a test can tell "the gate is being fed" from "the gate happens
   * to say yes anyway", which is the difference the D-078 repair turns on.
   *
   * @return the observation height, or -1 if no validator set has been observed
   */
  public long observedValidatorsHeight() {
    return observedValidators == null ? -1L : observedValidatorsHeight;
  }

  /**
   * Whether this node may ATTACH a Falcon seal to a Commit for the given block. Never throws.
   *
   * <p>All three conditions are fleet-wide facts, so every correct node flips at the same block:
   *
   * <ol>
   *   <li>an ATTACHMENT HEIGHT is configured and reached;
   *   <li>the anchored Falcon registry is ACTIVE (genesis-anchored, or a late anchor already
   *       observed on-chain) and address-bound;
   *   <li>that registry binds THIS node's own Falcon index to a validator address.
   * </ol>
   *
   * <p><b>AERE D-078 (2026-08-02): condition 3 used to be "that registry COVERS every validator in
   * the last observed validator set", and that is the sentence that stopped the chain.</b> Coverage
   * is a property of the validator set, which is consensus state, so an ordinary add-validator vote
   * falsifies it on every node at the same height; the old answer to that was to switch attachment
   * OFF, which is fleet-wide, which starves every proposer of seals, which stops the chain in a
   * state where the repairing transaction can no longer be included. Measured in {@code
   * PqForkValidatorSetChangeTest}. Condition 3 is now a LOCAL fact that no membership change can
   * falsify; coverage is REPORTED by {@link #reportRegistryCoverage} with the margin number it
   * costs, and decides nothing.
   *
   * <p>WHICH CONDITION PROVIDES WHICH PROTECTION (corrected 2026-08-01; the earlier claim here was
   * wrong and is restated so nobody relies on protection that is not there):
   *
   * <ul>
   *   <li>CONDITION 1 is what makes a one-by-one KEY rollout harmless. {@code attachBlock} defaults
   *       to {@link Long#MAX_VALUE}, so a node holding a Falcon key attaches nothing until an
   *       operator names an activation height. That default, and nothing else, is why step 3 of the
   *       activation order (distribute keys, restart one at a time) cannot emit a single seal.
   *   <li>CONDITION 2 stops attachment when the registry backing it is absent or not address-bound,
   *       so a seal is never emitted against a registry that cannot be checked.
   *   <li>CONDITION 3 checks that the anchored registry binds THIS node's own index, so this node
   *       never emits a seal no verifier can attribute. It stops one node, never the fleet, and
   *       nothing outside this node's own configuration can change its answer. It does NOT and
   *       cannot check peer BINARY VERSION, and it is emphatically NOT what makes the halting order
   *       impossible. Until 2026-08-02 it asked the FLEET question instead - does the registry cover
   *       every observed validator - and switched attachment off when the answer was no; see the
   *       D-078 note on the method below for why that was a chain stop rather than a safeguard.
   *   <li>The CHAIN-RELATIVE guard, {@link #verifyAttachHeightAgainstChainHeadOrAbort}, is what
   *       closes that last gap. It refuses to START a node whose activation height is not safely
   *       ahead of the chain head, so the height cannot be one that the fleet has already walked
   *       past without arming.
   * </ul>
   *
   * <p>None of these check peer binary version. That remains procedural: see step 2 of the
   * activation order and the "what this fix does NOT do" section of FIX-OPRIRE-CONSENS.
   *
   * @param blockNumber the block whose commit is being sealed
   * @return true iff attaching a Falcon seal is safe for the whole fleet
   */
  public boolean attachmentArmed(final long blockNumber) {
    if (attachBlock == Long.MAX_VALUE) {
      if (signingEnabled && loggedAttachmentOff.compareAndSet(false, true)) {
        LOG.warn(
            "AERE PQC: this node HOLDS a Falcon signing key (index {}) but seal ATTACHMENT is NOT "
                + "configured (aere.falcon.attachBlock unset), so NO Falcon-carrying Commit will be "
                + "emitted. This is the safe default: emitting one while any peer still runs a "
                + "binary with a strict Commit decoder would make that peer DISCARD the whole "
                + "Commit, ECDSA seal included. Set aere.falcon.attachBlock only after the ENTIRE "
                + "validator fleet runs a binary that can parse a Falcon-carrying Commit.",
            localIndex);
      }
      return false;
    }
    if (blockNumber < attachBlock) {
      return false;
    }
    if (!(genesisAnchored || lateActivated) || !addressBound()) {
      if (loggedCoverageBlocked.compareAndSet(false, true)) {
        LOG.error(
            "AERE PQC: attachment height {} reached at block {} but the anchored registry is NOT "
                + "active/address-bound (genesisAnchored={}, lateAnchored={}, lateAnchorFailed={}). "
                + "Attachment stays OFF (fail-safe for liveness).",
            attachBlock,
            blockNumber,
            genesisAnchored,
            lateActivated,
            lateFailed);
      }
      return false;
    }
    // AERE D-078 (2026-08-02), CONDITION 3, REPLACED. What stands here now is a LOCAL fact: does the
    // anchored registry bind MY OWN index to an address, so that every verifier can resolve my seal
    // to a signer. It is a property of this node and the anchored manifest, and nothing that happens
    // to the validator set can falsify it.
    //
    // WHAT USED TO STAND HERE AND WHY IT HAD TO GO. The old condition 3 asked a FLEET question -
    // "does the anchored registry cover every validator I have observed" - and answered NO by
    // switching seal attachment OFF. Both halves are wrong, and the second is the halt:
    //
    //   * an ordinary add-validator vote admits a node that, by construction, is not in a manifest
    //     anchored before it existed. Coverage therefore goes false on EVERY node at the SAME
    //     height, because the validator set is consensus state. Every node stops attaching, so no
    //     proposer can gather K seals, so PqAnchorProducer refuses for every proposer in turn and
    //     the chain stops - and it stops in a state where the re-anchoring transaction that would
    //     repair it can no longer be carried by any block. That is D-078, measured in
    //     PqForkValidatorSetChangeTest.
    //   * the input it read is fed by observeValidators, whose only caller stands down at the anchor
    //     height. Above that height the answer was either FROZEN at a set from below it, or - on any
    //     node whose process started above it - never set at all, which the old code also answered
    //     with "stop signing". A node restart is an ordinary operation; it must not be able to
    //     silence this node's post-quantum seal for good.
    //
    // "I could not measure the fleet" and "the fleet is unsafe" are different states, and only one of
    // them justifies the halting action. Coverage is now REPORTED, with the liveness margin it
    // actually costs, and it decides nothing. What coverage genuinely protects - that blocking is
    // not ARMED over a partial manifest - is an arm-time decision, not one taken once per commit by
    // every node at once.
    //
    // CORRECTED 2026-08-03. This comment used to name armingReadinessDiagnostic() as the place that
    // arm-time decision was made. It was not: that method tests ADDRESS-BOUNDNESS and nothing else,
    // and it never reads the fleet size, the keyed count, or K. So for one day the compensating
    // control for this repair was a sentence in a comment. It is now validateThresholdReachabilityOrAbort(),
    // which refuses to start a node whose armed threshold is above what the fleet is guaranteed to
    // produce (AERE-PQC-CFG-UNSAFE-08), and it is measured in PqForkThresholdReachabilityTest.
    if (localIndex < 0 || indexToAddress.get(localIndex) == null) {
      if (loggedCoverageBlocked.compareAndSet(false, true)) {
        LOG.error(
            "AERE PQC: attachment height {} reached at block {} but the anchored registry does not "
                + "bind THIS node's Falcon index {} to a validator address ({} bound entries). A "
                + "seal from an index no verifier can resolve is refused by the seals rule, so "
                + "emitting one would only add bytes. Attachment stays OFF for this node alone; the "
                + "rest of the fleet is unaffected. Re-anchor a manifest that contains this index.",
            attachBlock,
            blockNumber,
            localIndex,
            indexToAddress.size());
      }
      return false;
    }
    reportRegistryCoverage(blockNumber);
    if (loggedAttachmentOn.compareAndSet(false, true)) {
      LOG.info(
          "AERE PQC: seal ATTACHMENT ARMED at block {} (attachBlock={}, anchored address-bound "
              + "registry of {} entries binds this node's index {}). This node will now attach a "
              + "Falcon seal to its Commit messages. Falcon quorum becomes BLOCKING at forkBlock={}.",
          blockNumber,
          attachBlock,
          indexToAddress.size(),
          localIndex,
          forkBlock() == Long.MAX_VALUE ? "unset" : Long.toString(forkBlock()));
    }
    return true;
  }

  /**
   * AERE D-078 (2026-08-02). REPORT what the anchored registry covers, and what that costs in
   * liveness margin. This decides nothing: it is called after the attachment gate has already said
   * yes, and its only effect is a log line.
   *
   * <p>It exists because removing coverage from the gate must not also remove the operator's ability
   * to see coverage. What it prints is not "incomplete" but a NUMBER, {@link
   * #worstCaseKeyedSigners}, because "the registry does not cover the set" is compatible with both a
   * chain that is completely fine and a chain that is one proposer turn from stopping, and only the
   * number tells them apart.
   *
   * <p>Emitted when the situation CHANGES, not once per block: the interesting event is the height
   * where the validator set moved, and a line per block would bury it.
   *
   * @param blockNumber the height being sealed
   */
  private void reportRegistryCoverage(final long blockNumber) {
    final Set<Address> validators = observedValidators;
    if (validators == null) {
      if (!"unobserved".equals(lastCoverageSignature)) {
        lastCoverageSignature = "unobserved";
        LOG.warn(
            "AERE PQC: attaching Falcon seals at block {} without having observed a validator set, "
                + "so registry COVERAGE is NOT MEASURED on this node. This is not a safety "
                + "statement in either direction: attachment is gated on this node's own registry "
                + "binding, which is satisfied. It is normal for a process that started above the "
                + "anchor height. Coverage is reported as soon as a validator set is observed.",
            blockNumber);
      }
      return;
    }
    final int n = validators.size();
    // AERE D-705 (2026-12-05): counted in the form the set was READ at (ids from H_id), not against the v2 addresses alone,
    // which gave 0 on every node from H_id (the false "0 of N" warning). The rule is keyedCount below.
    final int keyed = keyedCount(validators, observedValidatorsHeight, registeredValidatorAddresses());
    final String signature = n + "/" + keyed;
    if (signature.equals(lastCoverageSignature)) {
      return;
    }
    lastCoverageSignature = signature;
    if (keyed == n) {
      LOG.info(
          "AERE PQC: anchored registry COVERS the validator set at block {} ({} of {} validators "
              + "keyed). Falcon and ECDSA quorums coincide.",
          blockNumber,
          keyed,
          n);
      return;
    }
    LOG.warn(
        "AERE PQC: the anchored registry does NOT cover the validator set at block {}: {} of {} "
            + "validators hold an anchored Falcon key. Seal attachment CONTINUES - switching it off "
            + "here is what stops a chain (D-078) - but the post-quantum margin has moved: in the "
            + "worst case only {} keyed validator(s) are among the {} ECDSA committers of a block. "
            + "Compare that with the Falcon threshold K in force: if it is above that number, a "
            + "proposer can legitimately fail to assemble a certificate. RE-ANCHOR the manifest for "
            + "the full validator set, or lower K, before relying on the post-quantum seal.",
        blockNumber,
        keyed,
        n,
        worstCaseKeyedSigners(n, keyed),
        BftHelpers.calculateRequiredValidatorQuorum(n));
  }

  /**
   * AERE D-705 (2026-12-05). How many members of an observed validator set hold an anchored Falcon
   * key, judged in the form the set was READ at. Below H_id the set carries the ECDSA addresses the
   * v2 registry binds. From H_id it carries the ids of the v3 epoch in force while the v2 registry
   * still binds addresses, so counting the set against the v2 addresses alone gave zero on every
   * node, and every Besu validator wrote a false "0 of N" warning at startup. Three regimes, by the
   * height the set was read at: below H_id the address itself is in the v2 registry; from H_id to
   * H_k the ECDSA address the id links to ({@link AerePqIdentity#linkedEcdsaOf}) is, because the v2
   * registry is still the key source there; from H_k the row of the id in the epoch in force carries
   * a falcon-512 key (no epoch, no row or no key: not keyed). It decides nothing: its only reader is
   * the coverage report.
   *
   * @param validators the observed validator set
   * @param height the height the set was read at
   * @param registered the addresses the v2 registry binds
   * @return how many of them hold an anchored Falcon key
   */
  static int keyedCount(
      final Collection<Address> validators, final long height, final Set<Address> registered) {
    int keyed = 0;
    for (final Address v : validators) {
      if (!AerePqIdentity.active(height)) {
        if (registered.contains(v)) {
          keyed++;
        }
        continue;
      }
      final byte[] id = v.getBytes().toArrayUnsafe();
      if (AerePqIdentity.keysFromV3(height)) {
        final boolean v3Keyed =
            AerePqIdentity.epochAt(height).flatMap(e -> e.rowOf(id)).flatMap(r -> r.key("falcon-512")).isPresent();
        if (v3Keyed) {
          keyed++;
        }
      } else {
        final boolean linkedKeyed =
            AerePqIdentity.linkedEcdsaOf(id, height).filter(registered::contains).isPresent();
        if (linkedKeyed) {
          keyed++;
        }
      }
    }
    return keyed;
  }

  /**
   * AERE D-078. The number of anchored-key holders a block's ECDSA committer set is GUARANTEED to
   * contain, in the worst case, when {@code validators} validators are in the set and {@code keyed}
   * of them hold an anchored Falcon key.
   *
   * <p>A block needs {@code ceil(2N/3)} ECDSA committed seals. An adversarial (or merely unlucky)
   * choice of committers takes every unkeyed validator first, so the guaranteed keyed count is
   * {@code quorum - (N - keyed)}, floored at zero. A Falcon threshold K above this number is a
   * threshold the chain is not guaranteed to be able to meet, which is exactly the shape of D-078:
   * at N=7 with all 7 keyed and K=5 the margin is exactly zero, one added unkeyed validator holds it
   * at zero, and a second takes it negative.
   *
   * @param validators the size of the current validator set
   * @param keyed how many of them hold an anchored Falcon key
   * @return the guaranteed number of keyed signers among a block's committers, never negative
   */
  public static int worstCaseKeyedSigners(final int validators, final int keyed) {
    if (validators <= 0 || keyed <= 0) {
      return 0;
    }
    final int quorum = BftHelpers.calculateRequiredValidatorQuorum(validators);
    return Math.max(0, quorum - (validators - Math.min(keyed, validators)));
  }

  /**
   * AERE D-078 (2026-08-03). By how much a Falcon threshold {@code k} exceeds what the fleet is
   * GUARANTEED to be able to produce. Zero means reachable; any positive number is a threshold a
   * proposer can legitimately fail to meet with every node honest and every node up.
   *
   * <p>Zero is REACHABLE, not comfortable: at N=7 fully keyed with K=5 the deficit is 0 and the
   * margin is also 0, which is why {@link #MIN_BLOCKING_VALIDATORS} exists as a separate rule. The
   * two say different things and neither implies the other.
   *
   * @param validators the size of the validator set
   * @param keyed how many of them hold an anchored Falcon key
   * @param k the Falcon threshold in force
   * @return {@code k} minus the guaranteed keyed signer count, floored at zero
   */
  public static int thresholdDeficit(final int validators, final int keyed, final int k) {
    if (k <= 0) {
      return 0;
    }
    return Math.max(0, k - worstCaseKeyedSigners(validators, keyed));
  }

  /**
   * Falcon-sign a commit hash with this node's Falcon key, producing a parallel seal. Never throws.
   *
   * <p>AERE FIX-OPRIRE-CONSENS (b): the block number is MANDATORY and the attachment gate is
   * checked here, at the single point where a seal can be produced. There is deliberately no
   * height-less overload, so no call site can attach a seal without passing the gate.
   *
   * @param blockNumber the number of the block whose commit is being sealed
   * @param commitHash the same 32-byte commit hash the ECDSA committed seal signs
   * @return the Falcon seal, or empty if signing is disabled, gated off, or failed
   */
  public Optional<FalconSeal> sign(final long blockNumber, final Bytes32 commitHash) {
    if (!signingEnabled) {
      return Optional.empty();
    }
    if (!attachmentArmed(blockNumber)) {
      return Optional.empty();
    }
    // AERE AGILITY step 4 (2026-08-24): signing goes through the scheme layer. The same
    // FalconSigner underneath, but the path is now the one the hybrid will use too; the 751
    // baseline tests prove the equivalence.
    final LocalKey lk = localAt(blockNumber); // AERE AIP-22 stage 3b-ii
    if (lk == null) {
      return Optional.empty();
    }
    final java.util.Optional<byte[]> sig =
        ((FalconSealScheme) SealSchemes.FALCON_512).signWithParams(lk.key(), commitHash.toArray());
    if (sig.isEmpty()) {
      LOG.warn("AERE PQC: Falcon signing failed (ECDSA seal unaffected)");
      return Optional.empty();
    }
    return Optional.of(new FalconSeal(lk.index(), Bytes.wrap(sig.get())));
  }

  /** AERE stage E (b), E09: how many WIRE seals this node signed since startup. See {@link #wiresSealed()}. */
  private final java.util.concurrent.atomic.AtomicLong wiresSealed = new java.util.concurrent.atomic.AtomicLong();

  /**
   * AERE stage E (b), E09 (2026-11-09; AIP-22 10.5, 10.7 "Two steps"): this node's WIRE seal over WIRE-1 of a message it emits
   * at a height of H_e or above: a Falcon-512 signature by the key of the row the message's own Falcon-512 seal names, in the
   * encoding of that seal and without an index (the wire seal speaks for the row of the message's own seal: one index per
   * message). It is signed ONCE per emitted message, by the emitter's second step (MessageFactory, which calls
   * {@code AereWireSeal}: E, WIRE-1 and the slot live there, not here). Empty when signing is off, when this node holds no key
   * for the height, when that key's row is not {@code index}, or when the signing fails; it never throws, so the emitter turns
   * every one of these into "not sent" (AERE-PQC-E-04), never into a message without its wire seal.
   *
   * @param blockNumber the height of the message
   * @param index the index of the message's own Falcon-512 seal
   * @param wire1 WIRE-1 of the message ({@code AereWireSeal.wire1})
   * @return the raw signature bytes (the slot), or empty
   */
  public Optional<Bytes> signWire(final long blockNumber, final int index, final Bytes32 wire1) {
    if (!signingEnabled) {
      return Optional.empty();
    }
    try {
      final LocalKey lk = localAt(blockNumber);
      if (lk == null || lk.index() != index) {
        return Optional.empty();
      }
      final java.util.Optional<byte[]> sig =
          ((FalconSealScheme) SealSchemes.FALCON_512).signWithParams(lk.key(), wire1.toArray());
      if (sig.isEmpty()) {
        LOG.warn("AERE PQ WIRE: Falcon signing of WIRE-1 failed at height {} (the message is not sent)", blockNumber);
        return Optional.empty();
      }
      wiresSealed.incrementAndGet();
      return Optional.of(Bytes.wrap(sig.get()));
    } catch (final RuntimeException e) {
      LOG.warn("AERE PQ WIRE: Falcon signing of WIRE-1 threw at height {} (the message is not sent): {}", blockNumber, e.toString());
      return Optional.empty();
    }
  }

  /**
   * AERE stage E (b), E09: how many WIRE seals this node signed since startup (one per emitted message from H_e).
   *
   * @return the count
   */
  public long wiresSealed() {
    return wiresSealed.get();
  }

  /**
   * Property naming the first height at which this node ATTACHES a post-quantum seal to its own
   * PREPARE messages. Absent = never, which is the configuration of every node today.
   *
   * <p>SEPARATE from {@code aere.falcon.attachBlock}, and the separation is mandatory: if PREPARE
   * emission started together with commit emission, rolling the binary onto the fleet would become
   * a flag day. This way the binary can sit on every node for months before any of them emits
   * anything new.
   */
  public static final String PREPARE_ATTACH_PROPERTY = "aere.pq.preparePq.attachBlock";

  /** Environment fallback for {@link #PREPARE_ATTACH_PROPERTY}. */
  public static final String PREPARE_ATTACH_ENV = "AERE_PQ_PREPAREPQ_ATTACHBLOCK";

  /**
   * The configured PREPARE attachment height, read fresh on every call.
   *
   * <p>Absent = {@link Long#MAX_VALUE}, i.e. never. A value that is PRESENT but unreadable REFUSES
   * loudly instead of disarming: the lesson paid for by the anchor loader is that a mistyped
   * character must never boot the node DISARMED, because then nobody finds out.
   *
   * @return the height, or Long.MAX_VALUE when unset
   */
  public static long prepareAttachBlock() {
    final String raw = resolve(PREPARE_ATTACH_PROPERTY, PREPARE_ATTACH_ENV);
    if (raw == null || raw.isBlank()) {
      return Long.MAX_VALUE;
    }
    try {
      final long v = Long.parseLong(raw.trim());
      if (v < 0) {
        throw new NumberFormatException("negative");
      }
      return v;
    } catch (final NumberFormatException e) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-PREPARE-CONF-01",
          "AERE PQ PREPARE: "
              + PREPARE_ATTACH_PROPERTY
              + " is set to '"
              + raw
              + "', which is not a non-negative block height. A node must REFUSE to start rather "
              + "than silently run with PREPARE attachment disarmed: a disarmed node looks exactly "
              + "like a correctly configured one until the day it matters.");
    }
  }

  /**
   * Sign this node's own PREPARE, when the PREPARE attachment gate is open at this height.
   *
   * <p>It requires THREE things, and each closes one way of being wrong:
   *
   * <ul>
   *   <li>{@code signingEnabled}: the node holds a key. Without one nothing is emitted, and the
   *       ECDSA path is not touched in any way.
   *   <li>{@link #attachmentArmed(long)}: the same registry-coverage conditions as commit, AND the
   *       fact that the fleet already emits seals on commit. A PREPARE seal on a fleet that does not
   *       emit on commit would be something new in a network that has not yet seen anything new.
   *   <li>its own height, above.
   * </ul>
   *
   * <p>NEVER THROWS except for the strict configuration case above: a signing failure is a log line
   * and an empty value, exactly as at commit, because the ECDSA path must not be disturbed.
   *
   * @param blockNumber the height being prepared
   * @param message the domain-separated PREPARE message (see PqAnchor.prepareMessage)
   * @return the seal, or empty when any gate is shut
   */
  public Optional<FalconSeal> signPrepare(final long blockNumber, final Bytes32 message) {
    if (!signingEnabled) {
      return Optional.empty();
    }
    if (!attachmentArmed(blockNumber)) {
      return Optional.empty();
    }
    if (blockNumber < prepareAttachBlock()) {
      return Optional.empty();
    }
    final LocalKey lk = localAt(blockNumber); // AERE AIP-22 stage 3b-ii
    if (lk == null) {
      return Optional.empty();
    }
    final java.util.Optional<byte[]> sig =
        ((FalconSealScheme) SealSchemes.FALCON_512).signWithParams(lk.key(), message.toArray());
    if (sig.isEmpty()) {
      LOG.warn("AERE PQ PREPARE: Falcon signing failed (ECDSA path unaffected)");
      return Optional.empty();
    }
    final long n = preparesSealed.incrementAndGet();
    // LOG VOLUME IS A DECISION, not an oversight. One line per PREPARE would be two lines per
    // second per node, which is exactly the kind of log that gets trained away (see D-153, where a
    // permanent ERROR made an entire log worthless). The first emission is worth a line, because it
    // is the moment the node starts doing something new; after that, one line every 500, so a
    // testnet still has a number to count.
    if (n == 1L) {
      LOG.info(
          "AERE PQ PREPARE: this node EMITTED its first post-quantum seal on a PREPARE, at "
              + "height {} (gate {}={}). From here on its PREPAREs carry a seal.",
          blockNumber,
          PREPARE_ATTACH_PROPERTY,
          prepareAttachBlock());
    } else if (n % 500L == 0L) {
      LOG.info("AERE PQ PREPARE: {} seals emitted on PREPAREs since startup.", n);
    }
    return Optional.of(new FalconSeal(lk.index(), Bytes.wrap(sig.get())));
  }

  /**
   * How many seals this node has emitted on PREPAREs since startup.
   *
   * <p>It exists so that the COVERAGE step can be measured: without a number, arming enforcement
   * would be a bet. Read from the log on a testnet, and from this value in tests.
   *
   * @return the count
   */
  public long preparesSealed() {
    return preparesSealed.get();
  }

  /**
   * Property naming the first height at which this node ATTACHES a post-quantum seal to its own
   * PROPOSAL messages. Absent = never, which is the configuration of every node today.
   *
   * <p>SEPARATE from both the commit and the PREPARE gates, same reason: three layers that arm on
   * three independent decisions must not share a switch, or the day one is turned on becomes a flag
   * day for the others.
   */
  public static final String PROPOSAL_ATTACH_PROPERTY = "aere.pq.proposalPq.attachBlock";

  /** Environment fallback for {@link #PROPOSAL_ATTACH_PROPERTY}. */
  public static final String PROPOSAL_ATTACH_ENV = "AERE_PQ_PROPOSALPQ_ATTACHBLOCK";

  /**
   * The configured PROPOSAL attachment height, read fresh on every call.
   *
   * <p>Absent = {@link Long#MAX_VALUE}, i.e. never. A value that is PRESENT but unreadable REFUSES
   * loudly instead of disarming - the anchor loader's lesson, once per gate, every gate.
   *
   * @return the height, or Long.MAX_VALUE when unset
   */
  public static long proposalAttachBlock() {
    final String raw = resolve(PROPOSAL_ATTACH_PROPERTY, PROPOSAL_ATTACH_ENV);
    if (raw == null || raw.isBlank()) {
      return Long.MAX_VALUE;
    }
    try {
      final long v = Long.parseLong(raw.trim());
      if (v < 0) {
        throw new NumberFormatException("negative");
      }
      return v;
    } catch (final NumberFormatException e) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-PROPOSAL-CONF-01",
          "AERE PQ PROPOSAL: "
              + PROPOSAL_ATTACH_PROPERTY
              + " is set to '"
              + raw
              + "', which is not a non-negative block height. A node must REFUSE to start rather "
              + "than silently run with PROPOSAL attachment disarmed: a disarmed node looks exactly "
              + "like a correctly configured one until the day it matters.");
    }
  }

  /**
   * Sign this node's own PROPOSAL, when the PROPOSAL attachment gate is open at this height.
   *
   * <p>Same three requirements as {@link #signPrepare}, for the same three reasons: a key, the
   * commit-layer coverage conditions, and its own height. NEVER throws except for the strict
   * configuration case: a signing failure is a log line and an empty value, because the ECDSA path
   * must not be disturbed.
   *
   * @param blockNumber the height being proposed
   * @param message the domain-separated PROPOSAL message (see PqAnchor.proposalMessage)
   * @return the seal, or empty when any gate is shut
   */
  public Optional<FalconSeal> signProposal(final long blockNumber, final Bytes32 message) {
    if (!signingEnabled) {
      return Optional.empty();
    }
    if (!attachmentArmed(blockNumber)) {
      return Optional.empty();
    }
    if (blockNumber < proposalAttachBlock()) {
      return Optional.empty();
    }
    final LocalKey lk = localAt(blockNumber); // AERE AIP-22 stage 3b-ii
    if (lk == null) {
      return Optional.empty();
    }
    final java.util.Optional<byte[]> sig =
        ((FalconSealScheme) SealSchemes.FALCON_512).signWithParams(lk.key(), message.toArray());
    if (sig.isEmpty()) {
      LOG.warn("AERE PQ PROPOSAL: Falcon signing failed (ECDSA path unaffected)");
      return Optional.empty();
    }
    final long n = proposalsSealed.incrementAndGet();
    // Same log-volume decision as at PREPARE: a proposal is at most one per round per proposer, so
    // this is quieter by nature, but the counter still steps so a testnet has a number to count.
    if (n == 1L) {
      LOG.info(
          "AERE PQ PROPOSAL: this node EMITTED its first post-quantum seal on a PROPOSAL, at "
              + "height {} (gate {}={}). From here on its proposals carry a seal.",
          blockNumber,
          PROPOSAL_ATTACH_PROPERTY,
          proposalAttachBlock());
    } else if (n % 500L == 0L) {
      LOG.info("AERE PQ PROPOSAL: {} seals emitted on PROPOSALs since startup.", n);
    }
    return Optional.of(new FalconSeal(lk.index(), Bytes.wrap(sig.get())));
  }

  /**
   * How many seals this node has emitted on its own PROPOSALs since startup. Exists so the
   * coverage step can be measured, exactly as at PREPARE.
   *
   * @return the count
   */
  public long proposalsSealed() {
    return proposalsSealed.get();
  }

  /**
   * The property that opens the ROUND-CHANGE attachment gate: from this height on, this node's own
   * round-changes carry a Falcon seal. Emission only - enforcement is {@code
   * aere.pq.roundChangePq.forkBlock}, deliberately separate so the fleet can emit long before any
   * node refuses, exactly as at PREPARE and PROPOSAL.
   */
  public static final String ROUNDCHANGE_ATTACH_PROPERTY = "aere.pq.roundChangePq.attachBlock";

  /** Environment fallback for {@link #ROUNDCHANGE_ATTACH_PROPERTY}. */
  public static final String ROUNDCHANGE_ATTACH_ENV = "AERE_PQ_ROUNDCHANGEPQ_ATTACHBLOCK";

  /**
   * The configured ROUND-CHANGE attachment height, read fresh on every call.
   *
   * <p>Absent = {@link Long#MAX_VALUE}, i.e. never. A value that is PRESENT but unreadable REFUSES
   * loudly instead of disarming - the anchor loader's lesson, once per gate, every gate.
   *
   * @return the height, or Long.MAX_VALUE when unset
   */
  public static long roundChangeAttachBlock() {
    final String raw = resolve(ROUNDCHANGE_ATTACH_PROPERTY, ROUNDCHANGE_ATTACH_ENV);
    if (raw == null || raw.isBlank()) {
      return Long.MAX_VALUE;
    }
    try {
      final long v = Long.parseLong(raw.trim());
      if (v < 0) {
        throw new NumberFormatException("negative");
      }
      return v;
    } catch (final NumberFormatException e) {
      throw new ActivationConfigException(
          ActivationConfigException.Kind.SYNTAX,
          "AERE-PQC-ROUNDCHANGE-CONF-01",
          "AERE PQ ROUNDCHANGE: "
              + ROUNDCHANGE_ATTACH_PROPERTY
              + " is set to '"
              + raw
              + "', which is not a non-negative block height. A node must REFUSE to start rather "
              + "than silently run with ROUND-CHANGE attachment disarmed: a disarmed node looks "
              + "exactly like a correctly configured one until the day it matters.");
    }
  }

  /**
   * Sign this node's own ROUND-CHANGE, when the ROUND-CHANGE attachment gate is open at this
   * height.
   *
   * <p>Same three requirements as {@link #signPrepare} and {@link #signProposal}, for the same
   * three reasons: a key, the commit-layer coverage conditions, and its own height. NEVER throws
   * except for the strict configuration case: a signing failure is a log line and an empty value,
   * because the ECDSA path must not be disturbed.
   *
   * @param blockNumber the height the round-change targets
   * @param message the domain-separated ROUND-CHANGE message (see PqAnchor.roundChangeMessage)
   * @return the seal, or empty when any gate is shut
   */
  public Optional<FalconSeal> signRoundChange(final long blockNumber, final Bytes32 message) {
    if (!signingEnabled) {
      return Optional.empty();
    }
    if (!attachmentArmed(blockNumber)) {
      return Optional.empty();
    }
    if (blockNumber < roundChangeAttachBlock()) {
      return Optional.empty();
    }
    final LocalKey lk = localAt(blockNumber); // AERE AIP-22 stage 3b-ii
    if (lk == null) {
      return Optional.empty();
    }
    final java.util.Optional<byte[]> sig =
        ((FalconSealScheme) SealSchemes.FALCON_512).signWithParams(lk.key(), message.toArray());
    if (sig.isEmpty()) {
      LOG.warn("AERE PQ ROUNDCHANGE: Falcon signing failed (ECDSA path unaffected)");
      return Optional.empty();
    }
    final long n = roundChangesSealed.incrementAndGet();
    // Round-changes only exist when rounds FAIL, so on a healthy chain this counter barely moves;
    // it still steps so a testnet that forces round-changes has a number to count.
    if (n == 1L) {
      LOG.info(
          "AERE PQ ROUNDCHANGE: this node EMITTED its first post-quantum seal on a ROUND-CHANGE, "
              + "at height {} (gate {}={}). From here on its round-changes carry a seal.",
          blockNumber,
          ROUNDCHANGE_ATTACH_PROPERTY,
          roundChangeAttachBlock());
    } else if (n % 100L == 0L) {
      LOG.info("AERE PQ ROUNDCHANGE: {} seals emitted on ROUND-CHANGEs since startup.", n);
    }
    return Optional.of(new FalconSeal(lk.index(), Bytes.wrap(sig.get())));
  }

  /**
   * How many seals this node has emitted on its own ROUND-CHANGEs since startup. Exists so the
   * coverage step can be measured, exactly as at PREPARE and PROPOSAL.
   *
   * @return the count
   */
  public long roundChangesSealed() {
    return roundChangesSealed.get();
  }

  /**
   * Verify a Falcon seal against the registry public key for its validator index. Never throws.
   *
   * @param validatorIndex the signer index
   * @param commitHash the commit hash that was signed
   * @param signature the Falcon signature bytes
   * @return true iff a registry public key exists for the index and the signature verifies
   */
  public boolean verify(final int validatorIndex, final Bytes commitHash, final Bytes signature) {
    return verifyWithKey(registry.get(validatorIndex), validatorIndex, commitHash, signature);
  }

  /**
   * D-081. The Falcon public key registered for an index AT A HEIGHT: the one carried by the
   * registry the chain's schedule makes active there.
   *
   * <p>WHY A HEIGHT IS NEEDED AT ALL. A certificate inside a block at height h was produced under
   * the key set the chain required at h. After a rotation the node's own head registry is a
   * different key set, so checking an old block against it fails for a reason that has nothing to do
   * with the block. Cosmos ADR-016 states the same requirement for the same reason and keeps a
   * height-to-key mapping; the only difference here is that ours is never pruned, because this chain
   * has no unbonding period and a node syncing from genesis verifies every block ever produced.
   *
   * <p>Returns the head registry's key when no binding is active at that height, which is every
   * height below the schedule's first entry and every height on a chain with no schedule at all. So
   * a node on chain 2800 as it stands today gets exactly what it got before D-081.
   */
  private FalconPublicKeyParameters keyAt(
      final long blockNumber, final int validatorIndex, final boolean historic) {
    // AERE AIP-22 stage 3b: from H_k the key of an index is the one of the v3 epoch in force at this
    // SAME height (the caller's convention is kept: the parent of an anchor for its certificate). No
    // row or no key there means no key: never a fall-back to the registries below, which above H_k
    // are no longer the key set the chain requires. Below H_k (and disarmed) nothing changes.
    if (AerePqIdentity.keysFromV3(blockNumber)) {
      return AerePqIdentity.v3KeyAt(blockNumber, validatorIndex, "falcon-512")
          .map(pk -> new FalconPublicKeyParameters(FalconParameters.falcon_512, pk))
          .orElse(null);
    }
    final PqRegistryHash.Schedule schedule = this.registryBindingSchedule;
    final PqRegistryHash.RegistrySet set = this.registryBindingSet;
    if (schedule == null || set == null) {
      return headRegistryKeyOrRefuse(
          blockNumber, validatorIndex, "no schedule was ever loaded", historic);
    }
    final Optional<PqRegistryHash.ScheduleEntry> required =
        PqRegistryHash.requiredHashAt(schedule, blockNumber);
    if (required.isEmpty()) {
      // D-228. The only historical question ever asked one block below the schedule's first entry
      // is about the certificate carried by the block at blockNumber+1, whose governing registry
      // is the one bound EXACTLY at blockNumber+1. Answer it from that entry's VERIFIED bound
      // registry, never from the unverified head file. Exactly one block: at blockNumber+2 below
      // the schedule nothing changes.
      final Optional<PqRegistryHash.ScheduleEntry> nextEntry =
          PqRegistryHash.requiredHashAt(schedule, blockNumber + 1);
      if (nextEntry.isPresent() && nextEntry.get().block() == blockNumber + 1) {
        final Optional<PqRegistryHash.Registry> boundNext =
            PqRegistryHash.registryAt(schedule, set, blockNumber + 1);
        if (boundNext.isPresent()) {
          for (final PqRegistryHash.Entry e : boundNext.get().entries()) {
            if (e.index() == validatorIndex) {
              return new FalconPublicKeyParameters(FalconParameters.falcon_512, e.publicKey());
            }
          }
          return null;
        }
      }
      return headRegistryKeyOrRefuse(
          blockNumber, validatorIndex, "the schedule binds no registry at this height", historic);
    }
    final String cacheKey = required.get().block() + ":" + validatorIndex;
    final FalconPublicKeyParameters cached = historicalKeys.get(cacheKey);
    if (cached != null) {
      return cached;
    }
    final Optional<PqRegistryHash.Registry> active =
        PqRegistryHash.registryAt(schedule, set, blockNumber);
    if (active.isEmpty()) {
      // The entry active here is covered by nothing this node holds. Fail closed: no key, so no
      // seal verifies, and the per-block binding rule has already refused the header for the same
      // reason. Silence here would be the node deciding a question it cannot answer.
      return null;
    }
    for (final PqRegistryHash.Entry e : active.get().entries()) {
      if (e.index() == validatorIndex) {
        final FalconPublicKeyParameters pub =
            new FalconPublicKeyParameters(FalconParameters.falcon_512, e.publicKey());
        historicalKeys.put(cacheKey, pub);
        return pub;
      }
    }
    return null;
  }

  /**
   * AERE AIP-22 stage 3b. The Falcon-512 public key (the 896-byte h, as the registries carry it) that
   * the chain's registries give an index at a height, through the same history door as a received
   * header. Used by the continuity guard at H_k - 1, where the v3 epochs do not yet supply keys.
   *
   * @param blockNumber the height
   * @param validatorIndex the registry index
   * @return the key, or empty when the registries give none there
   */
  public Optional<byte[]> publicKeyBytesAtHistoric(final long blockNumber, final int validatorIndex) {
    final FalconPublicKeyParameters k = keyAt(blockNumber, validatorIndex, true);
    return k == null ? Optional.empty() : Optional.of(k.getH().clone());
  }

  /**
   * D-081. The validator ADDRESS bound to a registry index at a height.
   *
   * <p>D2 HARDENING (b-v2): PRIVATE, with the caller's motive as an argument. The two public
   * doors are {@link #addressForIndexAtHistoric} and {@link #addressForIndexAtOwnHead}, each of
   * which passes a constant. Nothing outside this file can choose the value, so the one shared
   * resolution body cannot drift between the two paths and no caller can pick the wrong flag.
   *
   * @param blockNumber the height of the header being validated
   * @param validatorIndex the registry index carried by a Falcon seal
   * @param historic true when the subject is a header this node received, false when it is this
   *     node's own head or the block it is building
   * @return the bound address, or null when the index is unregistered at that height or the
   *     registry active there is not address-bound
   */
  private Address addressAt(
      final long blockNumber, final int validatorIndex, final boolean historic) {
    final PqRegistryHash.Schedule schedule = this.registryBindingSchedule;
    final PqRegistryHash.RegistrySet set = this.registryBindingSet;
    if (schedule == null || set == null) {
      return headRegistryAddressOrRefuse(
          blockNumber, validatorIndex, "no schedule was ever loaded", historic);
    }
    if (PqRegistryHash.requiredHashAt(schedule, blockNumber).isEmpty()) {
      // D-228. Same alignment as in keyAt: one block below the schedule's first entry the subject
      // is the certificate of the block at blockNumber+1, governed by the registry bound EXACTLY
      // there, so the answer comes from that entry's VERIFIED bound registry and mirrors what
      // this method answers at blockNumber+1 itself.
      final Optional<PqRegistryHash.ScheduleEntry> nextEntry =
          PqRegistryHash.requiredHashAt(schedule, blockNumber + 1);
      if (nextEntry.isPresent() && nextEntry.get().block() == blockNumber + 1) {
        final Optional<PqRegistryHash.Registry> boundNext =
            PqRegistryHash.registryAt(schedule, set, blockNumber + 1);
        if (boundNext.isPresent()) {
          if (!boundNext.get().addressBound()) {
            return null;
          }
          for (final PqRegistryHash.Entry e : boundNext.get().entries()) {
            if (e.index() == validatorIndex && e.address() != null) {
              return Address.wrap(Bytes.wrap(e.address()));
            }
          }
          return null;
        }
      }
      return headRegistryAddressOrRefuse(
          blockNumber, validatorIndex, "the schedule binds no registry at this height", historic);
    }
    final Optional<PqRegistryHash.Registry> active =
        PqRegistryHash.registryAt(schedule, set, blockNumber);
    if (active.isEmpty() || !active.get().addressBound()) {
      return null;
    }
    for (final PqRegistryHash.Entry e : active.get().entries()) {
      if (e.index() == validatorIndex && e.address() != null) {
        return Address.wrap(Bytes.wrap(e.address()));
      }
    }
    return null;
  }

  /**
   * D-081 / D2 HARDENING (b-v2). THE HISTORY DOOR. Verify a Falcon seal carried by a header this
   * node RECEIVED, against the key set the chain required at that height.
   *
   * <p>WHY THE MOTIVE IS IN THE NAME AND NOT IN THE HEIGHT, measured on 2026-08-06. The first shape
   * of hardening (b) refused whenever no height binding existed at or above the arming height, and
   * decided that from the block number alone. That stopped the two paths that work on THIS NODE'S
   * OWN head: restoring seals from disk after a restart, and proposing. Six tests went red, five in
   * {@code PqSealPersistenceTest} and one in {@code PqForkValidatorSetChangeTest}, and the D078
   * message says the consequence outright - the node refuses to propose, so it stops producing
   * blocks. In every one of the six the number presented to the guard was 1030 against an arming
   * height of 1000, identical to what a real historical question would present in the same process
   * in the same second. So the distinction moved into the question.
   *
   * <p>Reaching THIS method means the node is judging somebody else's claim about a height it did
   * not build. "Which keys were in force here" then has an answer that is not this node's current
   * registry, and answering from the head registry anyway is D2/T2 verbatim: a header produced under
   * one key set checked against another, with success reported.
   *
   * @param blockNumber the height of the header carrying the seal
   * @param validatorIndex the signer index
   * @param commitHash the message that was signed
   * @param signature the Falcon signature bytes
   * @return true iff a key was bound for that index AT THAT HEIGHT and the signature verifies
   */
  public boolean verifyAtHistoric(
      final long blockNumber,
      final int validatorIndex,
      final Bytes commitHash,
      final Bytes signature) {
    return verifyWithKey(
        keyAt(blockNumber, validatorIndex, true), validatorIndex, commitHash, signature);
  }

  /**
   * D2 HARDENING (b-v2). THE OWN-HEAD DOOR. Verify a Falcon seal over a block this node holds as its
   * own head, or is building right now.
   *
   * <p>It does not refuse for a missing height binding, because at this node's own head the head
   * registry IS the answer by construction. A wrong local acceptance cannot manufacture history: the
   * certificate is re-checked by the other six validators through {@code PqAnchorSealsRule}, which
   * goes through {@link #verifyAtHistoric} at the parent's height. The cost of a local mistake is
   * one lost proposer round, not a branch.
   *
   * <p>What it still refuses: a height the schedule DOES cover with a registry this node does not
   * hold. That is not a missing binding, it is a node running a registry the chain has moved off,
   * and it fails closed on both doors - see the {@code registryAt} branch of {@link #keyAt}.
   *
   * @param blockNumber this node's own head, or the block it is sealing
   * @param validatorIndex the signer index
   * @param commitHash the message that was signed
   * @param signature the Falcon signature bytes
   * @return true iff a key exists for the index there and the signature verifies
   */
  public boolean verifyAtOwnHead(
      final long blockNumber,
      final int validatorIndex,
      final Bytes commitHash,
      final Bytes signature) {
    return verifyWithKey(
        keyAt(blockNumber, validatorIndex, false), validatorIndex, commitHash, signature);
  }

  /**
   * D-081 / D2 HARDENING (b-v2). THE HISTORY DOOR, address half. See {@link #verifyAtHistoric}.
   *
   * @param blockNumber the height of the header being validated
   * @param validatorIndex the registry index carried by a Falcon seal
   * @return the bound address, or null when nothing binds that index at that height
   */
  public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
    // AERE AIP-22 stage 3b: from H_k the index names the v3 row directly (its id), like its key
    if (AerePqIdentity.keysFromV3(blockNumber)) {
      return AerePqIdentity.v3IdAt(blockNumber, validatorIndex).orElse(null);
    }
    return identityOf(addressAt(blockNumber, validatorIndex, true), blockNumber);
  }

  /**
   * D2 HARDENING (b-v2). THE OWN-HEAD DOOR, address half. See {@link #verifyAtOwnHead}.
   *
   * @param blockNumber this node's own head, or the block it is building
   * @param validatorIndex the registry index
   * @return the bound address, or null
   */
  public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
    // AERE AIP-22 stage 3b: from H_k the index names the v3 row directly (its id), like its key
    if (AerePqIdentity.keysFromV3(blockNumber)) {
      return AerePqIdentity.v3IdAt(blockNumber, validatorIndex).orElse(null);
    }
    return identityOf(addressAt(blockNumber, validatorIndex, false), blockNumber);
  }

  /** AERE AIP-22 stage 3: the registry's classical address for an index, as the identity of the height. */
  private static Address identityOf(final Address registryAddress, final long blockNumber) {
    return registryAddress == null ? null : AerePqIdentity.author(registryAddress, blockNumber);
  }

  /**
   * D2 HARDENING (b). The one decision the whole hardening turns on, isolated so that removing it is
   * a one-line edit and the negative control can prove the D2 test goes red without it.
   *
   * <p>THE MEASURED DEFECT. Both height-resolved lookups used to answer a height they had no binding
   * for by returning the HEAD registry - the key set in force right now. Below the arming height
   * that is correct and costs nothing: no certificate is being judged there. At and above it, it is
   * D2/T2 verbatim: "an armed node verifies a year-old header against the keys it holds today", so
   * one rotation makes every block between the arming height and the rotation unverifiable, and the
   * node reports success while doing it. Refusing is the only answer that does not assert a check
   * that was not performed.
   *
   * <p>WHAT A REFUSAL COSTS AND WHY IT IS THE CHEAPER FAILURE. A null key makes every seal fail, so
   * {@code PqAnchorSealsRule} refuses the header and the node stops at the first block at or above
   * the arming height. It stops; it does not fork. A node that cannot say which keys were in force
   * cannot forge a competing history either, and the repair is to configure {@code
   * config.pqRegistryHash} plus {@code aere.falcon.registry.history} and restart. Compare the
   * silence this replaces, where the same node imports the whole chain and calls it verified.
   *
   * <p>D2 HARDENING (b-v2), 2026-08-06. The condition gained ONE term, {@code historic}, and
   * that term is the whole of the second repair. The first shape refused on height alone; the
   * six tests it turned red were all asking about this node's OWN head at height 1030 with an
   * arming height of 1000, which is the same pair of numbers a genuinely historical question
   * presents. The block number cannot tell them apart. The caller can, and now says so.
   *
   * @param blockNumber the height being asked about
   * @param validatorIndex the registry index
   * @param why the reason no height binding was found, for the log
   * @param historic true when the subject is a received header, false for this node's own head
   * @return the head registry's key when not historic or below the arming height, else null
   */
  private FalconPublicKeyParameters headRegistryKeyOrRefuse(
      final long blockNumber,
      final int validatorIndex,
      final String why,
      final boolean historic) {
    if (!historic || blockNumber < anchorArmedFrom()) {
      return registry.get(validatorIndex);
    }
    shoutUnboundHeight(blockNumber, why);
    return null;
  }

  /**
   * D2 HARDENING (b). The address half of {@link #headRegistryKeyOrRefuse}, with the same rule and
   * for the same reason: at and above the arming height an unbound height has no answer, and {@code
   * PqAnchorSealsRule} refuses an index it cannot bind to an address rather than skipping it.
   *
   * <p>D2 HARDENING (b-v2): same one added term as {@link #headRegistryKeyOrRefuse}.
   *
   * @param blockNumber the height being asked about
   * @param validatorIndex the registry index
   * @param why the reason no height binding was found, for the log
   * @param historic true when the subject is a received header, false for this node's own head
   * @return the head registry's bound address when not historic or below the arming height, else
   *     null
   */
  private Address headRegistryAddressOrRefuse(
      final long blockNumber,
      final int validatorIndex,
      final String why,
      final boolean historic) {
    if (!historic || blockNumber < anchorArmedFrom()) {
      return addressForIndex(validatorIndex);
    }
    shoutUnboundHeight(blockNumber, why);
    return null;
  }

  /**
   * D2 HARDENING (b). Say it once per configuration change, not once per block: at a 523 ms block
   * period a per-block ERROR is itself a hazard on this fleet, and the refusal is already visible as
   * a stopped node.
   *
   * @param blockNumber the height that has no registry binding
   * @param why the reason
   */
  private void shoutUnboundHeight(final long blockNumber, final String why) {
    if (loggedUnboundArmedHeight.compareAndSet(false, true)) {
      LOG.error(
          "AERE PQC D2: REFUSING to resolve Falcon keys at height {} - this node is ARMED from {} "
              + "and {}. Until 2026-08-06 this fell back to the registry in force at the HEAD, "
              + "which is the D2/T2 defect: a header produced under one key set was checked against "
              + "another, and one key rotation would have made every block above the arming height "
              + "unverifiable while the node reported success. Every header at or above the arming "
              + "height will now be REFUSED until the height-to-registry binding exists. WHAT TO DO: "
              + "put config.pqRegistryHash in the genesis this node booted (first entry exactly at "
              + "the arming height) and name every registry file the schedule covers in {}.",
          blockNumber,
          anchorArmedFrom(),
          why,
          PROPERTY_REGISTRY_HISTORY);
    }
  }

  private boolean verifyWithKey(
      final FalconPublicKeyParameters pub,
      final int validatorIndex,
      final Bytes commitHash,
      final Bytes signature) {
    if (pub == null || commitHash == null || signature == null) {
      return false;
    }
    // AERE AGILITY step 4: verification goes through the scheme layer, on the registry form
    // (raw h, 896 bytes). verifyRaw never throws; a false here is an invalid seal,
    // exactly the old contract.
    final boolean valid =
        SealSchemes.FALCON_512.verifyRaw(pub.getH(), commitHash.toArray(), signature.toArray());
    if (!valid) {
      LOG.debug("AERE PQC: Falcon seal did not verify for index {}", validatorIndex);
    }
    return valid;
  }
}
