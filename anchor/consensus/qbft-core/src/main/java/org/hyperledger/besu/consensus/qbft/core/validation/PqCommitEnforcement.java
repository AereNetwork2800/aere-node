/*
 * AERE full-PQ consensus (TOP 3 list, item 1), step 1: the enforcement core.
 *
 * WHAT IT DECIDES. From the arming height upward, a Commit message counts toward the 2f+1
 * quorum ONLY if it carries the PQ seal (already transported in CommitPayload, live on the
 * fleet) and the seal (a) exists, (b) has its index bound to the VERY author of the message
 * through the height-indexed registry, (c) verifies over the commit digest. Without a valid
 * PQ seal the vote does not count -- this puts post-quantum into the agreement itself, at the
 * layer where the D-235 header rule could not live (headers between anchors carry no seals;
 * the commit message can carry them all).
 *
 * HOW IT IS WIRED (updated the same night). CommitValidator calls it through the production
 * constructor, which self-installs from fromSystemConfig(): absent property = null =
 * upstream behaviour, DISARMED by default; a broken value = loud refusal, never a silent
 * disarm. The core stays purely testable: the registry is injected (the PqSignerRegistry
 * interface, which refuses by construction to answer without a height -- the D2 inheritance);
 * the singleton enters only through the production factory, exactly like PqAnchorSealsRule.
 */
package org.hyperledger.besu.consensus.qbft.core.validation;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.HybridSealSupport;
import org.hyperledger.besu.consensus.common.bft.HybridSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.PqSchemeSchedule;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.LongPredicate;

import org.apache.tuweni.bytes.Bytes;

/** Height-gated decision: does this Commit's PQ seal let it count toward quorum? */
public final class PqCommitEnforcement {

  /** The disarmed height: no block ever reaches it, so nothing is enforced. */
  public static final long DISARMED = Long.MAX_VALUE;

  /**
   * System property naming the first block height at which a Commit vote no longer counts without
   * a valid post-quantum seal of its own author. Absent = disarmed, today's behaviour. Delivered
   * per node through {@code BESU_OPTS}, like every other AERE consensus switch; there is NO
   * consensus binding on the value, so the fleet must coordinate on it exactly as it does on the
   * anchor heights. Env: {@code AERE_PQ_COMMITPQ_FORKBLOCK}.
   */
  public static final String PROPERTY_FORK_BLOCK = "aere.pq.commitPq.forkBlock";

  /** Environment fallback for {@link #PROPERTY_FORK_BLOCK}. */
  public static final String ENV_FORK_BLOCK = "AERE_PQ_COMMITPQ_FORKBLOCK";

  /**
   * The enforcement the production (4-arg) CommitValidator constructor wires in, read fresh from
   * the system configuration on every call.
   *
   * <p>Absent configuration returns null, which CommitValidator treats as upstream behaviour --
   * the honest default. A PRESENT but unparseable value REFUSES loudly instead of disarming:
   * the paid-for lesson of the anchor loader is that a mistyped value must never start a node
   * silently disarmed ("a mistyped comma boots the node DISARMED"). The throw happens at
   * validator construction, i.e. at the first round the node processes, which is as close to
   * startup as this layer can get.
   *
   * @return the armed enforcement, or null when the property is not set anywhere
   * @throws IllegalStateException AERE-PQC-COMMIT-CONF-01 when the value is present but not a
   *     non-negative decimal block height
   */
  public static PqCommitEnforcement fromSystemConfig() {
    String raw = System.getProperty(PROPERTY_FORK_BLOCK);
    if (raw == null) {
      raw = System.getenv(ENV_FORK_BLOCK);
    }
    if (raw == null) {
      return null;
    }
    final long armedFrom;
    try {
      armedFrom = Long.parseLong(raw.trim());
      if (armedFrom < 0) {
        throw new NumberFormatException("negative");
      }
    } catch (final NumberFormatException e) {
      throw new IllegalStateException(
          "AERE-PQC-COMMIT-CONF-01: "
              + PROPERTY_FORK_BLOCK
              + " is set but not a non-negative block height: '"
              + raw
              + "'. A mistyped value must refuse, never silently disarm.");
    }
    // AERE HYBRID: when the node has the schedule+registry pair configured, enforcement
    // receives it too, so from the hybrid step of the schedule onward a vote without ALL the
    // required schemes does not count. Without the pair, this stays exactly the Falcon
    // enforcement we had until now.
    final HybridSealSupport hybrid = HybridSealSupport.instance();
    if (hybrid.schedule().isPresent()) {
      return new PqCommitEnforcement(
          armedFrom,
          PqSignerRegistry.falconSealSupport(),
          hybrid.schedule().get(),
          hybrid.registry().orElseThrow());
    }
    return new PqCommitEnforcement(armedFrom, PqSignerRegistry.falconSealSupport());
  }

  private final long armedFromBlock;
  private final PqSignerRegistry registry;
  // AERE HIBRID: null in Falcon-only mode, which is every node today.
  private final PqSchemeSchedule schemeSchedule;
  private final HybridSignerRegistry hybridRegistry;
  private final LongPredicate extrasRequiredAt;
  // AIP-22 stage 2: the origin of the anchor grids, read lazily so tests need no live config
  private final java.util.function.LongSupplier anchorBlock;

  /**
   * @param armedFromBlock first block height (inclusive) at which enforcement applies; use
   *     {@link #DISARMED} for the today-behaviour
   * @param registry the height-aware signer registry (injected, never a singleton)
   */
  public PqCommitEnforcement(final long armedFromBlock, final PqSignerRegistry registry) {
    this(armedFromBlock, registry, null, null);
  }

  /**
   * Enforcement that also demands the HYBRID schemes a schedule requires at each height.
   *
   * <p>AERE HIBRID (2026-08-25). Above the arming height a vote must carry, besides the Falcon
   * seal checked by the Falcon-only path, a valid seal for EVERY other scheme the schedule names
   * at that height. The point of a hybrid is that the two families fail independently, so a
   * partially satisfied certificate is worth exactly as much as the weakest family present, which
   * is why a missing scheme refuses rather than degrades.
   *
   * <p>NO REGISTRY-ALIGNMENT ASSUMPTION. The hybrid registry and the legacy Falcon registry are
   * two files, and the paid-for lesson of D-191 is that a pair of files that must agree will one
   * day not agree. So this code never assumes their index spaces line up: an extra seal must
   * carry the SAME validator index as the Falcon seal on the same message, and that index must
   * resolve, IN THE HYBRID REGISTRY, to the very author of the message. Both facts are checked,
   * neither is assumed.
   *
   * @param armedFromBlock first block height (inclusive) at which enforcement applies
   * @param registry the height-aware Falcon signer registry
   * @param schemeSchedule which schemes are required at which height; null for Falcon-only
   * @param hybridRegistry per-validator public keys per scheme; null for Falcon-only
   */
  public PqCommitEnforcement(
      final long armedFromBlock,
      final PqSignerRegistry registry,
      final PqSchemeSchedule schemeSchedule,
      final HybridSignerRegistry hybridRegistry) {
    this(armedFromBlock, registry, schemeSchedule, hybridRegistry, anchorParentByConfig());
  }

  /**
   * ANCHOR PARENTS ONLY (2026-09-03, D-329). An SLH-DSA-SHA2-128s signature costs seconds in this
   * runtime; demanded on EVERY commit it stretched the testnet from 0.5 s to 4 s per block. The
   * extra seal is only ever USED in the certificate of the next anchor, which is built from the
   * seals heard over the anchor's PARENT. So the extra scheme seals are required (and emitted, see
   * QbftRound) only on commits over a block whose successor is an anchor height. Falcon stays on
   * every commit, exactly as before.
   *
   * @return the predicate "the block at this height is the parent of an anchor", from the live
   *     anchor configuration
   */
  public static LongPredicate anchorParentByConfig() {
    return h -> PqAnchorProducer.config().anchorAppliesAt(h + 1L);
  }

  // E07 (2026-11-08): a proof may name the predicate of the grammar; null = the live configuration (production)
  private static volatile LongPredicate grammarExtrasForTesting;

  /**
   * AERE stage E (b), E07 (2026-11-08; AIP-22 10.4 (b), "The Commit payload from H_e"): the predicate of the commit GRAMMAR from
   * H_e, the one place the decoder asks whether the extra (non-Falcon) scheme seals are required on a commit of this height. It is
   * the predicate {@link #judge} counts with in production, read from the live configuration: the block is the parent of an
   * anchor ({@link #anchorParentByConfig()}: {@code anchorAppliesAt(h + 1)}, false under the brake, so a braked chain carries no
   * extras), the node has the hybrid schedule, and the anchor at {@code h + 1} requires a scheme other than Falcon-512. A
   * configuration that cannot be read answers "required" (a decoder that cannot judge refuses, it never lets an extra through
   * where it may not be).
   *
   * @param height the height of the commit
   * @return true when the extras are required at that height
   */
  public static boolean extrasRequiredByGrammar(final long height) {
    final LongPredicate forTesting = grammarExtrasForTesting;
    if (forTesting != null) {
      return forTesting.test(height);
    }
    try {
      if (!anchorParentByConfig().test(height)) {
        return false;
      }
      final HybridSealSupport hybrid = HybridSealSupport.instance();
      if (hybrid.schedule().isEmpty()) {
        return false;
      }
      for (final String scheme :
          hybrid.schedule().get().schemesRequiredForAnchor(height + 1L, PqAnchorProducer.config().anchorBlock())) {
        if (!SealSchemes.FALCON_512.id().equals(scheme)) {
          return true;
        }
      }
      return false;
    } catch (final RuntimeException e) {
      return true;
    }
  }

  /**
   * E07: the grammar's predicate for a proof (null restores the live configuration).
   *
   * @param predicate the predicate, or null
   */
  public static void useGrammarExtrasForTesting(final LongPredicate predicate) {
    grammarExtrasForTesting = predicate;
  }

  /**
   * Full constructor.
   *
   * @param extrasRequiredAt at which heights the extra (non-Falcon) scheme seals are demanded on a
   *     commit; production passes {@link #anchorParentByConfig()}
   */
  public PqCommitEnforcement(
      final long armedFromBlock,
      final PqSignerRegistry registry,
      final PqSchemeSchedule schemeSchedule,
      final HybridSignerRegistry hybridRegistry,
      final LongPredicate extrasRequiredAt) {
    this(
        armedFromBlock,
        registry,
        schemeSchedule,
        hybridRegistry,
        extrasRequiredAt,
        () -> PqAnchorProducer.config().anchorBlock());
  }

  /**
   * Full constructor with an explicit anchor-grid origin (AIP-22 stage 2), for proofs that run
   * a per-scheme interval schedule without the process-wide anchor configuration.
   *
   * @param anchorBlock supplies the chain's anchor activation height, origin of every grid
   */
  public PqCommitEnforcement(
      final long armedFromBlock,
      final PqSignerRegistry registry,
      final PqSchemeSchedule schemeSchedule,
      final HybridSignerRegistry hybridRegistry,
      final LongPredicate extrasRequiredAt,
      final java.util.function.LongSupplier anchorBlock) {
    this.armedFromBlock = armedFromBlock;
    this.registry = registry;
    this.schemeSchedule = schemeSchedule;
    this.hybridRegistry = hybridRegistry;
    this.extrasRequiredAt = extrasRequiredAt;
    this.anchorBlock = anchorBlock;
    if ((schemeSchedule == null) != (hybridRegistry == null)) {
      // Half a hybrid configuration is the shape that starts a node believing it enforces
      // something it does not. Refuse at construction, the same stance as every other AERE gate.
      throw new IllegalStateException(
          "AERE-PQC-COMMIT-CONF-03: the scheme schedule and the hybrid registry are a PAIR;"
              + " configure both or neither.");
    }
  }

  /** Whether enforcement is active at {@code height}. */
  public boolean armedAt(final long height) {
    return height >= armedFromBlock;
  }

  /**
   * A refusal, and whether it could change with the state of the registries this enforcement reads.
   *
   * <p>AERE D-412 (2026-09-30). The decision-evidence collector memoizes verdicts so a re-gossiped
   * message is verified once. A refusal that comes from the MESSAGE (no seal, an index bound to
   * another author, a missing scheme) is the same forever; a refusal that comes from the REGISTRY
   * (nothing bound to the index yet, no key, a verifier that threw, a signature that does not verify
   * under whatever key is held now) is not: a late-anchor registry stays PENDING, with every Commit
   * refused, until it activates at run time (D-358 held one PENDING for 55 minutes on 2800). "Does
   * not verify" is counted as registry-dependent on purpose: a missing key and a bad signature give
   * the same answer from outside, and taking a registry fault for a final verdict is the worse error.
   * The texts are exactly those {@link #refusal} has always returned.
   */
  public static final class Refusal {
    private final String text;
    private final boolean dependsOnRegistryState;

    private Refusal(final String text, final boolean dependsOnRegistryState) {
      this.text = text;
      this.dependsOnRegistryState = dependsOnRegistryState;
    }

    private static Optional<Refusal> ofMessage(final String text) {
      return Optional.of(new Refusal(text, false));
    }

    private static Optional<Refusal> ofRegistry(final String text) {
      return Optional.of(new Refusal(text, true));
    }

    /**
     * The refusal text, unchanged.
     *
     * @return the text
     */
    public String text() {
      return text;
    }

    /**
     * Whether the same message could be judged differently once the registry state changes.
     *
     * @return true for a registry-dependent refusal
     */
    public boolean dependsOnRegistryState() {
      return dependsOnRegistryState;
    }
  }

  /**
   * Decide whether a Commit may count toward quorum.
   *
   * @param height the block height the commit targets (the round's sequence number)
   * @param author the RECOVERED author of the signed Commit message (from its ECDSA signature)
   * @param commitDigest the commit digest the PQ seal must have signed
   * @param seal the optional PQ seal carried inside the payload
   * @return empty when the commit counts; otherwise the refusal, with names and numbers
   */
  public Optional<String> refusal(
      final long height,
      final Address author,
      final Hash commitDigest,
      final Optional<FalconSeal> seal) {
    return refusal(height, author, commitDigest, seal, List.of());
  }

  /**
   * Decide whether a Commit may count toward quorum, hybrid certificate included.
   *
   * @param height the block height the commit targets
   * @param author the RECOVERED author of the signed Commit message
   * @param commitDigest the commit digest every seal must have signed
   * @param seal the Falcon seal carried in its own slot
   * @param extraSeals the non-Falcon scheme seals carried alongside it
   * @return empty when the commit counts; otherwise the refusal, with names and numbers
   */
  public Optional<String> refusal(
      final long height,
      final Address author,
      final Hash commitDigest,
      final Optional<FalconSeal> seal,
      final List<SchemeSeal> extraSeals) {
    return judge(height, author, commitDigest, seal, extraSeals).map(Refusal::text);
  }

  /**
   * The same decision as {@link #refusal(long, Address, Hash, Optional, List)}, with the kind of each
   * refusal (AERE D-412): the one place both answers come from, so the text and the kind cannot drift.
   *
   * @param height the block height the commit targets
   * @param author the RECOVERED author of the signed Commit message
   * @param commitDigest the commit digest every seal must have signed
   * @param seal the Falcon seal carried in its own slot
   * @param extraSeals the non-Falcon scheme seals carried alongside it
   * @return empty when the commit counts; otherwise the refusal and whether it depends on the registry
   */
  public Optional<Refusal> judge(
      final long height,
      final Address author,
      final Hash commitDigest,
      final Optional<FalconSeal> seal,
      final List<SchemeSeal> extraSeals) {
    final Optional<Refusal> falconVerdict = falconRefusal(height, author, commitDigest, seal);
    if (falconVerdict.isPresent()
        || !armedAt(height)
        || schemeSchedule == null
        || !extrasRequiredAt.test(height)) {
      return falconVerdict;
    }
    return hybridRefusal(height, author, commitDigest, seal.orElseThrow(), extraSeals);
  }

  /**
   * Every scheme the schedule names at this height, other than Falcon, must be present and valid.
   * The height is an anchor PARENT (that is the only place extras are demanded), so the schemes
   * are those the anchor at {@code height + 1} requires: with per-scheme intervals (AIP-22 stage
   * 2) a commit at the parent of a Falcon-only anchor counts without an SLH-DSA seal.
   */
  private Optional<Refusal> hybridRefusal(
      final long height,
      final Address author,
      final Hash commitDigest,
      final FalconSeal falconSeal,
      final List<SchemeSeal> extraSeals) {
    final Set<String> required =
        schemeSchedule.schemesRequiredForAnchor(height + 1L, anchorBlock.getAsLong());
    for (final String schemeId : required) {
      if (SealSchemes.FALCON_512.id().equals(schemeId)) {
        continue; // already decided by the Falcon path above
      }
      final Optional<SealScheme> scheme = SealSchemes.byId(schemeId);
      if (scheme.isEmpty()) {
        return Refusal.ofRegistry(
            "AERE HIBRID: the schedule requires scheme '" + schemeId + "' at height " + height
                + " and this binary does not implement it - refusing rather than ignoring it");
      }
      final byte wire = scheme.get().wireId();
      SchemeSeal found = null;
      for (final SchemeSeal candidate : extraSeals) {
        if (candidate.getSchemeWireId() == wire) {
          found = candidate;
          break;
        }
      }
      if (found == null) {
        return Refusal.ofMessage(
            "AERE HIBRID: commit at height " + height + " carries no " + schemeId
                + " seal, which the schedule requires - the vote does not count");
      }
      // One identity per message: the hybrid seal must speak for the same validator as the Falcon
      // seal, and that index must be THIS author in the hybrid registry. Neither is assumed.
      if (found.getValidatorIndex() != falconSeal.getValidatorIndex()) {
        return Refusal.ofMessage(
            "AERE HIBRID: " + schemeId + " seal is index " + found.getValidatorIndex()
                + " but the Falcon seal on the same commit is index "
                + falconSeal.getValidatorIndex() + " - one commit, one signer");
      }
      // AIP-22 stage 3b: from H_k the keys and the index->author binding are those of the v3 epoch in force, as in the anchor
      // producer and PqAnchorSealsRule. Paid 2026-09-23 on testnet 28001: this check alone still read the static v2 hybrid
      // registry, so after the rotation at 3,097,600 the ROTATED row (index 2) signed with its new SLH-DSA key and every one of its
      // commits at an anchor's parent was refused here; latent while four other validators sufficed, it stopped the chain at
      // 3,135,679 when the Nethermind validator fell behind.
      final boolean v3 = AerePqIdentity.keysFromV3(height);
      final Optional<Address> boundId =
          v3
              ? AerePqIdentity.v3IdAt(height, found.getValidatorIndex())
              : hybridRegistry
                  .address(found.getValidatorIndex())
                  .map(a -> AerePqIdentity.author(Address.wrap(Bytes.wrap(a)), height));
      if (boundId.isEmpty() || !boundId.get().equals(author)) {
        final String text =
            "AERE HIBRID: index " + found.getValidatorIndex()
                + " is not bound to the commit author " + author
                + (v3 ? " in the v3 epoch in force" : " in the hybrid registry");
        // AERE D-412: nothing bound yet is the registry's state; bound to someone else is the message's
        return boundId.isEmpty() ? Refusal.ofRegistry(text) : Refusal.ofMessage(text);
      }
      final Optional<byte[]> publicKey =
          v3
              ? AerePqIdentity.v3KeyAt(height, found.getValidatorIndex(), schemeId)
              : hybridRegistry.publicKey(found.getValidatorIndex(), schemeId);
      if (publicKey.isEmpty()) {
        return Refusal.ofRegistry(
            "AERE HIBRID: the hybrid registry holds no " + schemeId + " key for index "
                + found.getValidatorIndex());
      }
      final boolean valid;
      try {
        valid =
            scheme
                .get()
                .verifyRaw(
                    publicKey.get(),
                    commitDigest.getBytes().toArray(),
                    found.getSignature().toArray());
      } catch (final RuntimeException e) {
        return Refusal.ofRegistry(
            "AERE HIBRID: " + schemeId + " verification threw at height " + height + ": "
                + e.getMessage());
      }
      if (!valid) {
        return Refusal.ofRegistry(
            roundBoundCode(height)
                + "AERE HIBRID: the " + schemeId + " seal of index " + found.getValidatorIndex()
                + " does NOT verify over the commit digest at height " + height
                + " - the vote does not count");
      }
    }
    return Optional.empty();
  }

  private Optional<Refusal> falconRefusal(
      final long height,
      final Address author,
      final Hash commitDigest,
      final Optional<FalconSeal> seal) {
    if (!armedAt(height)) {
      return Optional.empty();
    }
    if (seal == null || seal.isEmpty()) {
      return Refusal.ofMessage(
          "AERE FULL-PQ: commit at height " + height + " carries NO post-quantum seal and "
              + "enforcement is armed from " + armedFromBlock + " - the vote does not count");
    }
    final FalconSeal fs = seal.get();
    final Address bound;
    try {
      bound = registry.addressForIndexAtOwnHead(height, fs.getValidatorIndex());
    } catch (final RuntimeException e) {
      return Refusal.ofRegistry(
          "AERE FULL-PQ: registry refused index " + fs.getValidatorIndex() + " at height "
              + height + ": " + e.getMessage());
    }
    if (bound == null || !bound.equals(author)) {
      final String text =
          "AERE FULL-PQ: seal index " + fs.getValidatorIndex() + " is bound to "
              + bound + " but the commit was authored by " + author
              + " - a seal cannot vouch for someone else's vote";
      // AERE D-412: an index bound to nobody is a registry that has not activated (D-358 PENDING); one
      // bound to another author is the message claiming someone else's index, the same under any state
      return bound == null ? Refusal.ofRegistry(text) : Refusal.ofMessage(text);
    }
    final boolean valid;
    try {
      valid =
          registry.verifyAtOwnHead(
              height, fs.getValidatorIndex(), commitDigest.getBytes(), fs.getSignature());
    } catch (final RuntimeException e) {
      return Refusal.ofRegistry(
          "AERE FULL-PQ: verification threw for index " + fs.getValidatorIndex() + " at height "
              + height + ": " + e.getMessage());
    }
    if (!valid) {
      return Refusal.ofRegistry(
          roundBoundCode(height)
              + "AERE FULL-PQ: post-quantum seal of index " + fs.getValidatorIndex()
              + " does NOT verify over the commit digest at height " + height
              + " - the vote does not count");
    }
    return Optional.empty();
  }

  /**
   * AERE 1(b) (2026-10-01): from H_r - 1 the "commit digest" a seal is checked against is M_r, the
   * round-bound message of the round the Commit names (the caller hands it in, from the one target
   * object). A seal copied from another round, or given over COMMIT-1, does not verify, and the refusal
   * carries in front the code {@code AERE-PQ-COMMIT-R-01} that the r1b vectors name for this refusal. Below
   * that height the text is today's, byte for byte (L1).
   *
   * <p>CORRECTED 2026-10-09 (1(b) step 11, consumatori/R3): this comment said "the same string as the
   * second client". On that date the second client refused these commits WITHOUT the code (its
   * {@code PqAnchorV3.CommitR01} was defined and used nowhere), a divergence the r1b vectors carried as
   * declared on the four VL-C vectors. Whether both clients write the code is what the r1b conformity
   * judge measures ({@code aips/aip22-conformitate/r1b/judeca-conformitatea-r1b.mjs}); a comment here
   * cannot promise it.
   */
  private static String roundBoundCode(final long height) {
    return org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.commitSealFormAt(
                org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.config(),
                height)
            == org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.CommitSealForm
                .ROUND_BOUND
        ? org.hyperledger.besu.consensus.common.bft.PqAnchorV3.COMMIT_R_01 + ": "
        : "";
  }
}
