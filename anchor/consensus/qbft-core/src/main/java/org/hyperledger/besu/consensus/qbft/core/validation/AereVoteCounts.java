/*
 * AERE D-412 / capul decis (regula D), pasul 1: THE ONE PLACE that decides whether a Commit counts
 * toward a quorum.
 *
 * WHY IT EXISTS. Until now the only code that decided "this Commit counts" was the body of
 * CommitValidator.validate, bound to the one (height, round, digest) of the round that built it.
 * The decided-head design (PROIECT-CAP-DECIS-2026-09-29.md, section 1) needs the SAME predicate in
 * a second place: the decision-evidence collector judges commits of rounds the node never ran, on
 * blocks it only heard about. The paid-for lesson of D-311 is that two copies of one consensus rule
 * drift in silence (the emitter and the verifier of the PQ seal message did, and the testnet
 * stopped). So the predicate is EXTRACTED here, parametrized on the target (height, round, the
 * voted digest and the two digests derived from it), and CommitValidator now calls it; it is not
 * copied.
 *
 * WHAT IT DECIDES, in the order CommitValidator always decided it, with the same refusal texts:
 * the message author is in the set; the payload targets the round; the payload carries the voted
 * digest; the ECDSA committed seal recovers (through AerePqIdentity from H_id) to the message
 * author; and, when enforcement is supplied, the post-quantum seal(s) pass PqCommitEnforcement over
 * the seal message PqAnchorProducer.commitSealMessage names at that height.
 *
 * 2026-09-30 (review of step 1): judge() returns the same verdict with its kind, so the collector can
 * tell a refusal of the MESSAGE (final) from a refusal of the REGISTRY STATE (a late-anchor registry
 * still PENDING, D-358), which must not be remembered as final. refusal() is judge(), text only.
 */
package org.hyperledger.besu.consensus.qbft.core.validation;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV3;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;

import java.util.Collection;
import java.util.Objects;
import java.util.Optional;

/** The shared vote-counting predicate for QBFT Commit messages (AERE D-412, regula D). */
public final class AereVoteCounts {

  private AereVoteCounts() {}

  /**
   * What a Commit is judged against: a height and round, the voted (message) digest of the block
   * at that round, the ECDSA committed-seal digest, and the message the post-quantum seal signs.
   */
  public static final class Target {
    private final ConsensusRoundIdentifier round;
    private final Hash digest;
    private final Hash commitDigest;
    private final Optional<Hash> pqSealMessage;

    /**
     * PRIVATE since 1(b) (2026-10-01, decision H9): the emitter and every verifier get a target only
     * through {@link #of} or {@link #atRound}, so the message the post-quantum seal signs is computed in
     * one place, with the round of the target. An empty PQ message means a round-bound height with a
     * round outside 0..1024: no PQ seal exists there, and {@link AereVoteCounts#judge} refuses a vote
     * under armed enforcement with {@code AERE-PQ-COMMIT-R-03}, never with an exception.
     */
    private Target(
        final ConsensusRoundIdentifier round,
        final Hash digest,
        final Hash commitDigest,
        final Optional<Hash> pqSealMessage) {
      this.round = Objects.requireNonNull(round, "round");
      this.digest = Objects.requireNonNull(digest, "digest");
      this.commitDigest = Objects.requireNonNull(commitDigest, "commitDigest");
      this.pqSealMessage = Objects.requireNonNull(pqSealMessage, "pqSealMessage");
    }

    /**
     * The target CommitValidator's upstream-shaped constructors build from explicit hashes, for the
     * probes inherited from upstream Besu only; production code builds targets with {@link #of}. A
     * gate counts the production callers of those constructors (zero).
     *
     * @param round the height and round the commit must target
     * @param digest the digest the commit payload must carry
     * @param commitDigest the digest the ECDSA committed seal signs at this round
     * @param pqSealMessage the message the post-quantum seal must have signed
     * @return the target
     */
    static Target explicit(
        final ConsensusRoundIdentifier round,
        final Hash digest,
        final Hash commitDigest,
        final Hash pqSealMessage) {
      return new Target(
          round, digest, commitDigest, Optional.of(Objects.requireNonNull(pqSealMessage, "pq")));
    }

    /**
     * The target of a vote for {@code proposalBlock} at {@code round}, computed exactly as the
     * production validator (MessageValidator.SubsequentMessageValidator) computes it: the commit
     * digest from the round-replaced block, the PQ seal message from the one helper the emitter
     * also uses, with the round-0 (on-chain) hash supplied lazily.
     *
     * @param blockInterface the block interface that replaces the round
     * @param proposalBlock the block voted for, in its proposal form at this round
     * @param round the height and round
     * @return the target
     */
    public static Target of(
        final QbftBlockInterface blockInterface,
        final QbftBlock proposalBlock,
        final ConsensusRoundIdentifier round) {
      final QbftBlock commitBlock =
          blockInterface.replaceRoundForCommitBlock(proposalBlock, round.getRoundNumber());
      // 1(b): the round of the TARGET goes into the message (COMMIT-2 from H_r - 1); the round-0
      // on-chain hash stays lazy, so below the anchor form nothing is re-encoded (L1)
      final Optional<Hash> pqSealMessage =
          PqAnchorProducer.commitSealMessage(
                  round.getSequenceNumber(),
                  () ->
                      blockInterface
                          .replaceRoundForCommitBlock(proposalBlock, 0)
                          .getHash()
                          .getBytes(),
                  commitBlock.getHash(),
                  round.getRoundNumber())
              .map(Hash::wrap);
      return new Target(round, proposalBlock.getHash(), commitBlock.getHash(), pqSealMessage);
    }

    /**
     * The target of a vote for the block {@code anyForm} (stored, or a proposal of any round) at
     * the given round: the block is first put in its proposal form at that round. This is the
     * parametrization the decision-evidence collector needs; it goes through {@link #of}.
     *
     * @param blockInterface the block interface that replaces the round
     * @param anyForm the block in any round form
     * @param height the block height
     * @param roundNumber the round
     * @return the target
     */
    public static Target atRound(
        final QbftBlockInterface blockInterface,
        final QbftBlock anyForm,
        final long height,
        final int roundNumber) {
      return of(
          blockInterface,
          blockInterface.replaceRoundForCommitBlock(anyForm, roundNumber),
          new ConsensusRoundIdentifier(height, roundNumber));
    }

    /**
     * The height and round.
     *
     * @return the round identifier
     */
    public ConsensusRoundIdentifier round() {
      return round;
    }

    /**
     * The voted (message) digest, round included.
     *
     * @return the digest
     */
    public Hash digest() {
      return digest;
    }

    /**
     * The ECDSA committed-seal digest.
     *
     * @return the commit digest
     */
    public Hash commitDigest() {
      return commitDigest;
    }

    /**
     * The message the post-quantum seal signs.
     *
     * @return the PQ seal message; empty only at a round-bound height with a round outside 0..1024
     */
    public Optional<Hash> pqSealMessage() {
      return pqSealMessage;
    }
  }

  /**
   * The verdict of the predicate with its kind (2026-09-30): a refusal that comes from the message and
   * the set is FINAL for that message, target and set; one that comes from the state of the PQ
   * registry (PqCommitEnforcement.Refusal#dependsOnRegistryState) may change at run time, so a
   * collector that remembers verdicts must not remember it as final.
   */
  public static final class Judgement {
    private static final Judgement COUNTS = new Judgement(Optional.empty(), false);

    private final Optional<String> refusal;
    private final boolean dependsOnRegistryState;

    private Judgement(final Optional<String> refusal, final boolean dependsOnRegistryState) {
      this.refusal = refusal;
      this.dependsOnRegistryState = dependsOnRegistryState;
    }

    private static Judgement refused(final String text) {
      return new Judgement(Optional.of(text), false);
    }

    /**
     * Whether the commit counts.
     *
     * @return true when it counts
     */
    public boolean counts() {
      return refusal.isEmpty();
    }

    /**
     * The refusal, in CommitValidator's words.
     *
     * @return the refusal, or empty when the commit counts
     */
    public Optional<String> refusal() {
      return refusal;
    }

    /**
     * Whether this refusal can change with the state of the PQ registry (never true for a count).
     *
     * @return true for a registry-dependent refusal
     */
    public boolean dependsOnRegistryState() {
      return dependsOnRegistryState;
    }
  }

  /**
   * Does this Commit count toward the quorum of {@code target}?
   *
   * @param signedPayload the signed commit (its author is the recovered author of the message)
   * @param validators the validator set that decides the voted height
   * @param target the height, round and digests the commit must match
   * @param pqEnforcement the height-gated PQ enforcement, or null for upstream behaviour
   * @return empty when the commit counts; otherwise the refusal, in CommitValidator's words
   */
  public static Optional<String> refusal(
      final SignedData<CommitPayload> signedPayload,
      final Collection<Address> validators,
      final Target target,
      final PqCommitEnforcement pqEnforcement) {
    return judge(signedPayload, validators, target, pqEnforcement).refusal();
  }

  /**
   * The one predicate, with the kind of its refusal. {@link #refusal} is exactly this, text only.
   *
   * @param signedPayload the signed commit (its author is the recovered author of the message)
   * @param validators the validator set that decides the voted height
   * @param target the height, round and digests the commit must match
   * @param pqEnforcement the height-gated PQ enforcement, or null for upstream behaviour
   * @return the judgement
   */
  public static Judgement judge(
      final SignedData<CommitPayload> signedPayload,
      final Collection<Address> validators,
      final Target target,
      final PqCommitEnforcement pqEnforcement) {
    if (!validators.contains(signedPayload.getAuthor())) {
      return Judgement.refused("did not originate from a recognized validator.");
    }

    final CommitPayload payload = signedPayload.getPayload();
    final ConsensusRoundIdentifier targetRound = target.round();

    if (!payload.getRoundIdentifier().equals(targetRound)) {
      return Judgement.refused(
          "did not target expected round " + targetRound + " was " + payload.getRoundIdentifier());
    }

    if (!payload.getDigest().equals(target.digest())) {
      return Judgement.refused(
          "did not contain expected digest " + target.digest() + " was " + payload.getDigest());
    }

    // AERE stage E (b), E07 (2026-11-08; AIP-22 10.4 (b), "The counting rule"): from H_e the commit seal field holds 65 zero bytes
    // and is never recovered; the author is the row the wire seal verified under at decoding (rule (i)), and the vote counts by
    // its post-quantum seals alone: COMMIT-2 under that same row over the message of the block proposed at this round (rule (ii))
    // and the extras the schedule requires (rule (iii)), both judged by the enforcement below, which must be armed (AERE-PQC-E-01
    // arms it at or below H_e; a node without it cannot count a vote from H_e, and says so). Below H_e: today's ECDSA step.
    if (AerePqEcdsaFree.active(targetRound.getSequenceNumber())) {
      if (pqEnforcement == null || !pqEnforcement.armedAt(targetRound.getSequenceNumber())) {
        return Judgement.refused(
            "AERE-E07-COUNT: commit at height "
                + targetRound.getSequenceNumber()
                + " is at or above H_e, where a vote counts by its post-quantum seals alone, and no commit enforcement is armed"
                + " - the vote does not count");
      }
    } else {
      final Address commitSealCreator =
          AerePqIdentity.author(
              Util.signatureToAddress(payload.getCommitSeal(), target.commitDigest()),
              targetRound.getSequenceNumber());

      // AERE D-668 (2026-11-21): a commit seal that does not recover is a null creator (Util.signatureToAddress); refused here
      // with its own reason instead of a NullPointerException out of the vote count
      if (commitSealCreator == null) {
        return Judgement.refused("AERE-D668: the commit seal does not recover to an address");
      }
      if (!commitSealCreator.equals(signedPayload.getAuthor())) {
        return Judgement.refused(
            "Seal was not created by the message transmitter "
                + commitSealCreator
                + " was "
                + signedPayload.getAuthor());
      }
    }

    // AERE full-PQ: above the arming height a commit vote only counts with a valid post-quantum
    // seal bound to this very author. Below it (or with no enforcement supplied) nothing changes.
    if (pqEnforcement != null) {
      if (target.pqSealMessage().isEmpty()) {
        // 1(b): a round-bound height with a round outside 0..1024 has no PQ message at all. Under armed
        // enforcement that vote cannot count (a FINAL refusal: it depends on the message, not on the
        // registry); unarmed, nothing changes, as for every other PQ question.
        return pqEnforcement.armedAt(targetRound.getSequenceNumber())
            ? Judgement.refused(
                PqAnchorV3.COMMIT_R_03
                    + ": commit at height "
                    + targetRound.getSequenceNumber()
                    + " round "
                    + targetRound.getRoundNumber()
                    + " has no round-bound post-quantum message (rounds 0.."
                    + PqAnchorV3.MAX_ROUND
                    + ") - the vote does not count")
            : Judgement.COUNTS;
      }
      return pqEnforcement
          .judge(
              targetRound.getSequenceNumber(),
              signedPayload.getAuthor(),
              target.pqSealMessage().get(),
              payload.getFalconSeal(),
              payload.getExtraSeals())
          .map(r -> new Judgement(Optional.of(r.text()), r.dependsOnRegistryState()))
          .orElse(Judgement.COUNTS);
    }

    return Judgement.COUNTS;
  }
}
