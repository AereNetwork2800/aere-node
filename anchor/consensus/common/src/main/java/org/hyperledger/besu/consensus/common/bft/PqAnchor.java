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

import org.hyperledger.besu.crypto.Hash;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * CERTIFICATE ANCHOR, schema V2: "IT IS CARRIED, NOT REFERENCED".
 *
 * <p>Canonical encoding, anchor digest D and signed message M for the AERE post-quantum certificate
 * anchor. This class is a PURE function library: no singletons, no configuration, no I/O, no state.
 * Everything it computes is a function of its arguments only, which is what makes {@code
 * PqAnchorDigestRule} usable in LIGHT validation.
 *
 * <p><b>Why V2 exists.</b> Today the QBFT block hash covers no proof of any post-quantum seal: the
 * Falcon seal list sits in {@code EncodingType.ALL} only, and both hash pre-images exclude it. You
 * can strip the entire post-quantum attestation from a header and its block hash is unchanged. The
 * earlier design (Option V) tried to fix that by putting the digest of the PARENT's certificate,
 * read out of the PARENT's header, into the child's vanityData. That died on a measurement: over 200
 * consecutive headers read simultaneously from two of our own RPC nodes, with the block hash
 * identical 200/200, the seal ORDER differed on 68 headers and the seal SET differed on 11. The
 * cause is structural, not a bug to patch: {@code RoundState} holds commits in a {@code
 * LinkedHashMap} keyed on author, {@code values()} yields arrival order, and the assembler does not
 * reorder. Every node writes what IT heard. Sorting fixes the order and does NOT fix the set, and no
 * deterministic function of a local set can produce the same output from two different sets.
 *
 * <p><b>What V2 does instead.</b> The certificate over block N-1 is not read out of N-1's header.
 * It is CARRIED in the extraData of block N, chosen by N's proposer and ratified by N's round, and
 * N's vanityData carries its digest over all 32 bytes. The digest therefore depends only on what the
 * PROPOSER WROTE, and those bytes reach every node identically inside the same proposal. A validator
 * never compares the certificate with what it heard: it checks only the threshold, strictly
 * increasing indices, index eligibility in the PARENT's validator set, and k Falcon verifications. A
 * node that heard 7 accepts the proposer's certificate of 5.
 *
 * <p><b>The two pre-images.</b>
 *
 * <pre>
 *   D = keccak256( RLP[ "AERE-PQ-ANCHOR-1", chainId, parentNumber, parentHash, C ] )
 *   M = keccak256( RLP[ "AERE-PQ-COMMIT-1", chainId, blockNumber,  blockHash        ] )
 *   C = RLP[ [idx, sig], [idx, sig], ... ]     indices STRICTLY INCREASING
 * </pre>
 *
 * <p>D occupies all 32 bytes of vanityData: no magic, no version byte, no padding. The budget is 32
 * bytes and cannot grow, because two LIVE length checks require exactly 32 (AereQbftFinalityVerifier
 * .sol line 194 and the second client's decoder). Versioning is by ACTIVATION HEIGHT, not by an
 * in-band version byte, because any format change needs a governance-decided height anyway.
 *
 * <p>HISTORY (the reasoning of 2026-08-01, kept as written for COMMIT-1): M is deliberately NOT the
 * ECDSA commit hash. The commit hash includes the ROUND, which is not in the block-hash pre-image,
 * and rounds above zero do occur on this chain (measured 1 in 307). Defining M over the block HASH
 * makes the message reconstructible by any node holding the parent header: no state, no round, no
 * local memory.
 *
 * <p>CORRECTED 2026-10-01 (D-470, project 1(b)): leaving the round out was the defect, not the
 * feature. Without it a post-quantum commit seal given honestly in one round can be pasted under a
 * forged ECDSA commit of another round (an adversary that breaks ECDSA, A_q), and a certificate can
 * add seals from different rounds into one "quorum" that no single round ever reached. From the
 * configured height {@code aere.pq.commitRoundBlock} (H_r) the commit seal signs {@link
 * #commitMessageRound}: M_r = keccak256(RLP["AERE-PQ-COMMIT-2", chainId, n, r, hash]), the field
 * order of PREPARE-1 and PROPOSAL-1, and the certificate carries that single r ({@link
 * PqAnchorV3}). The round still comes from the COMMIT message (or the certificate), never from a
 * stored header, whose element 3 differs legitimately between nodes. Below H_r nothing changes:
 * {@link #commitMessage} stays, byte for byte, for the history. Which form applies to a block is
 * decided in exactly one place, {@code PqAnchorProducer.commitSealFormAt}.
 *
 * <p>The domain labels are what stops a Falcon signature produced for another subsystem (the
 * AerePQCTxAccount rail, ML-KEM intents, any application message) from being reinterpreted as a
 * consensus seal, and the chainId is what stops a certificate produced on the 442807 proving chain,
 * which runs the SAME binaries and may run the same Falcon keys, from being material here.
 *
 * <p>CONSENSUS IS STILL CLASSICAL secp256k1 ECDSA. This class does not make consensus post-quantum
 * and must never be described as doing so. The post-quantum layer is signature, precompile and
 * account level.
 */
public final class PqAnchor {

  /** Domain label for the anchor digest D. Exactly 16 ASCII bytes. */
  public static final String ANCHOR_DOMAIN = "AERE-PQ-ANCHOR-1";

  /** Domain label for the signed commit message M. Exactly 16 ASCII bytes. */
  public static final String COMMIT_DOMAIN = "AERE-PQ-COMMIT-1";

  /** The anchor domain label as raw bytes. */
  public static final Bytes ANCHOR_DOMAIN_BYTES =
      Bytes.wrap(ANCHOR_DOMAIN.getBytes(StandardCharsets.US_ASCII));

  /** The commit domain label as raw bytes. */
  public static final Bytes COMMIT_DOMAIN_BYTES =
      Bytes.wrap(COMMIT_DOMAIN.getBytes(StandardCharsets.US_ASCII));

  /**
   * Domain label of the ROUND-BOUND commit message M_r (D-470, 1(b), 2026-10-01). Exactly 16 ASCII
   * bytes, like COMMIT-1, so the two can never collide and a COMMIT-1 seal never verifies as a
   * COMMIT-2 one.
   */
  public static final String COMMIT_DOMAIN_2 = "AERE-PQ-COMMIT-2";

  /** The round-bound commit domain label as raw bytes. */
  public static final Bytes COMMIT_DOMAIN_2_BYTES =
      Bytes.wrap(COMMIT_DOMAIN_2.getBytes(StandardCharsets.US_ASCII));

  /**
   * The PREPARE domain label. AERE PQ (2026-08-28).
   *
   * <p>SEPARATE FROM COMMIT, and the separation is a security requirement, not a matter of style.
   * If a PREPARE seal signed the same bytes as a commit seal, an adversary could take a PREPARE
   * seal given HONESTLY by a validator and paste it onto a forged COMMIT: the signature would
   * verify, and the very rule meant to defend the commit would be bypassed. One changed string in
   * the preimage makes the two signatures non-transferable.
   */
  public static final String PREPARE_DOMAIN = "AERE-PQ-PREPARE-1";

  /** The prepare domain label as raw bytes. */
  public static final Bytes PREPARE_DOMAIN_BYTES =
      Bytes.wrap(PREPARE_DOMAIN.getBytes(StandardCharsets.US_ASCII));

  /**
   * The PROPOSAL domain label. AERE PQ (2026-08-30), the next hot-path step after PREPARE.
   *
   * <p>SEPARATE FROM BOTH PREPARE AND COMMIT, for the same non-transferability reason: a seal a
   * proposer gives HONESTLY over its own proposal must not be usable as a vote. A proposal is an
   * OFFER, not a vote - the design note of 2026-08-28 measures that "prepared" needs a full quorum
   * of PREPAREs, proposer included - so its seal must never count as one. One changed string in the
   * preimage is what enforces that at the cryptographic layer instead of by convention.
   */
  public static final String PROPOSAL_DOMAIN = "AERE-PQ-PROPOSAL-1";

  /** The proposal domain label as raw bytes. */
  public static final Bytes PROPOSAL_DOMAIN_BYTES =
      Bytes.wrap(PROPOSAL_DOMAIN.getBytes(StandardCharsets.US_ASCII));

  /**
   * The ROUND-CHANGE domain label. AERE PQ (2026-08-31), the last hot-path message.
   *
   * <p>SEPARATE FROM ALL THREE OTHERS, for the same non-transferability reason. A ROUND-CHANGE is
   * the message that STEERS rounds: a quorum of them opens a new round, and one that claims a
   * prepared block decides WHICH block gets re-proposed. A seal given honestly over a vote or a
   * proposal must not be pasteable onto a round-change, and a round-change seal must not count as
   * either. One changed string in the preimage enforces that cryptographically.
   */
  public static final String ROUNDCHANGE_DOMAIN = "AERE-PQ-ROUNDCHANGE-1";

  /** The round-change domain label as raw bytes. */
  public static final Bytes ROUNDCHANGE_DOMAIN_BYTES =
      Bytes.wrap(ROUNDCHANGE_DOMAIN.getBytes(StandardCharsets.US_ASCII));

  /** Orders Falcon seals by their registry index, ascending. */
  public static final Comparator<FalconSeal> BY_INDEX =
      Comparator.comparingInt(FalconSeal::getValidatorIndex);

  private PqAnchor() {}

  /**
   * Encode the certificate C in its canonical wire form. This is byte-for-byte the shape {@code
   * QbftExtraDataCodec} already writes for the Falcon seal element, so the certificate that is
   * hashed is the certificate that is carried: one logical object, one accepted byte string.
   *
   * @param output the RLP sink to write the certificate list into
   * @param certificate the seals, in the order they are to be encoded
   */
  public static void writeCertificate(
      final RLPOutput output, final Collection<FalconSeal> certificate) {
    output.writeList(
        certificate,
        (seal, rlp) -> {
          rlp.startList();
          rlp.writeIntScalar(seal.getValidatorIndex());
          rlp.writeBytes(seal.getSignature());
          rlp.endList();
        });
  }

  /**
   * The canonical RLP encoding of the certificate C on its own. Used by tests and diagnostics; the
   * digest path writes the certificate directly into the outer list rather than nesting an encoded
   * blob.
   *
   * @param certificate the seals, in the order they are to be encoded
   * @return the canonical RLP bytes of C
   */
  public static Bytes encodeCertificate(final Collection<FalconSeal> certificate) {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    writeCertificate(out, certificate);
    return out.encoded();
  }

  /**
   * Compute the anchor digest D that block N's vanityData must carry, over the certificate block N
   * carries for its PARENT.
   *
   * <p>The certificate is hashed IN THE ORDER GIVEN. It is deliberately not sorted here: sorting
   * inside the digest would let a header with a reordered certificate still match D, which would
   * make the digest rule (cheap, runs in light validation) disagree with the seals rule (expensive,
   * runs only where state exists). Instead BOTH rules require {@link
   * #hasStrictlyIncreasingIndices(Collection)}, so for every ACCEPTED header "the order given" and
   * "sorted" are the same list, and reordering is rejected in light validation too. Producers call
   * {@link #sortedByIndex(Collection)} before writing.
   *
   * @param chainId the chain id, in the pre-image so a certificate from another chain running the
   *     same binaries and possibly the same Falcon keys is not material here
   * @param parentNumber the number of the parent block the certificate attests to
   * @param parentHash the hash of the parent block the certificate attests to
   * @param certificate the carried certificate C, possibly empty (at the activation height itself)
   * @return the 32-byte anchor digest D
   */
  public static Bytes32 anchorDigest(
      final long chainId,
      final long parentNumber,
      final Bytes parentHash,
      final Collection<FalconSeal> certificate) {
    if (parentNumber < 0) {
      throw new IllegalArgumentException(
          "AERE PQ ANCHOR: parentNumber must not be negative (got " + parentNumber + ")");
    }
    if (parentHash == null || parentHash.size() != 32) {
      throw new IllegalArgumentException(
          "AERE PQ ANCHOR: parentHash must be 32 bytes (got "
              + (parentHash == null ? "null" : parentHash.size() + " bytes")
              + ")");
    }
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(ANCHOR_DOMAIN_BYTES);
    out.writeLongScalar(chainId);
    out.writeLongScalar(parentNumber);
    out.writeBytes(parentHash);
    writeCertificate(out, certificate);
    out.endList();
    return Hash.keccak256(out.encoded());
  }

  /**
   * Compute the message M that a validator's Falcon key signs when it seals a block.
   *
   * <p>M is a function of the block HASH, never of the commit hash, so it can be recomputed from the
   * header alone: no round number, no local state, no memory of the round that produced it.
   *
   * @param chainId the chain id
   * @param blockNumber the number of the block being sealed
   * @param blockHash the hash of the block being sealed
   * @return the 32-byte message M that Falcon signs
   */
  public static Bytes32 commitMessage(
      final long chainId, final long blockNumber, final Bytes blockHash) {
    if (blockNumber < 0) {
      throw new IllegalArgumentException(
          "AERE PQ ANCHOR: blockNumber must not be negative (got " + blockNumber + ")");
    }
    if (blockHash == null || blockHash.size() != 32) {
      throw new IllegalArgumentException(
          "AERE PQ ANCHOR: blockHash must be 32 bytes (got "
              + (blockHash == null ? "null" : blockHash.size() + " bytes")
              + ")");
    }
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(COMMIT_DOMAIN_BYTES);
    out.writeLongScalar(chainId);
    out.writeLongScalar(blockNumber);
    out.writeBytes(blockHash);
    out.endList();
    return Hash.keccak256(out.encoded());
  }

  /**
   * The message a PREPARE seal signs: M = keccak256(RLP[PREPARE_DOMAIN, chainId, blockNumber,
   * round, digest]).
   *
   * <p>RUNDA E IN PREIMAGINE, spre deosebire de commit, si asta e al doilea lucru care nu se sare:
   * doua PREPARE-uri ale aceluiasi bloc in runde diferite sunt doua afirmatii diferite, iar un
   * a seal given in one round must not be movable into another. Without the round, a seal from a
   * PREPARE of a failed round could be reused to justify another one.
   *
   * @param chainId the chain id
   * @param blockNumber the height being prepared
   * @param round the round number of the prepare
   * @param digest the block digest the prepare speaks about
   * @return the 32-byte message to sign
   */
  public static Bytes32 prepareMessage(
      final long chainId, final long blockNumber, final int round, final Bytes digest) {
    return roundedMessage(
        "AERE PQ PREPARE", "digest", PREPARE_DOMAIN_BYTES, chainId, blockNumber, round, digest);
  }

  /**
   * The ROUND-BOUND commit message M_r that a validator's post-quantum commit seal signs from the
   * height {@code aere.pq.commitRoundBlock} (D-470, 1(b), 2026-10-01):
   *
   * <pre>
   *   M_r = keccak256( RLP[ "AERE-PQ-COMMIT-2", chainId, n, r, hash ] )
   * </pre>
   *
   * <p>The field order is the PREPARE-1 / PROPOSAL-1 order (decision H1 of the project), produced by
   * the same private builder, so there is one shape for "a round-scoped statement about a block".
   * {@code hash} is the ON-CHAIN hash (round set to 0, seals and certificate excluded), never the
   * ECDSA commit digest; {@code r} is the round of the COMMIT that carries the seal, written as a
   * minimal scalar (round 0 is {@code 0x80}, the empty string).
   *
   * <p>This is a primitive. Production code never calls it directly: it goes through {@code
   * PqAnchorProducer.anchorSealMessage}, the single place that decides the form by height and
   * refuses a round outside 0..{@link PqAnchorV3#MAX_ROUND} with an empty result (code {@code
   * AERE-PQ-COMMIT-R-03}) before this method can see it. The range check here is a second guard for
   * a programming error, not a path a peer can reach.
   *
   * @param chainId the chain id
   * @param blockNumber the number of the block being sealed
   * @param round the round of the commit, 0..{@link PqAnchorV3#MAX_ROUND}
   * @param blockHash the on-chain hash of the block being sealed
   * @return the 32-byte message M_r that Falcon (and every extra scheme) signs
   */
  public static Bytes32 commitMessageRound(
      final long chainId, final long blockNumber, final int round, final Bytes blockHash) {
    if (round > PqAnchorV3.MAX_ROUND) {
      throw new IllegalArgumentException(
          "AERE PQ COMMIT-2: round must be at most "
              + PqAnchorV3.MAX_ROUND
              + " (got "
              + round
              + ")");
    }
    return roundedMessage(
        "AERE PQ COMMIT-2",
        "blockHash",
        COMMIT_DOMAIN_2_BYTES,
        chainId,
        blockNumber,
        round,
        blockHash);
  }

  /**
   * The one builder of every round-scoped message: keccak256(RLP[domain, chainId, n, round, x32]).
   * PREPARE-1, PROPOSAL-1 and COMMIT-2 differ ONLY by the domain (decision H1, 1(b)); one function
   * means the three cannot drift apart in field order or scalar encoding.
   */
  private static Bytes32 roundedMessage(
      final String label,
      final String what,
      final Bytes domain,
      final long chainId,
      final long blockNumber,
      final int round,
      final Bytes x32) {
    if (blockNumber < 0) {
      throw new IllegalArgumentException(
          label + ": blockNumber must not be negative (got " + blockNumber + ")");
    }
    if (round < 0) {
      throw new IllegalArgumentException(
          label + ": round must not be negative (got " + round + ")");
    }
    if (x32 == null || x32.size() != 32) {
      throw new IllegalArgumentException(
          label
              + ": "
              + what
              + " must be 32 bytes (got "
              + (x32 == null ? "null" : x32.size() + " bytes")
              + ")");
    }
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(domain);
    out.writeLongScalar(chainId);
    out.writeLongScalar(blockNumber);
    out.writeLongScalar(round);
    out.writeBytes(x32);
    out.endList();
    return Hash.keccak256(out.encoded());
  }

  /**
   * The 32-byte message a proposer's post-quantum PROPOSAL seal signs.
   *
   * <p>Same shape as {@link #prepareMessage}, different domain, and the ROUND is in the preimage
   * for the same reason: a proposal for the same block in a different round is a different
   * assertion, and a seal from a failed round must not open another one.
   *
   * @param chainId the chain id
   * @param blockNumber the height being proposed
   * @param round the round number of the proposal
   * @param digest the digest of the proposed block
   * @return the 32-byte message to sign
   */
  public static Bytes32 proposalMessage(
      final long chainId, final long blockNumber, final int round, final Bytes digest) {
    return roundedMessage(
        "AERE PQ PROPOSAL", "digest", PROPOSAL_DOMAIN_BYTES, chainId, blockNumber, round, digest);
  }

  /**
   * The 32-byte message a validator's post-quantum ROUND-CHANGE seal signs, for a round-change
   * that carries NO prepared-round metadata.
   *
   * <p>The preimage writes an explicit presence flag of 0 and empty placeholders, so a bare
   * round-change and one prepared at round 0 can never collide: the flag, not the emptiness of a
   * field, is what says whether metadata exists.
   *
   * @param chainId the chain id
   * @param blockNumber the height the round-change targets (its sequence number)
   * @param targetRound the round the sender wants to move to
   * @return the 32-byte message to sign
   */
  public static Bytes32 roundChangeMessage(
      final long chainId, final long blockNumber, final int targetRound) {
    return roundChangePreimage(chainId, blockNumber, targetRound, false, 0, Bytes.EMPTY);
  }

  /**
   * The 32-byte message a validator's post-quantum ROUND-CHANGE seal signs, for a round-change
   * that CLAIMS a prepared block.
   *
   * <p>The prepared metadata is IN the preimage on purpose: a round-change that claims a prepared
   * block decides which block gets re-proposed, so a seal from a bare round-change pasted onto one
   * with metadata (or onto one with different metadata) must not verify. Same shape as {@link
   * #proposalMessage}, its own domain.
   *
   * @param chainId the chain id
   * @param blockNumber the height the round-change targets (its sequence number)
   * @param targetRound the round the sender wants to move to
   * @param preparedRound the round the claimed prepared block was prepared in
   * @param preparedDigest the 32-byte digest of the claimed prepared block
   * @return the 32-byte message to sign
   */
  public static Bytes32 roundChangeMessage(
      final long chainId,
      final long blockNumber,
      final int targetRound,
      final int preparedRound,
      final Bytes preparedDigest) {
    if (preparedRound < 0) {
      throw new IllegalArgumentException(
          "AERE PQ ROUNDCHANGE: preparedRound must not be negative (got " + preparedRound + ")");
    }
    if (preparedDigest == null || preparedDigest.size() != 32) {
      throw new IllegalArgumentException(
          "AERE PQ ROUNDCHANGE: preparedDigest must be 32 bytes (got "
              + (preparedDigest == null ? "null" : preparedDigest.size() + " bytes")
              + ")");
    }
    return roundChangePreimage(chainId, blockNumber, targetRound, true, preparedRound, preparedDigest);
  }

  private static Bytes32 roundChangePreimage(
      final long chainId,
      final long blockNumber,
      final int targetRound,
      final boolean hasPrepared,
      final int preparedRound,
      final Bytes preparedDigest) {
    if (blockNumber < 0) {
      throw new IllegalArgumentException(
          "AERE PQ ROUNDCHANGE: blockNumber must not be negative (got " + blockNumber + ")");
    }
    if (targetRound < 0) {
      throw new IllegalArgumentException(
          "AERE PQ ROUNDCHANGE: targetRound must not be negative (got " + targetRound + ")");
    }
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(ROUNDCHANGE_DOMAIN_BYTES);
    out.writeLongScalar(chainId);
    out.writeLongScalar(blockNumber);
    out.writeLongScalar(targetRound);
    out.writeLongScalar(hasPrepared ? 1 : 0);
    out.writeLongScalar(preparedRound);
    out.writeBytes(preparedDigest);
    out.endList();
    return Hash.keccak256(out.encoded());
  }

  /**
   * Whether the certificate's validator indices are STRICTLY increasing.
   *
   * <p>Strictly increasing does three jobs at once and all three are structural rather than
   * defensive: it fixes ONE accepted order for a given set (closing seal reordering), it makes
   * duplicate indices unrepresentable (closing the "inflate k by repeating a seal" attack in the
   * grammar of the format rather than with a HashSet applied afterwards), and it rejects negative
   * indices when combined with the non-negative check below.
   *
   * @param certificate the carried certificate
   * @return true iff every index is non-negative and each is strictly greater than its predecessor
   */
  public static boolean hasStrictlyIncreasingIndices(final Collection<FalconSeal> certificate) {
    long previous = Long.MIN_VALUE;
    for (final FalconSeal seal : certificate) {
      if (seal == null || seal.getSignature() == null) {
        return false;
      }
      final int index = seal.getValidatorIndex();
      if (index < 0 || index <= previous) {
        return false;
      }
      previous = index;
    }
    return true;
  }

  /**
   * First anchor height of the one historical window on chain 2800 whose certificates carry indices
   * that are distinct but NOT sorted. Measured 2026-08-11 by decoding every anchor header in
   * [13,266,800, 13,269,400] straight off the public endpoint: 82 anchor headers, 46 sorted, 36 not,
   * none without a certificate. The 36 are CONTIGUOUS at the 32-block anchor spacing and nothing
   * outside the window is affected, so the range below is the measured extent, not a guess.
   *
   * <p>DERIVED, not written a second time. The bounds themselves live in {@link PqAnchorLapse},
   * which is the one place a historical window is named, because the SAME interruption that left
   * these certificates unsorted also left their headers without an anchor digest, and a value that
   * appears in two places diverges. This constant is kept because it is the name this class has
   * always used for the first bound.
   */
  public static final long UNORDERED_WINDOW_FIRST = PqAnchorLapse.windows().get(0).firstBlock();

  /** Last anchor height of that window. Its neighbours 13,267,792 and 13,268,976 are both sorted. */
  public static final long UNORDERED_WINDOW_LAST = PqAnchorLapse.windows().get(0).lastBlock();

  /**
   * Whether the certificate's indices are non-negative and pairwise DISTINCT, in any order.
   *
   * <p>This is the part of {@link #hasStrictlyIncreasingIndices(Collection)} that is load bearing
   * against an attacker rather than against ambiguity. Sortedness fixes one accepted order for a
   * given set; distinctness is what makes "inflate k by repeating one seal" unrepresentable in the
   * grammar of the format. A historical exception may relax the first WITHOUT relaxing the second,
   * and this method exists so that the exception cannot accidentally relax both.
   *
   * @param certificate the carried certificate
   * @return true iff every index is non-negative and no index appears twice
   */
  public static boolean hasDistinctNonNegativeIndices(final Collection<FalconSeal> certificate) {
    final java.util.Set<Integer> seen = new java.util.HashSet<>();
    for (final FalconSeal seal : certificate) {
      if (seal == null || seal.getSignature() == null) {
        return false;
      }
      final int index = seal.getValidatorIndex();
      if (index < 0 || !seen.add(index)) {
        return false;
      }
    }
    return true;
  }

  /**
   * Whether a header at {@code blockNumber} may carry this certificate's index ordering.
   *
   * <p><b>Why this exists.</b> During a production interruption on 2026-08-10 some proposers wrote
   * the certificate in the order the commits ARRIVED instead of sorted. {@code RoundState} holds
   * commits in a {@code LinkedHashMap} keyed on author and {@code values()} yields arrival order, so
   * a producer that skips {@link #sortedByIndex(Collection)} writes an unsorted certificate and
   * nothing downstream notices: the anchor digest is taken IN THE ORDER GIVEN, so those headers'
   * digests are perfectly consistent with their own bytes. 36 such headers are canonical today.
   *
   * <p>Nodes already holding the chain never revalidate them, which is exactly why this was invisible
   * for a day. A node syncing from genesis under the plain rule would reject header 13,267,824 and
   * stop there forever. That is the same shape as the base-fee floor episode: the history is what it
   * is, and the exception belongs at VALIDATION, where a header is accepted as written, not in any
   * recomputation. A patch anywhere else moves the error instead of ending it.
   *
   * <p><b>What the exception does NOT relax.</b> Inside the window the certificate must still have
   * non-negative and pairwise distinct indices. Measured 2026-08-11 on all 36 headers: distinct in
   * every one, no negative index in any. So this accepts exactly the history that exists and nothing
   * weaker, and the "repeat one seal to inflate k" attack stays unrepresentable at every height.
   *
   * <p><b>Producers must not call this.</b> {@code PqAnchorProducer} keeps requiring strict
   * sortedness, so no new unsorted header can ever be written, at any height. The window is closed by
   * construction: it is bounded above by a measured constant, so it cannot grow.
   *
   * @param chainId the chain of the header; the unordered exception exists on chain 2800 only (D-428)
   * @param certificate the carried certificate
   * @param blockNumber the number of the header carrying it
   * @return true iff the ordering is acceptable for a header at that height
   */
  public static boolean hasAcceptableIndices(
      final long chainId, final Collection<FalconSeal> certificate, final long blockNumber) {
    if (hasStrictlyIncreasingIndices(certificate)) {
      return true;
    }
    return PqAnchorLapse.isDisarmed(chainId, blockNumber) && hasDistinctNonNegativeIndices(certificate);
  }

  /**
   * Return the certificate sorted by validator index, ascending. Producers use this before writing
   * the certificate into extraData; validators never sort, they require sortedness.
   *
   * @param certificate the seals in any order
   * @return a new list sorted by validator index
   */
  public static List<FalconSeal> sortedByIndex(final Collection<FalconSeal> certificate) {
    final List<FalconSeal> sorted = new ArrayList<>(certificate);
    sorted.sort(BY_INDEX);
    return sorted;
  }
}
