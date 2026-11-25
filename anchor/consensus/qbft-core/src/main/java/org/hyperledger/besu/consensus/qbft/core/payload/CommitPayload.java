/*
 * Copyright ConsenSys AG.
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
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0003-aere-pq-anchor.patch.
 */
package org.hyperledger.besu.consensus.qbft.core.payload;

import org.hyperledger.besu.consensus.common.bft.AerePqEcdsaFree;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqSealed;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV2;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.rlp.RLPException;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.StringJoiner;

import org.apache.tuweni.bytes.Bytes;

/**
 * The Commit payload.
 *
 * <p>AERE hybrid PQC extension: a Commit payload MAY carry an OPTIONAL parallel Falcon-512 seal, so
 * that every validator's post-quantum seal over the commit hash is GOSSIPED alongside the decisive
 * ECDSA commit seal on the same message. The Falcon seal is appended only when present, so a
 * Falcon-less Commit encodes byte-for-byte identically to upstream Besu. When present, the whole
 * payload (including the Falcon seal) is covered by the author's ECDSA signature, binding the
 * claimed Falcon validator index to the sender's identity.
 *
 * <p>AERE FIX-MALEABILITATE: this payload has exactly ONE valid encoding for a given value. See
 * {@link #readFrom(RLPInput)}.
 */
public class CommitPayload extends QbftPayload implements PqSealed {
  private static final int TYPE = QbftV1.COMMIT;

  /**
   * AERE stage E (b), E07 (2026-11-08; AIP-22 10.4 (b), section 9 item 7 of the stage-E plan): the commit seal field from H_e,
   * 65 zero bytes, held through the UNCHECKED constructor ({@code SECPSignature.create} refuses r = 0), so every reader of the
   * field gets an object whose encoding is exactly those 65 bytes. Never recovered.
   */
  public static final SECPSignature ZERO_COMMIT_SEAL =
      new SECPSignature(java.math.BigInteger.ZERO, java.math.BigInteger.ZERO, (byte) 0);

  private final ConsensusRoundIdentifier roundIdentifier;
  private final Hash digest;
  private final SECPSignature commitSeal;
  private final Optional<FalconSeal> falconSeal;
  // AERE HIBRID (2026-08-25): the NON-Falcon scheme seals of a hybrid certificate. Falcon keeps
  // living in the legacy slot above, so one signature has exactly one home and the wire format of
  // a Falcon-only commit is untouched. Empty on every commit the live fleet emits today.
  private final List<SchemeSeal> extraSeals;

  /**
   * Instantiates a new Commit payload (no Falcon seal).
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the commit seal
   */
  public CommitPayload(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal) {
    this(roundIdentifier, digest, commitSeal, Optional.empty());
  }

  /**
   * Instantiates a new Commit payload with an optional parallel Falcon-512 seal.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the ECDSA commit seal (decisive)
   * @param falconSeal the optional parallel post-quantum Falcon seal over the same commit hash
   */
  public CommitPayload(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal,
      final Optional<FalconSeal> falconSeal) {
    this(roundIdentifier, digest, commitSeal, falconSeal, List.of());
  }

  /**
   * Instantiates a new Commit payload carrying a HYBRID post-quantum certificate.
   *
   * <p>AERE HIBRID (2026-08-25), the founder's step two of 2026-08-07. A hybrid certificate is
   * Falcon-512 PLUS a second, structurally unrelated scheme (SLH-DSA/SPHINCS+): if lattices fall
   * the hash-based one holds, and the reverse. Falcon stays in the legacy slot and the OTHER
   * schemes travel here, so:
   *
   * <ul>
   *   <li>a Falcon-only commit encodes byte-for-byte as it does on the live fleet today, which is
   *       the condition for warming this binary without a coordinated flag day;
   *   <li>the two positions are unambiguous by COUNT (0 trailing elements = no PQ, 1 = Falcon
   *       only, 2 = Falcon + extras), so no clever structural sniffing is needed in a consensus
   *       decoder, where cleverness is how D-235-class mistakes are made;
   *   <li>a signature has exactly ONE home, so the two slots can never disagree about Falcon.
   * </ul>
   *
   * <p>The extras are encoded with {@link PqAnchorV2}, the same scheme-tagged codec the V2 anchor
   * certificate uses: one vocabulary, one canonicality discipline, one place to get it wrong.
   *
   * <p>ADDING THIS ELEMENT IS A CONSENSUS BREAKING CHANGE, exactly as {@link #readFrom(RLPInput)}
   * warns: an older binary cannot parse a commit that carries it. What protects the fleet is not
   * leniency, which cannot work, but the EMISSION gate: nothing emits extras until every peer can
   * read them. Same discipline as the Falcon attachment gate.
   *
   * @param roundIdentifier the round identifier
   * @param digest the digest
   * @param commitSeal the ECDSA commit seal (decisive)
   * @param falconSeal the Falcon seal; REQUIRED whenever extras are present
   * @param extraSeals the non-Falcon scheme seals; empty for every commit on the fleet today
   */
  public CommitPayload(
      final ConsensusRoundIdentifier roundIdentifier,
      final Hash digest,
      final SECPSignature commitSeal,
      final Optional<FalconSeal> falconSeal,
      final List<SchemeSeal> extraSeals) {
    this.roundIdentifier = roundIdentifier;
    this.digest = digest;
    this.commitSeal = commitSeal;
    this.falconSeal = falconSeal == null ? Optional.empty() : falconSeal;
    this.extraSeals = extraSeals == null ? List.of() : List.copyOf(extraSeals);
    if (!this.extraSeals.isEmpty()) {
      // The wire format cannot even REPRESENT extras without a Falcon seal, because the slots are
      // told apart by count. Refusing here means an object that could not be written correctly
      // cannot be built at all, instead of failing later at encode time on the consensus path.
      if (this.falconSeal.isEmpty()) {
        throw new IllegalArgumentException(
            "AERE HIBRID: extra scheme seals require the Falcon seal to be present");
      }
      for (final SchemeSeal seal : this.extraSeals) {
        if (seal.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
          throw new IllegalArgumentException(
              "AERE HIBRID: Falcon belongs in its own slot, not in the extras");
        }
      }
      // Validates canonicality and the seal cap NOW, so a payload that cannot be encoded cannot
      // exist. PqAnchorV2.encode throws on a non-canonical or oversized certificate.
      final Bytes unused = PqAnchorV2.encode(this.extraSeals);
      if (unused.isEmpty()) {
        throw new IllegalArgumentException("AERE HIBRID: empty encoding of a non-empty certificate");
      }
    }
  }

  /**
   * Read from rlp input and return commit payload.
   *
   * <p>AERE FIX-MALEABILITATE: this decoder is STRICTLY CANONICAL. The payload is taken as an
   * isolated RLP item, decoded, re-encoded, and the re-encoding must reproduce the received bytes
   * exactly. Anything else is rejected.
   *
   * <p>Why canonical and not forward-tolerant. A Commit is an AUTHENTICATED consensus message:
   * {@code SignedData.create} recovers the author from {@link QbftPayload#hashForSignature()},
   * which is computed from the RE-ENCODED payload, not from the bytes that arrived. Any input the
   * decoder silently ignores therefore does not change the recovered author, so one genuine Commit
   * can be rewritten into several distinct byte strings that all still authenticate to the original
   * validator. QBFT itself is not fooled, because it deduplicates Commits by AUTHOR, so no vote can
   * be forged, stolen or double counted. The gossip layer is, because it deduplicates by message
   * CONTENT. Tolerating ignorable input is therefore purely a message amplification channel into
   * consensus, and it buys nothing in return, for the reason in the next paragraph.
   *
   * <p>What forward tolerance does NOT buy, stated correctly. An earlier version of this method
   * ended both lists with {@code leaveListLenient()} and claimed that this generation of nodes
   * "can never be made to discard a Commit by a newer peer". That claim was FALSE. Consider a
   * future binary that appends a MEANINGFUL element to this payload: it signs over ITS OWN
   * encoding, which includes that element. This binary would skip the element, re-encode WITHOUT
   * it, obtain a different {@code hashForSignature}, ecrecover a different address, and drop the
   * Commit anyway, as coming from a non-validator. Leniency only moves the discard from RLP
   * decoding to author validation; it does not prevent it. The only thing that actually lets an old
   * binary keep accepting a new peer's Commits is for the new peer NOT to change the signed bytes,
   * which is exactly what the attachment gate in {@code FalconSealSupport} enforces.
   *
   * <p>Consequence for future format changes: adding any element to this payload is a CONSENSUS
   * BREAKING change and must be rolled out behind a height gate, never by relying on old nodes to
   * ignore it.
   *
   * @param rlpInput the rlp input
   * @return the commit payload
   * @throws RLPException if the received bytes are not the unique canonical encoding of the payload
   */
  public static CommitPayload readFrom(final RLPInput rlpInput) {
    // Take the payload as a self-contained RLP item so the EXACT bytes received for it are
    // available for the canonicality check below. This also advances the enclosing input past the
    // payload, exactly as the previous enterList/leaveList pair did.
    final RLPInput payloadRlp = rlpInput.readAsRlp();
    final Bytes received = payloadRlp.raw();

    payloadRlp.enterList();
    final ConsensusRoundIdentifier roundIdentifier = readConsensusRound(payloadRlp);
    final Hash digest = Payload.readDigest(payloadRlp);
    // AERE stage E (b), E07 (2026-11-08; AIP-22 10.4 (b), "The Commit payload from H_e"): chosen by the payload height, decoded
    // first. From H_e the commit seal field holds exactly 65 zero bytes and is never decoded as a signature (it is held through
    // the unchecked constructor, so every reader of the field still gets an object); below H_e the grammar is today's.
    final boolean aereEcdsaFree = AerePqEcdsaFree.active(roundIdentifier.getSequenceNumber());
    final SECPSignature commitSeal;
    if (aereEcdsaFree) {
      final Bytes field = payloadRlp.readBytes();
      if (!AereWireSeal.ZERO_SLOT.equals(field)) {
        throw AereWireSeal.form(
            AereWireSeal.CODE_GRAMMAR,
            "the commit seal field of a commit at height " + roundIdentifier.getSequenceNumber()
                + " is not 65 zero bytes (" + field.size() + " bytes)");
      }
      commitSeal = ZERO_COMMIT_SEAL;
    } else {
      commitSeal = payloadRlp.readBytes(SignatureAlgorithmFactory.getInstance()::decodeSignature);
    }

    // AERE hybrid PQC: an OPTIONAL parallel Falcon-512 seal [index, sig] may follow the ECDSA seal.
    // A Falcon-less commit ends the list here and decodes to Optional.empty().
    Optional<FalconSeal> falconSeal = Optional.empty();
    if (!payloadRlp.isEndOfCurrentList()) {
      payloadRlp.enterList();
      final int idx = payloadRlp.readIntScalar();
      final Bytes sig = payloadRlp.readBytes();
      payloadRlp.leaveList();
      falconSeal = Optional.of(new FalconSeal(idx, sig));
    }

    // AERE HIBRID: a SECOND optional element, the non-Falcon scheme seals. Unambiguous by count:
    // it can only be here if the Falcon element above was already consumed, so the two slots can
    // never be confused for one another and no structural sniffing is required.
    List<SchemeSeal> extraSeals = List.of();
    if (!payloadRlp.isEndOfCurrentList()) {
      final Bytes extrasRaw = payloadRlp.readAsRlp().raw();
      try {
        extraSeals = PqAnchorV2.decode(extrasRaw);
      } catch (final RuntimeException e) {
        // A malformed certificate is a malformed MESSAGE. It must surface as an RLP failure so the
        // gossip layer drops it like any other undecodable commit, never as an unchecked throw on
        // the consensus path.
        throw new RLPException("AERE HIBRID: undecodable extra certificate: " + e.getMessage());
      }
      if (extraSeals.isEmpty()) {
        // An empty extras element and an absent one would be two encodings of the same value.
        throw new RLPException("AERE HIBRID: empty extra certificate must be absent, not empty");
      }
    }
    payloadRlp.leaveList();

    // AERE stage E (b), E07: from H_e the Falcon-512 seal is mandatory (5 elements, or 6 with the extras), the extras are present
    // exactly where the schedule requires them (the predicate of the anchor parent that reads the brake, the one the commit
    // enforcement judges with) and refused elsewhere, and every extra speaks for the row of the Falcon seal's index (one index per
    // commit, refused here and not only skipped at counting). The empty extras list and any element after the sixth are refused
    // above and by the canonical check below, at every height.
    if (aereEcdsaFree) {
      final long h = roundIdentifier.getSequenceNumber();
      if (falconSeal.isEmpty()) {
        throw AereWireSeal.form(
            AereWireSeal.CODE_GRAMMAR, "a commit at height " + h + " carries no Falcon-512 seal (4 elements)");
      }
      final boolean required = PqCommitEnforcement.extrasRequiredByGrammar(h);
      if (!extraSeals.isEmpty() && !required) {
        throw AereWireSeal.form(
            AereWireSeal.CODE_GRAMMAR, "a commit at height " + h + " carries extra seals where the schedule requires none");
      }
      if (extraSeals.isEmpty() && required) {
        throw AereWireSeal.form(
            AereWireSeal.CODE_GRAMMAR, "a commit at height " + h + " carries no extra seals where the schedule requires them");
      }
      for (final SchemeSeal extra : extraSeals) {
        if (extra.getValidatorIndex() != falconSeal.get().getValidatorIndex()) {
          throw AereWireSeal.form(
              AereWireSeal.CODE_GRAMMAR,
              "an extra seal of a commit at height " + h + " names row " + extra.getValidatorIndex()
                  + ", the Falcon-512 seal row " + falconSeal.get().getValidatorIndex());
        }
      }
    }

    final CommitPayload payload;
    try {
      payload =
          new CommitPayload(roundIdentifier, digest, commitSeal, falconSeal, extraSeals);
    } catch (final IllegalArgumentException e) {
      // The constructor's invariants (Falcon not in the extras, extras imply Falcon) are part of
      // what a valid message is, so a violation is a decode failure, not a crash.
      throw new RLPException("AERE HIBRID: " + e.getMessage());
    }

    // AERE FIX-MALEABILITATE: exactly one encoding is accepted for a given payload value. This
    // catches everything the RLP reader itself would tolerate, including any element the decode
    // path above does not consume, and any encoding difference the reader does not consider an
    // error. Cheap: one re-encode of a message that is already about to be keccak hashed for
    // signature recovery.
    final Bytes reencoded = payload.encoded();
    if (!reencoded.equals(received)) {
      throw new RLPException(
          "Non-canonical Commit payload encoding: received "
              + received.size()
              + " bytes, canonical form is "
              + reencoded.size()
              + " bytes");
    }

    return payload;
  }

  @Override
  public void writeTo(final RLPOutput rlpOutput) {
    rlpOutput.startList();
    writeConsensusRound(rlpOutput);
    rlpOutput.writeBytes(digest.getBytes());
    rlpOutput.writeBytes(commitSeal.encodedBytes());
    // AERE hybrid PQC: append the parallel Falcon seal only when present, so a Falcon-less commit is
    // byte-identical to upstream Besu. The author's ECDSA signature covers this element.
    // This method defines THE canonical encoding: readFrom rejects anything that does not
    // reproduce byte for byte what this method writes.
    if (falconSeal.isPresent()) {
      final FalconSeal fs = falconSeal.get();
      rlpOutput.startList();
      rlpOutput.writeIntScalar(fs.getValidatorIndex());
      rlpOutput.writeBytes(fs.getSignature());
      rlpOutput.endList();
    }
    // AERE HIBRID: the extras, only when there are any. Absent extras leave the encoding of a
    // Falcon-only commit byte-for-byte as it is on the live fleet today, which is locked by a
    // golden vector in CommitPayloadHybridTest.
    if (!extraSeals.isEmpty()) {
      rlpOutput.writeRaw(PqAnchorV2.encode(extraSeals));
    }
    rlpOutput.endList();
  }

  @Override
  public int getMessageType() {
    return TYPE;
  }

  /**
   * Gets digest.
   *
   * @return the digest
   */
  public Hash getDigest() {
    return digest;
  }

  /**
   * Gets commit seal.
   *
   * @return the commit seal
   */
  public SECPSignature getCommitSeal() {
    return commitSeal;
  }

  /**
   * Gets the optional parallel post-quantum Falcon seal.
   *
   * @return the Falcon seal if this commit carried one, otherwise empty
   */
  @Override
  public Optional<FalconSeal> getFalconSeal() {
    return falconSeal;
  }

  /**
   * AERE stage E (b), E07 (2026-11-08): this payload is a commit vote (its author from H_e is its wire seal's row).
   *
   * @return true
   */
  @Override
  public boolean commitVote() {
    return true;
  }

  /** AIP-22 stage 4: the commit seal's signer, recovered as CommitValidator recovers it (empty when it does not recover). */
  @Override
  public Optional<Address> commitSealSigner() {
    // AERE stage E (b), E07: from H_e the field holds 65 zero bytes and is never recovered
    if (AerePqEcdsaFree.active(roundIdentifier.getSequenceNumber())) {
      return Optional.empty();
    }
    try {
      return Optional.ofNullable(Util.signatureToAddress(commitSeal, digest));
    } catch (final RuntimeException e) {
      return Optional.empty();
    }
  }

  /**
   * Gets the non-Falcon scheme seals of a hybrid certificate.
   *
   * @return the extra seals, empty for every commit the live fleet emits today
   */
  public List<SchemeSeal> getExtraSeals() {
    return extraSeals;
  }

  @Override
  public ConsensusRoundIdentifier getRoundIdentifier() {
    return roundIdentifier;
  }

  @Override
  public boolean equals(final Object o) {
    if (this == o) {
      return true;
    }
    if (o == null || getClass() != o.getClass()) {
      return false;
    }
    final CommitPayload that = (CommitPayload) o;
    return Objects.equals(roundIdentifier, that.roundIdentifier)
        && Objects.equals(digest, that.digest)
        && Objects.equals(commitSeal, that.commitSeal)
        && Objects.equals(falconSeal, that.falconSeal)
        && Objects.equals(extraSeals, that.extraSeals);
  }

  @Override
  public int hashCode() {
    return Objects.hash(roundIdentifier, digest, commitSeal, falconSeal, extraSeals);
  }

  @Override
  public String toString() {
    return new StringJoiner(", ", CommitPayload.class.getSimpleName() + "[", "]")
        .add("roundIdentifier=" + roundIdentifier)
        .add("digest=" + digest)
        .add("commitSeal=" + commitSeal)
        .add("falconSeal=" + falconSeal)
        .add("extraSeals=" + extraSeals.size())
        .toString();
  }
}
