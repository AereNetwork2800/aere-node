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
package org.hyperledger.besu.consensus.qbft.core.messagewrappers;

import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqSealed;
import org.hyperledger.besu.consensus.common.bft.messagewrappers.BftMessage;
import org.hyperledger.besu.consensus.common.bft.payload.Payload;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.payload.ProposalPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.rlp.RLP;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

import org.apache.tuweni.bytes.Bytes;

/**
 * AERE AIP-22 stage E, choice (b), package E07 (written 2026-11-08; draft sections 10.3, 10.4 (b), 10.5): the decoding of a
 * consensus message of height >= H_e, after its bytes were read. The four wrappers' {@code decode} hand their object here; below
 * H_e (the signed data read its slot as an ECDSA signature, {@link SignedData#aereStageE} false) the object goes back untouched,
 * so every height below H_e decodes exactly as today, and with H_e unset every height does. Nothing after the message is refused
 * by the RLP layer itself ({@code RLP.input} refuses extra data, at every height), before any of this.
 *
 * <p>From H_e, in this order, each failure a {@link AereWireSeal.Refused} with its named reason (the message gets no author and
 * goes nowhere):
 *
 * <ol>
 *   <li>the FORM, bytes alone (10.3 (1)-(2), 10.5): the outer grammar (an outer RoundChange is exactly
 *       {@code [sd, block or 0xc0, 0x80, prepares]}, block and prepares absent if and only if the metadata is; a round-0 Proposal
 *       carries no lists); ONE height (a carried block, a prepared block, every nested message at the payload's height); the slot
 *       of the outer message (a wire seal on a Proposal, RoundChange or Commit, 65 zero bytes on a Prepare) and of every nested
 *       message (65 zero bytes);
 *   <li>the OUTER SEALS (10.8 step 5): the wire seal ({@link AerePqFinality#authorFromWireSeal}), then the message's own
 *       checkable seal (PREPARE-1 on a Prepare in place of a wire seal, PROPOSAL-1, ROUNDCHANGE-1), which must name the same row;
 *       a Commit has no other seal checkable at arrival (COMMIT-2 and the extras are judged at counting, 10.4 (b));
 *   <li>only then the nested messages' own seals, as today (an unverified nested message keeps {@link AerePqFinality#NO_AUTHOR}
 *       and the carrier's validation refuses it, as from H_fin).
 * </ol>
 *
 * <p>The author is computed here, after the form, not inside {@link SignedData} while the bytes are still being read (10.5,
 * "from H_e the author is computed after the checks of 10.8, not while decoding"). What package E07 does NOT do (10.8, package
 * E11): the windows, the round and the row before any verification, the verification memo, and the deferral of nested seals until
 * the height starts.
 */
public final class AereStageEMessages {

  // AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 steps 1-5): set by the controller around its decoding of a message of height
  // H_e or above, so the decoder checks the FORM only and verifies nothing (no wire seal, no own seal, no nested seal); the
  // controller then runs steps 3 and 4, verifies the outer seals (verifyOuter) and, for the engine of the height in progress
  // only, the nested ones (verifyNested). Unset (every other caller: probes, the gossiper of today), decoding is E07's.
  private static final ThreadLocal<Boolean> FORM_ONLY = ThreadLocal.withInitial(() -> Boolean.FALSE);

  private AereStageEMessages() {}

  /**
   * E11 (2026-11-11; AIP-22 10.8): runs a decoding in the form-only mode (the checks of the bytes alone, no verification).
   *
   * @param decode the decoding
   * @param <T> the decoded type
   * @return what it decoded
   */
  public static <T> T formOnly(final Supplier<T> decode) {
    final Boolean outer = FORM_ONLY.get();
    FORM_ONLY.set(Boolean.TRUE);
    try {
      return decode.get();
    } finally {
      FORM_ONLY.set(outer);
    }
  }

  /**
   * E11 (2026-11-11; AIP-22 10.8 step 3): the registry index the message's own Falcon-512 seal names (the row the wire seal speaks
   * for), read without verifying anything.
   *
   * @param message a message decoded in the form-only mode
   * @return the index, or empty when the payload carries no Falcon-512 seal
   */
  public static Optional<Integer> claimedIndex(final BftMessage<?> message) {
    return message.getSignedPayload().getPayload() instanceof PqSealed sealed
        ? sealed.getFalconSeal().map(FalconSeal::getValidatorIndex)
        : Optional.empty();
  }

  /**
   * E11 (2026-11-11; AIP-22 10.8 step 5): the outer seals of a message decoded in the form-only mode, the wire seal first, then the
   * message's own checkable seal (as E07's decoder orders them); the nested messages keep {@link AerePqFinality#NO_AUTHOR}.
   *
   * @param message the message, decoded in the form-only mode
   * @param data the received bytes
   * @param blockEncoder the codec of a carried block
   * @param <M> the type
   * @return the same message with its verified outer author
   * @throws AereWireSeal.Refused a verification refusal, with its named reason
   */
  @SuppressWarnings("unchecked")
  public static <M extends BftMessage<?>> M verifyOuter(final M message, final Bytes data, final QbftBlockCodec blockEncoder) {
    if (message instanceof Commit c) {
      final SignedData<CommitPayload> sd = c.getSignedPayload();
      if (!sd.aereStageE()) {
        return message;
      }
      return (M) new Commit(sd.aereWithAuthor(wireAuthor(sd, heightOf(sd), QbftV1.COMMIT, data, "commit")));
    }
    if (message instanceof Prepare pr) {
      final SignedData<PreparePayload> sd = pr.getSignedPayload();
      if (!sd.aereStageE()) {
        return message;
      }
      final long h = heightOf(sd);
      final Address author = AerePqFinality.authorFromSeal(sd.getPayload(), h);
      if (AerePqFinality.NO_AUTHOR.equals(author)) {
        throw AereWireSeal.verification(
            AereWireSeal.CODE_SEAL, "the PREPARE-1 seal of a prepare at height " + h + " does not verify");
      }
      return (M) new Prepare(sd.aereWithAuthor(author));
    }
    if (message instanceof Proposal p) {
      final SignedData<ProposalPayload> sd = p.getSignedPayload();
      if (!sd.aereStageE()) {
        return message;
      }
      final long h = heightOf(sd);
      final Address author = wireAuthor(sd, h, QbftV1.PROPOSAL, data, "proposal");
      requireOwnSeal(sd, h, author, "PROPOSAL-1", "proposal");
      return (M) new Proposal(sd.aereWithAuthor(author), p.getRoundChanges(), p.getPrepares());
    }
    if (message instanceof RoundChange rc) {
      final SignedData<RoundChangePayload> sd = rc.getSignedPayload();
      if (!sd.aereStageE()) {
        return message;
      }
      final long h = heightOf(sd);
      final Address author = wireAuthor(sd, h, QbftV1.ROUND_CHANGE, data, "round change");
      requireOwnSeal(sd, h, author, "ROUNDCHANGE-1", "round change");
      return (M)
          new RoundChange(
              sd.aereWithAuthor(author), rc.getProposedBlock(), rc.getBlockAccessList(), blockEncoder, rc.getPrepares());
    }
    return message;
  }

  /**
   * E11 (2026-11-11; AIP-22 10.8 step 5): the nested seals of a carrier whose outer author is verified and in the set, verified
   * ONCE, by the engine of the height in progress only (an unverified nested message keeps {@link AerePqFinality#NO_AUTHOR} and
   * the carrier's validation refuses it, as from H_fin).
   *
   * @param message the carrier, its outer author verified
   * @param blockEncoder the codec of a carried block
   * @param <M> the type
   * @return the carrier with its nested authors
   */
  @SuppressWarnings("unchecked")
  public static <M extends BftMessage<?>> M verifyNested(final M message, final QbftBlockCodec blockEncoder) {
    if (message instanceof Proposal p && p.getSignedPayload().aereStageE()) {
      final long h = heightOf(p.getSignedPayload());
      return (M)
          new Proposal(p.getSignedPayload(), nestedAuthors(p.getRoundChanges(), h), nestedAuthors(p.getPrepares(), h));
    }
    if (message instanceof RoundChange rc && rc.getSignedPayload().aereStageE() && !rc.getPrepares().isEmpty()) {
      final long h = heightOf(rc.getSignedPayload());
      return (M)
          new RoundChange(
              rc.getSignedPayload(),
              rc.getProposedBlock(),
              rc.getBlockAccessList(),
              blockEncoder,
              nestedAuthors(rc.getPrepares(), h));
    }
    return message;
  }

  /**
   * E11 (2026-11-11; AIP-22 10.8 step 4): the nested lists, read from the payloads BEFORE any verification, a cheap filter over
   * values not yet verified (the full judgement stays after step 5, in the validators). In this order: the bound N (a refusal of
   * state, {@link AereWireSeal#CODE_BOUND}), an index repeated in one list (the whole carrier, {@link AereWireSeal#CODE_REPEATED}),
   * then the relations ({@link AereWireSeal#CODE_NESTED}): a nested RoundChange of a Proposal names the carrier's round; the
   * Prepares of a RoundChange name exactly its prepared round, in [0, its round), with the prepared block hash as digest; the
   * Prepares of a Proposal of round > 0 name the highest prepared round among its RoundChanges, below the proposal's round, with
   * that RoundChange's prepared block hash, and are absent when no RoundChange carries metadata. What E07's form already refuses
   * (two heights, the nested slots, a round-0 Proposal with lists, a RoundChange without metadata with prepares) is not judged
   * again here.
   *
   * @param message the carrier, decoded in the form-only mode
   * @param boundN the bound N of the carrier's height (10.8 step 4)
   * @throws AereWireSeal.Refused the first rule it fails, with its named reason
   */
  public static void nestedRelations(final BftMessage<?> message, final int boundN) {
    if (message instanceof Proposal p && p.getSignedPayload().aereStageE()) {
      final long h = heightOf(p.getSignedPayload());
      final int r = p.getRoundIdentifier().getRoundNumber();
      bound(p.getRoundChanges(), boundN, h, "round changes of a proposal");
      bound(p.getPrepares(), boundN, h, "prepares of a proposal");
      repeated(p.getRoundChanges(), h, "round changes of a proposal");
      repeated(p.getPrepares(), h, "prepares of a proposal");
      int maxPr = -1;
      Set<Hash> atMax = new HashSet<>();
      for (final SignedData<RoundChangePayload> n : p.getRoundChanges()) {
        final int nr = n.getPayload().getRoundIdentifier().getRoundNumber();
        if (nr != r) {
          throw AereWireSeal.form(
              AereWireSeal.CODE_NESTED,
              "a round change in a proposal of round " + r + " at height " + h + " names round " + nr);
        }
        final Optional<PreparedRoundMetadata> m = n.getPayload().getPreparedRoundMetadata();
        if (m.isPresent()) {
          final int pr = m.get().getPreparedRound();
          if (pr > maxPr) {
            maxPr = pr;
            atMax = new HashSet<>();
          }
          if (pr == maxPr) {
            atMax.add(m.get().getPreparedBlockHash());
          }
        }
      }
      if (maxPr < 0) {
        if (!p.getPrepares().isEmpty()) {
          throw AereWireSeal.form(
              AereWireSeal.CODE_NESTED,
              "a proposal at height " + h + " carries prepares while no round change of it carries prepared metadata");
        }
        return;
      }
      if (maxPr >= r) {
        throw AereWireSeal.form(
            AereWireSeal.CODE_NESTED,
            "the highest prepared round " + maxPr + " of a proposal of round " + r + " at height " + h + " is not below it");
      }
      prepares(p.getPrepares(), maxPr, atMax, h, "a proposal");
      return;
    }
    if (message instanceof RoundChange rc && rc.getSignedPayload().aereStageE()) {
      final long h = heightOf(rc.getSignedPayload());
      final int r = rc.getRoundIdentifier().getRoundNumber();
      bound(rc.getPrepares(), boundN, h, "prepares of a round change");
      repeated(rc.getPrepares(), h, "prepares of a round change");
      final Optional<PreparedRoundMetadata> m = rc.getPreparedRoundMetadata();
      if (m.isEmpty()) {
        // 10.8 step 4: a RoundChange that names no prepared metadata carries no prepare list (the tightening from H_e; E07's
        // grammar refuses it first, at decoding, and this rule is the next one when the grammar is planted out)
        if (!rc.getPrepares().isEmpty()) {
          throw AereWireSeal.form(
              AereWireSeal.CODE_NESTED,
              "a round change at height " + h + " names no prepared metadata and carries " + rc.getPrepares().size() + " prepares");
        }
        return;
      }
      final int pr = m.get().getPreparedRound();
      if (pr < 0 || pr >= r) {
        throw AereWireSeal.form(
            AereWireSeal.CODE_NESTED,
            "the prepared round " + pr + " of a round change to round " + r + " at height " + h + " is outside [0, " + r + ")");
      }
      prepares(rc.getPrepares(), pr, Set.of(m.get().getPreparedBlockHash()), h, "a round change");
    }
  }

  private static <T extends Payload> void bound(
      final List<SignedData<T>> nested, final int boundN, final long h, final String what) {
    if (nested.size() > boundN) {
      throw AereWireSeal.verification(
          AereWireSeal.CODE_BOUND, "the " + what + " at height " + h + " hold " + nested.size() + " entries, above N = " + boundN);
    }
  }

  private static <T extends Payload> void repeated(final List<SignedData<T>> nested, final long h, final String what) {
    final Set<Integer> seen = new HashSet<>();
    for (final SignedData<T> n : nested) {
      final Optional<Integer> index =
          n.getPayload() instanceof PqSealed sealed ? sealed.getFalconSeal().map(FalconSeal::getValidatorIndex) : Optional.empty();
      if (index.isEmpty()) {
        throw AereWireSeal.form(AereWireSeal.CODE_GRAMMAR, "one of the " + what + " at height " + h + " carries no Falcon-512 seal");
      }
      if (!seen.add(index.get())) {
        throw AereWireSeal.form(
            AereWireSeal.CODE_REPEATED, "the " + what + " at height " + h + " name the index " + index.get() + " twice");
      }
    }
  }

  private static void prepares(
      final List<SignedData<PreparePayload>> nested,
      final int pr,
      final Set<Hash> digests,
      final long h,
      final String carrier) {
    for (final SignedData<PreparePayload> n : nested) {
      final int nr = n.getPayload().getRoundIdentifier().getRoundNumber();
      if (nr != pr) {
        throw AereWireSeal.form(
            AereWireSeal.CODE_NESTED,
            "a prepare in " + carrier + " at height " + h + " names round " + nr + ", not the prepared round " + pr);
      }
      if (!digests.contains(n.getPayload().getDigest())) {
        throw AereWireSeal.form(
            AereWireSeal.CODE_NESTED, "a prepare in " + carrier + " at height " + h + " names another digest than the prepared block");
      }
    }
  }

  /**
   * A Commit from H_e: the wire seal is its whole authorship.
   *
   * @param data the received bytes
   * @param in the input the wrapper read them from
   * @param decoded the object as read
   * @return the object below H_e; from H_e the same message with its verified author
   */
  public static Commit commit(final Bytes data, final RLPInput in, final Commit decoded) {
    final SignedData<CommitPayload> sd = decoded.getSignedPayload();
    if (!sd.aereStageE()) {
      return decoded;
    }
    final long h = heightOf(sd);
    requireWireSlot(sd, h, "commit");
    if (FORM_ONLY.get()) {
      return decoded;
    }
    return new Commit(sd.aereWithAuthor(wireAuthor(sd, h, QbftV1.COMMIT, data, "commit")));
  }

  /**
   * A Prepare from H_e: its slot is 65 zero bytes and PREPARE-1 is its authorship.
   *
   * @param data the received bytes
   * @param in the input the wrapper read them from
   * @param decoded the object as read
   * @return the object below H_e; from H_e the same message with its verified author
   */
  public static Prepare prepare(final Bytes data, final RLPInput in, final Prepare decoded) {
    final SignedData<PreparePayload> sd = decoded.getSignedPayload();
    if (!sd.aereStageE()) {
      return decoded;
    }
    final long h = heightOf(sd);
    if (!AereWireSeal.ZERO_SLOT.equals(sd.aereSlot())) {
      throw AereWireSeal.form(AereWireSeal.CODE_SLOT, "the slot of a prepare at height " + h + " is not 65 zero bytes");
    }
    if (FORM_ONLY.get()) {
      return decoded;
    }
    final Address author = AerePqFinality.authorFromSeal(sd.getPayload(), h);
    if (AerePqFinality.NO_AUTHOR.equals(author)) {
      throw AereWireSeal.verification(
          AereWireSeal.CODE_SEAL, "the PREPARE-1 seal of a prepare at height " + h + " does not verify");
    }
    return new Prepare(sd.aereWithAuthor(author));
  }

  /**
   * A Proposal from H_e.
   *
   * @param data the received bytes
   * @param in the input the wrapper read them from
   * @param decoded the object as read
   * @return the object below H_e; from H_e the same message with its verified author and the nested messages' authors
   */
  public static Proposal proposal(final Bytes data, final RLPInput in, final Proposal decoded) {
    final SignedData<ProposalPayload> sd = decoded.getSignedPayload();
    if (!sd.aereStageE()) {
      return decoded;
    }
    final long h = heightOf(sd);
    final ProposalPayload payload = sd.getPayload();
    final long blockNumber = payload.getProposedBlock().getHeader().getNumber();
    if (blockNumber != h) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_HEIGHT, "a proposal at height " + h + " carries a block numbered " + blockNumber);
    }
    if (payload.getRoundIdentifier().getRoundNumber() == 0
        && (!decoded.getRoundChanges().isEmpty() || !decoded.getPrepares().isEmpty())) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_GRAMMAR, "a round-0 proposal at height " + h + " carries justification lists");
    }
    nestedForm(decoded.getRoundChanges(), h, "round change in a proposal");
    nestedForm(decoded.getPrepares(), h, "prepare in a proposal");
    requireWireSlot(sd, h, "proposal");
    if (FORM_ONLY.get()) {
      return decoded;
    }
    final Address author = wireAuthor(sd, h, QbftV1.PROPOSAL, data, "proposal");
    requireOwnSeal(sd, h, author, "PROPOSAL-1", "proposal");
    return new Proposal(
        sd.aereWithAuthor(author), nestedAuthors(decoded.getRoundChanges(), h), nestedAuthors(decoded.getPrepares(), h));
  }

  /**
   * A RoundChange from H_e.
   *
   * @param data the received bytes
   * @param in the input the wrapper read them from
   * @param blockEncoder the codec of the carried block
   * @param decoded the object as read
   * @return the object below H_e; from H_e the same message with its verified author and the nested messages' authors
   */
  public static RoundChange roundChange(
      final Bytes data, final RLPInput in, final QbftBlockCodec blockEncoder, final RoundChange decoded) {
    final SignedData<RoundChangePayload> sd = decoded.getSignedPayload();
    if (!sd.aereStageE()) {
      return decoded;
    }
    final long h = heightOf(sd);
    // the outer grammar: exactly four elements, the third (the BAL slot) 0x80
    final RLPInput outer = RLP.input(data);
    outer.enterList();
    int count = 0;
    Bytes third = Bytes.EMPTY;
    while (!outer.isEndOfCurrentList()) {
      final Bytes item = outer.readAsRlp().raw();
      if (count == 2) {
        third = item;
      }
      count++;
    }
    if (count != 4) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_GRAMMAR, "an outer round change at height " + h + " has " + count + " elements, not 4");
    }
    if (!Bytes.of(0x80).equals(third)) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_GRAMMAR, "the BAL slot of a round change at height " + h + " is not 0x80");
    }
    final boolean prepared = decoded.getPreparedRoundMetadata().isPresent();
    final Optional<QbftBlock> block = decoded.getProposedBlock();
    if (prepared != block.isPresent() || (!prepared && !decoded.getPrepares().isEmpty())) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_GRAMMAR,
          "a round change at height " + h + (prepared ? " names prepared metadata and carries no block"
              : " names no prepared metadata and carries a block or prepares"));
    }
    if (block.isPresent() && block.get().getHeader().getNumber() != h) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_HEIGHT,
          "a round change at height " + h + " carries a prepared block numbered " + block.get().getHeader().getNumber());
    }
    nestedForm(decoded.getPrepares(), h, "prepare in a round change");
    requireWireSlot(sd, h, "round change");
    if (FORM_ONLY.get()) {
      return decoded;
    }
    final Address author = wireAuthor(sd, h, QbftV1.ROUND_CHANGE, data, "round change");
    requireOwnSeal(sd, h, author, "ROUNDCHANGE-1", "round change");
    return new RoundChange(
        sd.aereWithAuthor(author), block, decoded.getBlockAccessList(), blockEncoder, nestedAuthors(decoded.getPrepares(), h));
  }

  private static long heightOf(final SignedData<?> sd) {
    return sd.getPayload().getRoundIdentifier().getSequenceNumber();
  }

  private static void requireWireSlot(final SignedData<?> sd, final long h, final String what) {
    final Bytes slot = sd.aereSlot();
    if (slot.isEmpty() || AereWireSeal.ZERO_SLOT.equals(slot)) {
      throw AereWireSeal.form(
          AereWireSeal.CODE_SLOT, "an outer " + what + " at height " + h + " carries no wire seal (" + slot.size() + " bytes)");
    }
  }

  private static Address wireAuthor(
      final SignedData<?> sd, final long h, final int code, final Bytes data, final String what) {
    final Address author =
        AerePqFinality.authorFromWireSeal(sd.getPayload(), h, code, AereWireSeal.e(code, data), sd.aereSlot());
    if (AerePqFinality.NO_AUTHOR.equals(author)) {
      throw AereWireSeal.verification(
          AereWireSeal.CODE_WIRE, "the wire seal of a " + what + " at height " + h + " does not verify");
    }
    return author;
  }

  private static void requireOwnSeal(
      final SignedData<?> sd, final long h, final Address author, final String seal, final String what) {
    final Address own = AerePqFinality.authorFromSeal(sd.getPayload(), h);
    if (!author.equals(own)) {
      throw AereWireSeal.verification(
          AereWireSeal.CODE_SEAL, "the " + seal + " seal of a " + what + " at height " + h + " does not verify");
    }
  }

  private static <T extends Payload> void nestedForm(final List<SignedData<T>> nested, final long h, final String what) {
    for (final SignedData<T> n : nested) {
      final long nh = heightOf(n);
      if (nh != h) {
        throw AereWireSeal.form(AereWireSeal.CODE_HEIGHT, "a " + what + " at height " + h + " is of height " + nh);
      }
      if (!n.aereStageE() || !AereWireSeal.ZERO_SLOT.equals(n.aereSlot())) {
        throw AereWireSeal.form(
            AereWireSeal.CODE_SLOT, "the slot of a " + what + " at height " + h + " is not 65 zero bytes");
      }
    }
  }

  private static <T extends Payload> List<SignedData<T>> nestedAuthors(final List<SignedData<T>> nested, final long h) {
    final List<SignedData<T>> out = new ArrayList<>(nested.size());
    for (final SignedData<T> n : nested) {
      out.add(n.aereWithAuthor(AerePqFinality.authorFromSeal(n.getPayload(), h)));
    }
    return out;
  }
}
