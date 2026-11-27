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
import org.hyperledger.besu.ethereum.rlp.RLP;
import org.hyperledger.besu.ethereum.rlp.RLPException;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * AERE AIP-22 stage E, choice (b), package E07 (written 2026-11-08; draft section 10.5): the wire seal of a consensus message
 * from H_e, in ONE place, called by the verifier ({@link AerePqFinality#authorFromWireSeal}) and by the emitter (package E09).
 *
 * <p>From H_e (chosen by the payload height) the envelope slot of a message is an opaque byte string. In an outer Proposal,
 * RoundChange or Commit it holds the WIRE SEAL: a Falcon-512 signature, in the encoding of the message's own Falcon-512 seal and
 * without an index, by the row its Falcon-512 seal's index names, over
 *
 * <pre>WIRE-1 = keccak256(RLP["AERE-PQ-WIRE-1", chainId, messageCode, keccak256(E)])</pre>
 *
 * where messageCode is the sub-protocol code (0x12 Proposal, 0x13 Prepare, 0x14 Commit, 0x15 RoundChange, the one {@code
 * QbftPayload.hashForSignature} writes) and E is the received bytes of the whole outer message with the slot element replaced by
 * 0x80 (the empty byte string) and the headers of the lists that contain it recomputed. In a Prepare and in every nested message
 * the slot holds exactly {@link #ZERO_SLOT}. Any other value is refused with a named reason ({@link Refused}).
 *
 * <p>Two shapes of outer message carry the slot: a Commit and a Prepare ARE the signed data, {@code [payload, slot]}; a Proposal
 * and a RoundChange wrap it, {@code [[payload, slot], ...]}. E keeps every other byte as received (the input is the strict RLP of
 * the Besu-derived client, so this equals E computed from a canonical re-encoding, 10.3 (2)). The formula is the one of the
 * shared corpus of package E02 ({@code aips/aip22-conformitate/stagee/semnator/E02Semnator.java}, "wire1"; preimages in {@code
 * preimagini.json}), so the second client is judged against the same bytes.
 */
public final class AereWireSeal {

  /** The domain string of the wire seal's message. */
  public static final String DOMAIN = "AERE-PQ-WIRE-1";

  /** The fixed slot of a Prepare and of every nested message from H_e: 65 zero bytes. */
  public static final Bytes ZERO_SLOT = Bytes.wrap(new byte[65]);

  /** A slot of another form than the one the type and the height require. */
  public static final String CODE_SLOT = "AERE-E07-SLOT";

  /** The wire seal does not verify under the row its message's Falcon-512 seal names. */
  public static final String CODE_WIRE = "AERE-E07-WIRE";

  /** The message's own checkable seal (PREPARE-1, PROPOSAL-1, ROUNDCHANGE-1) does not verify, or names another row. */
  public static final String CODE_SEAL = "AERE-E07-SEAL";

  /** The element count, the BAL slot, a missing Falcon-512 seal, the commit seal field or the extras of 10.4 / 10.5. */
  public static final String CODE_GRAMMAR = "AERE-E07-GRAMMAR";

  /** One height (10.3 (1)): a carried block, a prepared block or a nested message of another height. */
  public static final String CODE_HEIGHT = "AERE-E07-HEIGHT";

  /**
   * AERE stage E (b), E11 (2026-11-11; AIP-22 10.8 step 2): a RoundChange of a round outside [1, 1000], refused at the gate before
   * any verification (from H_e; below H_e at validation, D-434).
   */
  public static final String CODE_ROUND = "AERE-E11-ROUND";

  /** E11 (10.8 step 3): the index names no row of the v3 epoch of the height, or a row outside the admission set. */
  public static final String CODE_ROW = "AERE-E11-ROW";

  /**
   * E11 (10.8 step 4): a relation between a carrier and its nested lists (a nested round, a prepared round or a digest other than
   * step 4 requires, a list where step 4 requires none).
   */
  public static final String CODE_NESTED = "AERE-E11-NESTED";

  /** E11 (10.8 step 4): an index repeated among the entries of one nested list; the whole carrier is refused. */
  public static final String CODE_REPEATED = "AERE-E11-REPEATED-INDEX";

  /** E11 (10.8 step 4): a nested list longer than the bound N of the carrier's height (a refusal of state). */
  public static final String CODE_BOUND = "AERE-E11-BOUND-N";

  /**
   * E13 (2026-11-22; AIP-22 10.8 "Charged to the author"): the frame names an author whose budget of the interval is consumed; it
   * is dropped before verification (a refusal of state: nothing is remembered on its bytes).
   */
  public static final String CODE_BUDGET = "AERE-E13-AUTHOR-BUDGET";

  private static final Bytes DOMAIN_BYTES = Bytes.wrap(DOMAIN.getBytes(StandardCharsets.US_ASCII));

  private AereWireSeal() {}

  /**
   * A refusal at decoding from H_e, with its named reason. An {@link RLPException}, so every path that drops an undecodable
   * consensus message drops it. {@link #ofState} tells a refusal that depends on the bytes and on parameters fixed for the life
   * of the process (the form) from one that depends on a verification under a key (10.3: only the first may enter the set of
   * refused frames).
   */
  public static final class Refused extends RLPException {
    private static final long serialVersionUID = 1L;

    private final String code;
    private final boolean ofState;

    /**
     * A refusal.
     *
     * @param code the named reason (one of the CODE_ constants)
     * @param ofState whether it depends on a seal verification
     * @param detail what was refused
     */
    public Refused(final String code, final boolean ofState, final String detail) {
      super(code + ": " + detail);
      this.code = code;
      this.ofState = ofState;
    }

    /**
     * The named reason.
     *
     * @return one of the CODE_ constants
     */
    public String code() {
      return code;
    }

    /**
     * Whether the refusal depends on a seal verification (a key), not on the bytes alone.
     *
     * @return true for a verification refusal
     */
    public boolean ofState() {
      return ofState;
    }
  }

  /**
   * Whether a decoding exception is a stage-E refusal that depends on a verification (so it must not enter the set of refused
   * frames, which holds refusals of the bytes alone).
   *
   * @param e the exception the decoder threw
   * @return true for a verification refusal of stage E
   */
  public static boolean ofState(final Throwable e) {
    return e instanceof Refused r && r.ofState();
  }

  /**
   * A refusal of the form (the bytes alone).
   *
   * @param code the named reason
   * @param detail what was refused
   * @return the exception to throw
   */
  public static Refused form(final String code, final String detail) {
    return new Refused(code, false, detail);
  }

  /**
   * A refusal of a verification.
   *
   * @param code the named reason
   * @param detail what was refused
   * @return the exception to throw
   */
  public static Refused verification(final String code, final String detail) {
    return new Refused(code, true, detail);
  }

  /**
   * Whether a type carries its slot inside a wrapper list ({@code [[payload, slot], ...]}): a Proposal (0x12) and a RoundChange
   * (0x15). A Prepare (0x13) and a Commit (0x14) are the signed data itself.
   *
   * @param messageCode the sub-protocol code
   * @return true for a Proposal or a RoundChange
   */
  public static boolean wrapped(final int messageCode) {
    return messageCode == 0x12 || messageCode == 0x15;
  }

  /**
   * E: the received bytes of the whole outer message with the slot element replaced by 0x80 and the headers of the lists that
   * contain it recomputed.
   *
   * @param messageCode the sub-protocol code (0x12..0x15)
   * @param outer the received bytes of the outer message
   * @return E
   * @throws RLPException when the bytes do not have the shape of the type
   */
  public static Bytes e(final int messageCode, final Bytes outer) {
    final RLPInput in = RLP.input(outer);
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    in.enterList();
    out.startList();
    if (wrapped(messageCode)) {
      final RLPInput signed = in.readAsRlp();
      writeSignedWithEmptySlot(signed, out);
      while (!in.isEndOfCurrentList()) {
        out.writeRaw(in.readAsRlp().raw());
      }
    } else {
      out.writeRaw(in.readAsRlp().raw());
      in.skipNext();
      if (!in.isEndOfCurrentList()) {
        throw form(CODE_GRAMMAR, "the signed data of code " + messageCode + " has more than two elements");
      }
      out.writeBytes(Bytes.EMPTY);
    }
    in.leaveList();
    out.endList();
    return out.encoded();
  }

  private static void writeSignedWithEmptySlot(final RLPInput signed, final BytesValueRLPOutput out) {
    signed.enterList();
    out.startList();
    out.writeRaw(signed.readAsRlp().raw());
    signed.skipNext();
    if (!signed.isEndOfCurrentList()) {
      throw form(CODE_GRAMMAR, "the signed data has more than two elements");
    }
    signed.leaveList();
    out.writeBytes(Bytes.EMPTY);
    out.endList();
  }

  /**
   * The slot element of the outer message, as received.
   *
   * @param messageCode the sub-protocol code
   * @param outer the received bytes of the outer message
   * @return the slot bytes
   */
  public static Bytes slotOf(final int messageCode, final Bytes outer) {
    final RLPInput in = RLP.input(outer);
    in.enterList();
    if (wrapped(messageCode)) {
      in.enterList();
    }
    in.skipNext();
    return in.readBytes();
  }

  /**
   * WIRE-1 = keccak256(RLP["AERE-PQ-WIRE-1", chainId, messageCode, keccak256(E)]).
   *
   * @param chainId the chain id every seal message carries
   * @param messageCode the sub-protocol code
   * @param e the bytes E of {@link #e}
   * @return WIRE-1
   */
  public static Bytes32 wire1(final long chainId, final int messageCode, final Bytes e) {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(DOMAIN_BYTES);
    out.writeLongScalar(chainId);
    out.writeIntScalar(messageCode);
    out.writeBytes(Hash.keccak256(e));
    out.endList();
    return Hash.keccak256(out.encoded());
  }

  /**
   * The outer message with its slot replaced: the emitter's second step (sign WIRE-1 over E, then write the seal into the
   * slot). E with {@code slot} in place of 0x80.
   *
   * @param messageCode the sub-protocol code
   * @param e the bytes E of the message (slot 0x80)
   * @param slot the slot to write
   * @return the outer message
   */
  public static Bytes withSlot(final int messageCode, final Bytes e, final Bytes slot) {
    final RLPInput in = RLP.input(e);
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    in.enterList();
    out.startList();
    final List<Bytes> rest = new ArrayList<>();
    if (wrapped(messageCode)) {
      final RLPInput signed = in.readAsRlp();
      signed.enterList();
      out.startList();
      out.writeRaw(signed.readAsRlp().raw());
      signed.skipNext();
      signed.leaveList();
      out.writeBytes(slot);
      out.endList();
      while (!in.isEndOfCurrentList()) {
        rest.add(in.readAsRlp().raw());
      }
    } else {
      out.writeRaw(in.readAsRlp().raw());
      in.skipNext();
      out.writeBytes(slot);
    }
    for (final Bytes r : rest) {
      out.writeRaw(r);
    }
    in.leaveList();
    out.endList();
    return out.encoded();
  }

  /**
   * AERE stage E (b), E09 (written 2026-11-09; AIP-22 10.7 "Two steps"): the emitter's second step, in the one place that holds
   * E and WIRE-1. The emitter encodes the outer message with its slot written as 0x80 (its own encoding), and this computes E
   * over those bytes ({@link #e}), WIRE-1 ({@link #wire1}), asks the signer ONCE, and writes the signature into the slot
   * ({@link #withSlot}). No receiver depends on re-encoding: E is computed over the emitter's own bytes, as every receiver
   * computes it over the received ones.
   *
   * @param messageCode the sub-protocol code of the outer message (0x12, 0x14 or 0x15)
   * @param chainId the chain id every seal message carries
   * @param withEmptySlot the emitter's encoding of the outer message with the slot 0x80
   * @param signer signs WIRE-1 and returns the raw Falcon-512 signature (the wire seal), or empty; called exactly once
   * @return the outer message with the wire seal in its slot, or empty when the signer returned nothing, an empty string or 65
   *     zero bytes (none of which is a wire seal: the message is then not sent, AERE-PQC-E-04)
   */
  public static Optional<Bytes> emit(
      final int messageCode, final long chainId, final Bytes withEmptySlot, final Function<Bytes32, Optional<Bytes>> signer) {
    final Bytes e = e(messageCode, withEmptySlot);
    final Optional<Bytes> slot = signer.apply(wire1(chainId, messageCode, e));
    if (slot == null || slot.isEmpty() || slot.get().isEmpty() || ZERO_SLOT.equals(slot.get())) {
      return Optional.empty();
    }
    return Optional.of(withSlot(messageCode, e, slot.get()));
  }
}
