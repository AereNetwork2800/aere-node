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
/*
 * AERE 1(b), D-470 (2026-10-01): the v3 anchor certificate, ONE ROUND per certificate.
 *
 * WHY A THIRD FORMAT. Up to v2 every post-quantum commit seal signed M = keccak256(RLP["AERE-PQ-COMMIT-1",
 * chainId, n, hash]), WITHOUT the round, so a certificate could add up seals given in different rounds:
 * a "quorum" that no single round ever reached, and, under an adversary that breaks ECDSA (A_q), a seal
 * given honestly in round 0 could be pasted under a forged commit of round 4. From H_r the commit seal
 * signs M_r = keccak256(RLP["AERE-PQ-COMMIT-2", chainId, n, r, hash]) and the certificate names the ONE
 * round r its seals were given in:
 *
 *   C3 = RLP[ 3, r, [ [scheme, index, signature], ... ] ]
 *   D3 = keccak256( RLP[ "AERE-PQ-ANCHOR-3", chainId, a-1, hash(a-1), BYTES(C3) ] )
 *
 * WHY r SITS BEFORE THE LIST. Old readers must fail LOUDLY on a v3: the v2 decoder of this binary says
 * "unknown certificate version 3", the second client's v2 decoder demands exactly two elements, and the
 * old gateway finds a scalar where it expects the list. With r after the list an old reader would count
 * the seals without seeing the round, in silence.
 *
 * CANONICAL, like v2: rows strictly increasing by (index, scheme), at most 64, no empty signature, a
 * known scheme; r a minimal scalar 0..1024 (0 is 0x80); the empty row list only with r = 0 (and it is
 * VALID only where K_eff = 0, decision H5 of the project, judged by R2, not here); and the decoder
 * demands that the re-encoding equals the bytes it was given. A certificate with two encodings would
 * have two digests.
 *
 * THE CODES (section 1.4 of PROIECT-1B-RUNDA-IN-SIGILIU-2026-10-01.md) are the same strings in both
 * clients, the public verifier and the shared vectors, which compare the CODE, never the text. The
 * judging functions below are pure functions of their arguments: R1, R2, the producer's self-check and
 * decidedBy call them, so the five cannot judge the same certificate in five ways.
 */
package org.hyperledger.besu.consensus.common.bft;

import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.crypto.Hash;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/** Encoder, decoder, digest and judge of the v3 (one-round) anchor certificate. */
public final class PqAnchorV3 {

  /** The version scalar that opens every v3 certificate. */
  public static final int VERSION = 3;

  /** Domain of the v3 anchor digest. A NEW string: v1, v2 and v3 digests can never collide. */
  public static final String ANCHOR_DOMAIN_V3 = "AERE-PQ-ANCHOR-3";

  /** The domain bytes written into every v3 digest preimage. */
  public static final Bytes ANCHOR_DOMAIN_V3_BYTES =
      Bytes.wrap(ANCHOR_DOMAIN_V3.getBytes(StandardCharsets.US_ASCII));

  /**
   * The highest round a round-bound commit seal or a v3 certificate may name (decision H2). The same
   * constant as the stage-5 header rule and the public verifier, and a superset of the round cap of
   * D-434, so an honest round is never refused for its number.
   */
  public static final int MAX_ROUND = 1024;

  /** Hard cap on the rows of one certificate, as in v2. */
  public static final int MAX_SEALS = 64;

  /** A v3 certificate at an anchor below H_r. */
  public static final String V3_01 = "AERE-PQ-V3-01";

  /** At an anchor at or above H_r the header carries no v3 certificate (v1, v2 or none). */
  public static final String V3_02 = "AERE-PQ-V3-02";

  /** Shape or encoding: element count, r, empty list with r != 0, order, duplicate, scheme, cap, round trip. */
  public static final String V3_03 = "AERE-PQ-V3-03";

  /** vanityData is not D3 of the carried certificate. */
  public static final String V3_04 = "AERE-PQ-V3-04";

  /** Below the threshold: Falcon seals under K_eff, empty with K_eff > 0, a required scheme under K_eff. */
  public static final String V3_05 = "AERE-PQ-V3-05";

  /** Binding: parent set unresolvable, index unbound, bound to a non-member, two indices one member, no key. */
  public static final String V3_06 = "AERE-PQ-V3-06";

  /** A seal (Falcon or extra) does not verify over M_r(a-1) with the certificate's r. */
  public static final String V3_07 = "AERE-PQ-V3-07";

  /** An extra seal without a Falcon seal of the same index here, or of a scheme not named at a-1. */
  public static final String V3_08 = "AERE-PQ-V3-08";

  /** The PQ seal of a Commit does not verify over M_r of the round of the message. */
  public static final String COMMIT_R_01 = "AERE-PQ-COMMIT-R-01";

  /** (second client) the Commit's round is not the round being counted. */
  public static final String COMMIT_R_02 = "AERE-PQ-COMMIT-R-02";

  /** A round outside 0..{@link #MAX_ROUND} where the commit seal is round-bound: no message exists. */
  public static final String COMMIT_R_03 = "AERE-PQ-COMMIT-R-03";

  private PqAnchorV3() {}

  /**
   * A v3 certificate: one round and its rows.
   *
   * <p>Shape is judged by {@link #encode} and {@link #decode}, not here (a compact constructor that
   * copied the list would reassign a parameter, which this build's errorprone refuses).
   *
   * @param round the round r every seal was given in, 0..{@link #MAX_ROUND}
   * @param seals the rows, canonical order
   */
  public record Certificate(int round, List<SchemeSeal> seals) {}

  /**
   * A verdict with its code. {@link #accepted()} when the code is null.
   *
   * @param code the refusal code of section 1.4, or null when accepted
   * @param reason a human sentence, for the log; never compared by a probe
   * @param falconMembers on acceptance by {@link #judgeSeals}: the distinct members of the parent's set
   *     whose Falcon seal verified (what decidedBy compares with Q); 0 otherwise
   */
  public record Verdict(String code, String reason, int falconMembers) {
    /**
     * Accepted, with the number of verified distinct Falcon members.
     *
     * @param members the verified distinct Falcon members (0 where nothing was counted)
     * @return the verdict
     */
    public static Verdict ok(final int members) {
      return new Verdict(null, "accepted", members);
    }

    /** Refused with a code. */
    public static Verdict refused(final String code, final String reason) {
      return new Verdict(Objects.requireNonNull(code, "code"), reason, 0);
    }

    /**
     * Whether the certificate was accepted.
     *
     * @return true when there is no refusal code
     */
    public boolean accepted() {
      return code == null;
    }

    /** "CODE: reason", the form every WARN line carries. */
    public String describe() {
      return accepted() ? "accepted" : code + ": " + reason;
    }
  }

  /**
   * What R2 needs from the world to judge the seals, at the PARENT's height (the height the seals
   * commit to). An interface so the judge stays a pure function and the producer, R2 and decidedBy
   * hand it the same doors: the historic registry door (D2), never the node's own head.
   */
  public interface Signers {
    /**
     * The validator set of the parent, read from the parent (votes inside the parent included).
     *
     * @return the set, or null or empty when it cannot be resolved
     */
    Collection<Address> parentSet();

    /**
     * The member the registry binds this index to at the parent height.
     *
     * @param index the registry index
     * @return the member, or null when the index is bound to nobody at that height
     */
    Address memberAt(int index);

    /**
     * Falcon-512 verification with the key in force at the parent height.
     *
     * @param index the registry index
     * @param message M_r(a-1)
     * @param signature the seal
     * @return true when it verifies
     */
    boolean verifyFalcon(int index, Bytes32 message, Bytes signature);

    /**
     * The registry form of the public key of an extra scheme for this index at the parent height.
     *
     * @param index the registry index
     * @param scheme the scheme
     * @return the key, or empty when none is held
     */
    Optional<byte[]> extraKey(int index, SealScheme scheme);
  }

  /**
   * THE doors R2 judges a v3 certificate with (D2, the HISTORY door at the parent's height): the registry's
   * historic binding and verification at a-1, and for the extra schemes the v3 epoch key from H_k or the hybrid
   * registry before it. One factory, used by R2 ({@code PqAnchorSealsRule}), by the producer's self-check and by
   * decidedBy (1(b), review of step 4, 2026-10-01): a self-check on other doors than R2's could pass a certificate
   * R2 then refuses at an epoch boundary.
   *
   * @param registry the Falcon registry
   * @param parentNumber a-1
   * @param parentSet the validator set that decides the parent
   * @return the doors
   */
  public static Signers historicSigners(
      final PqSignerRegistry registry,
      final long parentNumber,
      final java.util.function.Supplier<Collection<Address>> parentSet) {
    return new Signers() {
      @Override
      public Collection<Address> parentSet() {
        return parentSet.get();
      }

      @Override
      public Address memberAt(final int index) {
        return registry.addressForIndexAtHistoric(parentNumber, index);
      }

      @Override
      public boolean verifyFalcon(final int index, final Bytes32 message, final Bytes signature) {
        return registry.verifyAtHistoric(parentNumber, index, message, signature);
      }

      @Override
      public Optional<byte[]> extraKey(final int index, final SealScheme scheme) {
        // AIP-22 stage 3b: from H_k the keys come from the v3 epoch in force at the parent
        if (AerePqIdentity.keysFromV3(parentNumber)) {
          return AerePqIdentity.v3KeyAt(parentNumber, index, scheme.id());
        }
        return HybridSealSupport.instance().registry().flatMap(r -> r.publicKey(index, scheme.id()));
      }
    };
  }

  // ----------------------------------------------------------------------------------------------
  // Encoding
  // ----------------------------------------------------------------------------------------------

  /**
   * Encode a v3 certificate. The input must already be canonical; anything else throws with {@link
   * #V3_03}: an encoder that repaired its input would let two byte strings claim one certificate.
   *
   * @param certificate the certificate
   * @return the canonical bytes of C3
   */
  public static Bytes encode(final Certificate certificate) {
    requireCanonical(certificate.round(), certificate.seals());
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeIntScalar(VERSION);
    out.writeIntScalar(certificate.round());
    out.writeList(
        certificate.seals(),
        (seal, rlp) -> {
          rlp.startList();
          rlp.writeIntScalar(seal.getSchemeWireId() & 0xff);
          rlp.writeIntScalar(seal.getValidatorIndex());
          rlp.writeBytes(seal.getSignature());
          rlp.endList();
        });
    out.endList();
    return out.encoded();
  }

  /**
   * Decode a v3 certificate. Throws IllegalArgumentException whose message starts with {@link
   * #V3_03} on anything that is not exactly a canonical v3 certificate: another version, another
   * element count, a round that is a list, carries a leading zero, has more than two bytes or exceeds
   * {@link #MAX_ROUND}, a non-canonical row list, trailing bytes, or a re-encoding that differs.
   *
   * @param encoded the bytes of element 6 of the header
   * @return the certificate
   */
  public static Certificate decode(final Bytes encoded) {
    if (encoded == null || encoded.isEmpty()) {
      throw shape("empty certificate bytes");
    }
    final Certificate decoded;
    try {
      final RLPInput in = new BytesValueRLPInput(encoded, false);
      in.enterList();
      if (in.isEndOfCurrentList() || in.nextIsList()) {
        throw shape("the first element is not the version scalar");
      }
      final int version = in.readIntScalar();
      if (version != VERSION) {
        throw shape("version " + version + ", not " + VERSION);
      }
      if (in.isEndOfCurrentList()) {
        throw shape("two elements: the round is missing");
      }
      if (in.nextIsList()) {
        throw shape("the round is a list");
      }
      // EXPLICIT, not left to the RLP library (section 1.3): at most two bytes, no leading zero (round
      // 0 is the empty string 0x80, never 0x00), at most MAX_ROUND. The round trip below would catch a
      // non-minimal form too; this names it.
      final Bytes roundBytes = in.readBytes();
      if (roundBytes.size() > 2) {
        throw shape("the round is " + roundBytes.size() + " bytes long");
      }
      if (!roundBytes.isEmpty() && roundBytes.get(0) == 0) {
        throw shape("the round carries a leading zero byte");
      }
      final int round = roundBytes.isEmpty() ? 0 : roundBytes.toUnsignedBigInteger().intValueExact();
      if (round > MAX_ROUND) {
        throw shape("round " + round + " is above " + MAX_ROUND);
      }
      if (in.isEndOfCurrentList() || !in.nextIsList()) {
        throw shape("the third element is not the list of rows");
      }
      final List<SchemeSeal> seals = new ArrayList<>();
      in.enterList();
      while (!in.isEndOfCurrentList()) {
        if (seals.size() >= MAX_SEALS) {
          throw shape("more than " + MAX_SEALS + " rows");
        }
        if (!in.nextIsList()) {
          throw shape("a row is not a list");
        }
        in.enterList();
        final int scheme = in.readIntScalar();
        final int index = in.readIntScalar();
        final Bytes signature = in.readBytes();
        in.leaveList();
        if (scheme < 0 || scheme > 0xff) {
          throw shape("scheme tag out of byte range: " + scheme);
        }
        seals.add(new SchemeSeal((byte) scheme, index, signature));
      }
      in.leaveList();
      in.leaveList();
      if (!in.isDone()) {
        throw shape("bytes follow the certificate");
      }
      decoded = new Certificate(round, List.copyOf(seals));
    } catch (final IllegalArgumentException e) {
      throw e.getMessage() != null && e.getMessage().startsWith(V3_03) ? e : shape(e.getMessage());
    } catch (final RuntimeException e) {
      throw shape(e.getClass().getSimpleName() + ": " + e.getMessage());
    }
    requireCanonical(decoded.round(), decoded.seals());
    if (!encode(decoded).equals(encoded)) {
      throw shape("the re-encoding differs from the bytes carried (non-canonical RLP)");
    }
    return decoded;
  }

  /**
   * D3, the v3 anchor digest: keccak256(RLP["AERE-PQ-ANCHOR-3", chainId, a-1, hash(a-1), BYTES(C3)]).
   *
   * @param chainId the chain id
   * @param parentNumber a-1
   * @param parentHash hash(a-1), 32 bytes
   * @param certificate the certificate (must be canonical; refused with {@link #V3_03} otherwise)
   * @return D3
   */
  public static Bytes32 anchorDigestV3(
      final long chainId,
      final long parentNumber,
      final Bytes parentHash,
      final Certificate certificate) {
    if (parentNumber < 0) {
      throw new IllegalArgumentException("AERE PQ V3: parentNumber must not be negative");
    }
    if (parentHash == null || parentHash.size() != 32) {
      throw new IllegalArgumentException("AERE PQ V3: parentHash must be 32 bytes");
    }
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(ANCHOR_DOMAIN_V3_BYTES);
    out.writeLongScalar(chainId);
    out.writeLongScalar(parentNumber);
    out.writeBytes(parentHash);
    out.writeBytes(encode(certificate));
    out.endList();
    return Hash.keccak256(out.encoded());
  }

  // ----------------------------------------------------------------------------------------------
  // Judging (section 1.4). Fixed order; the first failure returns its code.
  // ----------------------------------------------------------------------------------------------

  /**
   * R1 for the v3 era: the form by height (01, 02), the shape (03) and D3 (04). Below H_r a header
   * without a v3 certificate is ACCEPTED here and the caller continues with its v1 or v2 judgement; a
   * height that is not judged ({@link PqAnchorConfig.CertificateForm#NONE}) is accepted unjudged.
   *
   * @param form the form the configuration demands at a ({@link PqAnchorConfig#certificateFormAt})
   * @param certificateRound the round the header's certificate names (empty: v1, v2 or none)
   * @param rows the header's scheme-tagged rows
   * @param vanity the header's vanityData
   * @param chainId the chain id
   * @param anchorNumber a
   * @param parentHash the hash the header names as its parent
   * @return the verdict
   */
  public static Verdict judgeForm(
      final PqAnchorConfig.CertificateForm form,
      final OptionalInt certificateRound,
      final List<SchemeSeal> rows,
      final Bytes vanity,
      final long chainId,
      final long anchorNumber,
      final Bytes parentHash) {
    if (form == PqAnchorConfig.CertificateForm.NONE) {
      return Verdict.ok(0);
    }
    if (form != PqAnchorConfig.CertificateForm.V3) {
      return certificateRound.isPresent()
          ? Verdict.refused(
              V3_01,
              "block " + anchorNumber + " carries a v3 certificate below H_r (the form here is " + form
                  + ")")
          : Verdict.ok(0);
    }
    if (certificateRound.isEmpty()) {
      return Verdict.refused(
          V3_02,
          "block " + anchorNumber + " is at or above H_r and carries no v3 certificate ("
              + (rows.isEmpty() ? "v1 or none" : "v2") + ")");
    }
    final Certificate certificate = new Certificate(certificateRound.getAsInt(), rows);
    final Bytes32 expected;
    try {
      expected = anchorDigestV3(chainId, anchorNumber - 1L, parentHash, certificate);
    } catch (final IllegalArgumentException e) {
      return Verdict.refused(V3_03, String.valueOf(e.getMessage()));
    }
    if (vanity == null || vanity.size() != 32 || !expected.equals(Bytes32.wrap(vanity))) {
      return Verdict.refused(
          V3_04,
          "block " + anchorNumber + ": vanityData " + vanity + " is not D3 " + expected
              + " of the carried certificate (round " + certificate.round() + ", "
              + certificate.seals().size() + " row(s))");
    }
    return Verdict.ok(0);
  }

  /**
   * R2 for a v3 certificate: the count (05), then each Falcon row in canonical order (binding 06,
   * signature 07), then each extra row (08, key 06, signature 07), then each required scheme (05).
   * All or nothing: one bad seal refuses the certificate. The round r is NOT compared with element 3
   * of the parent or of the anchor: it is bound by the message, and the decision is the parent's.
   * Every seal is checked over M_r(a-1) taken from the one place ({@link
   * PqAnchorProducer#anchorSealMessage}) with the certificate's r.
   *
   * @param cfg the configuration (chain id, and the form, which must be round-bound at a-1)
   * @param anchorNumber a
   * @param parentHash hash(a-1)
   * @param certificate the certificate the header carries
   * @param kEff K_eff(a): the scheduled K after the emergency ceiling
   * @param namedExtraSchemes the non-Falcon schemes the schedule names at a-1
   * @param requiredExtraSchemes the non-Falcon schemes this anchor height requires (each needs K_eff)
   * @param signers the doors to the parent's set and keys
   * @return the verdict; on acceptance, the number of verified distinct Falcon members
   */
  public static Verdict judgeSeals(
      final PqAnchorConfig cfg,
      final long anchorNumber,
      final Bytes parentHash,
      final Certificate certificate,
      final int kEff,
      final Set<String> namedExtraSchemes,
      final Set<String> requiredExtraSchemes,
      final Signers signers) {
    final long parentNumber = anchorNumber - 1L;
    // A precondition, not a seal check: this judge speaks only about a parent whose commit seals are ROUND-BOUND. Called
    // anywhere else (a misuse), a ROUND_FREE parent would silently be judged over COMMIT-1; it is refused by name instead.
    if (PqAnchorProducer.commitSealFormAt(cfg, parentNumber) != PqAnchorProducer.CommitSealForm.ROUND_BOUND) {
      return Verdict.refused(
          V3_01,
          "block " + anchorNumber + ": the parent " + parentNumber
              + " is not in the round-bound form, so no v3 certificate can be judged over it");
    }
    final List<SchemeSeal> falcon = new ArrayList<>();
    final Set<Integer> falconIndices = new HashSet<>();
    for (final SchemeSeal s : certificate.seals()) {
      if (s.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
        falcon.add(s);
        falconIndices.add(s.getValidatorIndex());
      }
    }
    if (falcon.size() < kEff) {
      return Verdict.refused(
          V3_05,
          "block " + anchorNumber + ": " + falcon.size() + " Falcon seal(s) of round "
              + certificate.round() + ", below K=" + kEff);
    }
    if (certificate.seals().isEmpty()) {
      // H5: the empty v3 is valid only where K_eff = 0 (the check above refused it otherwise). It
      // proves nothing: decidedBy and B1 never advance on it, and consumers say "not proven".
      return Verdict.ok(0);
    }
    final Optional<Bytes32> message =
        PqAnchorProducer.anchorSealMessage(cfg, parentNumber, parentHash, certificate.round());
    if (message.isEmpty()) {
      return Verdict.refused(
          V3_03,
          "block " + anchorNumber + ": no round-bound message exists for parent " + parentNumber
              + " and round " + certificate.round());
    }
    Set<Address> set = null;
    final Set<Address> counted = new HashSet<>();
    for (final SchemeSeal seal : falcon) {
      if (set == null) {
        // TOTAL (decision H11): what a door throws is a refusal with its code, never an exception out of this
        // function, which the producer's self-check and decidedBy call outside any rule's catch
        Collection<Address> resolved;
        try {
          resolved = signers.parentSet();
        } catch (final RuntimeException e) {
          resolved = null;
        }
        if (resolved == null || resolved.isEmpty()) {
          return Verdict.refused(
              V3_06,
              "block " + anchorNumber + ": the validator set of the parent " + parentNumber
                  + " could not be resolved");
        }
        set = new HashSet<>(resolved);
      }
      final int index = seal.getValidatorIndex();
      Address member;
      try {
        member = signers.memberAt(index);
      } catch (final RuntimeException e) {
        member = null;
      }
      if (member == null) {
        return Verdict.refused(
            V3_06, "block " + anchorNumber + ": index " + index + " is bound to nobody at " + parentNumber);
      }
      if (!set.contains(member)) {
        return Verdict.refused(
            V3_06,
            "block " + anchorNumber + ": index " + index + " (" + member
                + ") is not a validator of the parent " + parentNumber);
      }
      if (!counted.add(member)) {
        return Verdict.refused(
            V3_06,
            "block " + anchorNumber + ": two indices, including " + index + ", resolve to the member "
                + member);
      }
      if (!verifiesFalcon(signers, index, message.get(), seal.getSignature())) {
        return Verdict.refused(
            V3_07,
            "block " + anchorNumber + ": the Falcon seal of index " + index
                + " does not verify over M_r(" + parentNumber + ") for round " + certificate.round());
      }
    }
    final Map<String, Integer> extrasCounted = new HashMap<>();
    for (final SchemeSeal seal : certificate.seals()) {
      if (seal.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
        continue;
      }
      final Optional<SealScheme> scheme = SealSchemes.byWireId(seal.getSchemeWireId());
      if (scheme.isEmpty() || !namedExtraSchemes.contains(scheme.get().id())) {
        return Verdict.refused(
            V3_08,
            "block " + anchorNumber + ": a seal of scheme 0x"
                + Integer.toHexString(seal.getSchemeWireId() & 0xff)
                + " that the schedule does not name at " + parentNumber);
      }
      if (!falconIndices.contains(seal.getValidatorIndex())) {
        return Verdict.refused(
            V3_08,
            "block " + anchorNumber + ": a " + scheme.get().id() + " seal of index "
                + seal.getValidatorIndex() + " without a Falcon seal of the same index here");
      }
      Optional<byte[]> key;
      try {
        key = signers.extraKey(seal.getValidatorIndex(), scheme.get());
      } catch (final RuntimeException e) {
        key = Optional.empty();
      }
      if (key == null || key.isEmpty()) {
        return Verdict.refused(
            V3_06,
            "block " + anchorNumber + ": no " + scheme.get().id() + " key for index "
                + seal.getValidatorIndex() + " at " + parentNumber);
      }
      if (!verifiesExtra(scheme.get(), key.get(), message.get(), seal.getSignature())) {
        return Verdict.refused(
            V3_07,
            "block " + anchorNumber + ": the " + scheme.get().id() + " seal of index "
                + seal.getValidatorIndex() + " does not verify over M_r(" + parentNumber
                + ") for round " + certificate.round());
      }
      extrasCounted.merge(scheme.get().id(), 1, Integer::sum);
    }
    for (final String schemeId : requiredExtraSchemes) {
      if (SealSchemes.FALCON_512.id().equals(schemeId)) {
        continue;
      }
      final int have = extrasCounted.getOrDefault(schemeId, 0);
      if (have < kEff) {
        return Verdict.refused(
            V3_05,
            "block " + anchorNumber + ": " + have + " valid " + schemeId + " seal(s), below K="
                + kEff);
      }
    }
    return Verdict.ok(counted.size());
  }

  /**
   * How many DISTINCT members of the parent's set carry, in a v3 certificate, a Falcon-512 seal over
   * M_r(a-1) of the certificate's round that verifies now through {@code signers} (1(b), section 3.1 B,
   * marker AERE-R1B-PARINTE-Q). Unlike {@link #judgeSeals} it is a COUNT, not a verdict: a seal of an
   * index bound to nobody, of a non-member, of a member already counted, or that does not verify, counts
   * for nothing and refuses nothing (the header was judged at import; decidedBy re-verifies and counts,
   * it never trusts the import). The same message ({@link PqAnchorProducer#anchorSealMessage}) and the
   * same doors as R2. Total: 0 where the parent is not round-bound, the message does not exist, or a
   * door throws.
   *
   * @param cfg the configuration
   * @param parentNumber a-1
   * @param parentHash hash(a-1)
   * @param certificate the anchor's v3 certificate
   * @param signers the doors to the parent's set and keys
   * @return the number of verified distinct Falcon members of the round
   */
  public static int verifiedFalconMembers(
      final PqAnchorConfig cfg,
      final long parentNumber,
      final Bytes parentHash,
      final Certificate certificate,
      final Signers signers) {
    try {
      if (PqAnchorProducer.commitSealFormAt(cfg, parentNumber)
          != PqAnchorProducer.CommitSealForm.ROUND_BOUND) {
        return 0;
      }
      final Optional<Bytes32> message =
          PqAnchorProducer.anchorSealMessage(cfg, parentNumber, parentHash, certificate.round());
      if (message.isEmpty()) {
        return 0;
      }
      final Collection<Address> resolved = signers.parentSet();
      if (resolved == null || resolved.isEmpty()) {
        return 0;
      }
      final Set<Address> set = new HashSet<>(resolved);
      final Set<Address> counted = new HashSet<>();
      for (final SchemeSeal seal : certificate.seals()) {
        if (seal.getSchemeWireId() != SealSchemes.FALCON_512.wireId()) {
          continue;
        }
        Address member;
        try {
          member = signers.memberAt(seal.getValidatorIndex());
        } catch (final RuntimeException e) {
          member = null;
        }
        if (member == null || !set.contains(member) || counted.contains(member)) {
          continue;
        }
        if (verifiesFalcon(signers, seal.getValidatorIndex(), message.get(), seal.getSignature())) {
          counted.add(member);
        }
      }
      return counted.size();
    } catch (final RuntimeException e) {
      return 0;
    }
  }

  private static boolean verifiesExtra(
      final SealScheme scheme, final byte[] key, final Bytes32 message, final Bytes signature) {
    try {
      return scheme.verifyRaw(key, message.toArray(), signature.toArray());
    } catch (final RuntimeException e) {
      return false;
    }
  }

  private static boolean verifiesFalcon(
      final Signers signers, final int index, final Bytes32 message, final Bytes signature) {
    try {
      return signers.verifyFalcon(index, message, signature);
    } catch (final RuntimeException e) {
      return false;
    }
  }

  private static IllegalArgumentException shape(final String what) {
    return new IllegalArgumentException(V3_03 + ": " + what);
  }

  private static void requireCanonical(final int round, final List<SchemeSeal> seals) {
    if (round < 0 || round > MAX_ROUND) {
      throw shape("round " + round + " is outside 0.." + MAX_ROUND);
    }
    if (seals == null) {
      throw shape("null row list");
    }
    if (seals.isEmpty() && round != 0) {
      throw shape("an empty certificate must name round 0, not " + round);
    }
    if (seals.size() > MAX_SEALS) {
      throw shape(seals.size() + " rows, above " + MAX_SEALS);
    }
    SchemeSeal prev = null;
    for (final SchemeSeal s : seals) {
      if (s.getValidatorIndex() < 0) {
        throw shape("negative validator index " + s.getValidatorIndex());
      }
      if (SealSchemes.byWireId(s.getSchemeWireId()).isEmpty()) {
        throw shape("unknown scheme tag 0x" + Integer.toHexString(s.getSchemeWireId() & 0xff));
      }
      if (s.getSignature() == null || s.getSignature().isEmpty()) {
        throw shape("an empty signature at index " + s.getValidatorIndex());
      }
      if (prev != null && PqAnchorV2.CANONICAL.compare(prev, s) >= 0) {
        throw shape("rows not strictly increasing by (index, scheme): " + prev + " then " + s);
      }
      prev = s;
    }
  }
}
