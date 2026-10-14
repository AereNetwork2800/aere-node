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
package org.hyperledger.besu.consensus.qbft;

import static org.hyperledger.besu.consensus.common.bft.Vote.ADD_BYTE_VALUE;
import static org.hyperledger.besu.consensus.common.bft.Vote.DROP_BYTE_VALUE;

import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BftExtraDataCodec;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV2;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV3;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.Vote;
import org.hyperledger.besu.consensus.common.validator.VoteType;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPException;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import com.google.common.collect.ImmutableBiMap;
import org.apache.tuweni.bytes.Bytes;

/**
 * Represents the data structure stored in the extraData field of the BlockHeader used when
 * operating under an BFT consensus mechanism.
 *
 * <p>AERE hybrid PQC extension: an OPTIONAL, PARALLEL Falcon-512 seal list (a per-block post-quantum
 * quorum certificate) is appended after the ECDSA committed-seal list, but ONLY in the {@link
 * EncodingType#ALL} (stored-header) encoding AND only when at least one Falcon seal is present. The
 * two "exclude" encodings used for the committed-seal hash and the on-chain block hash omit the
 * Falcon list entirely, and a header with no Falcon seals omits it too, so in every case the bytes
 * are identical to upstream Besu whenever no post-quantum certificate is carried. This guarantees
 * the Falcon seals never disturb the ECDSA committed seals or any signed pre-image. Decoding is
 * backward-tolerant: headers with no Falcon list decode to an empty Falcon-seal collection.
 */
public class QbftExtraDataCodec extends BftExtraDataCodec {
  private static final ImmutableBiMap<VoteType, Byte> voteToValue =
      ImmutableBiMap.of(
          VoteType.ADD, ADD_BYTE_VALUE,
          VoteType.DROP, DROP_BYTE_VALUE);

  /** Default constructor */
  public QbftExtraDataCodec() {}

  /**
   * Encode from addresses.
   *
   * @param addresses the addresses
   * @return the bytes
   */
  public static Bytes encodeFromAddresses(final Collection<Address> addresses) {
    return new QbftExtraDataCodec()
        .encode(
            new BftExtraData(
                Bytes.wrap(new byte[EXTRA_VANITY_LENGTH]),
                Collections.emptyList(),
                Optional.empty(),
                0,
                addresses));
  }

  /**
   * Create genesis extra data string.
   *
   * @param validators the validators
   * @return the string
   */
  public static String createGenesisExtraDataString(final List<Address> validators) {
    return encodeFromAddresses(validators).toString();
  }

  /**
   * AERE 1(b) (2026-10-01): whether element 6 of this extraData is a v3 certificate, a list whose first item is the
   * scalar 3, read structurally without decoding anything else. A binary without v3 refused such bytes at ANY height
   * (its v2 decoder says "unknown certificate version 3"), while this codec decodes them; R1 asks this question at
   * every height, so a v3 is refused wherever the form is not v3, exactly as before (L1). Malformed bytes answer
   * false: the decode refuses them anyway.
   *
   * @param extraData the header's extraData
   * @return true when element 6 opens with the version scalar 3
   */
  public static boolean carriesV3Certificate(final Bytes extraData) {
    try {
      final RLPInput in = new BytesValueRLPInput(extraData, false);
      in.enterList();
      for (int i = 0; i < 5; i++) {
        if (in.isEndOfCurrentList()) {
          return false;
        }
        in.skipNext();
      }
      if (in.isEndOfCurrentList() || !in.nextIsList()) {
        return false;
      }
      in.enterList();
      if (in.isEndOfCurrentList() || in.nextIsList()) {
        return false;
      }
      return in.readIntScalar() == PqAnchorV3.VERSION;
    } catch (final RuntimeException e) {
      return false;
    }
  }

  @Override
  public BftExtraData decodeRaw(final Bytes input) {
    if (input.isEmpty()) {
      throw new IllegalArgumentException("Invalid Bytes supplied - Bft Extra Data required.");
    }

    final RLPInput rlpInput = new BytesValueRLPInput(input, false);

    rlpInput.enterList(); // This accounts for the "root node" which contains BFT data items.
    final Bytes vanityData = rlpInput.readBytes();
    // AERE-D415 (2026-09-25): the vanity field is exactly 32 bytes at EVERY height, not only where
    // the anchor rule looks (PqAnchorDigestRule checks it at anchor heights alone). The second
    // client's decoder has required 32 from the start, so every header of chains 2800 and 28001,
    // both geneses included, satisfies it; the differential fuzzer of the stage-5 header rule found
    // the two clients judging a 0-, 31-, 33- or 64-byte vanity between anchors differently (this
    // codec admitted it, the second client refused it). One rule, in the codec, for both clients.
    if (vanityData.size() != EXTRA_VANITY_LENGTH) {
      throw new RLPException(
          "AERE-D415: QBFT vanity must be exactly "
              + EXTRA_VANITY_LENGTH
              + " bytes, the header carries "
              + vanityData.size());
    }
    final List<Address> validators = rlpInput.readList(Address::readFrom);

    final Optional<Vote> vote;
    if (rlpInput.nextIsList() && rlpInput.nextSize() == 0) {
      vote = Optional.empty();
      rlpInput.skipNext();
    } else {
      vote = Optional.of(decodeVote(rlpInput));
    }

    final int round = rlpInput.readIntScalar();
    final List<SECPSignature> seals =
        rlpInput.readList(
            rlp -> SignatureAlgorithmFactory.getInstance().decodeSignature(rlp.readBytes()));

    // AERE hybrid PQC: an OPTIONAL parallel Falcon-512 seal list may follow the ECDSA seals.
    // Backward-tolerant: older/exclude/no-certificate encodings without this element decode to an
    // empty list.
    final List<FalconSeal> falconSeals;
    final List<SchemeSeal> hybridSeals;
    // AERE 1(b) (2026-10-01): the round of a v3 certificate, or NO_CERTIFICATE_ROUND
    int certificateRound = BftExtraData.NO_CERTIFICATE_ROUND;
    if (!rlpInput.isEndOfCurrentList()) {
      // AERE ANCHOR V2 (2026-09-03): the sixth element is EITHER the v1 Falcon list
      // RLP[[idx,sig],...] OR the scheme-tagged v2 certificate RLP[2,[[scheme,idx,sig],...]].
      // They cannot be confused: v1 opens with a LIST, v2 with the SCALAR 2. The raw bytes are
      // taken first so the v2 decoder can enforce its canonical round trip on exactly what the
      // header carried; the codec's own round trip (gate 2 below) then covers both forms.
      final Bytes certificateRaw = rlpInput.readAsRlp().raw();
      final RLPInput probe = new BytesValueRLPInput(certificateRaw, false);
      probe.enterList();
      final boolean tagged = !probe.isEndOfCurrentList() && !probe.nextIsList();
      if (tagged) {
        // AERE 1(b): a DISPATCHER on the version scalar, named both ways. The scalar 2 is v2 (exactly
        // two elements, which PqAnchorV2.decode enforces), the scalar 3 is v3 (exactly three, enforced by
        // PqAnchorV3.decode, which also checks the round explicitly and the canonical round trip); any
        // other version is refused here by name, never handed to a decoder that might misread it. The
        // height decides which of them is VALID (rules R1/R2, codes AERE-PQ-V3-01/02); this codec only
        // decides which of them is WELL-FORMED, and its refusal is the AERE-PQ-V3-03 verdict.
        final int version;
        try {
          version = probe.readIntScalar();
        } catch (final RuntimeException e) {
          throw new RLPException(
              "AERE ANCHOR: the header's certificate opens with an unreadable version scalar: "
                  + e.getMessage());
        }
        falconSeals = Collections.emptyList();
        if (version == PqAnchorV2.VERSION) {
          try {
            hybridSeals = PqAnchorV2.decode(certificateRaw);
          } catch (final RuntimeException e) {
            throw new RLPException(
                "AERE ANCHOR V2: the header's certificate does not decode as a canonical v2"
                    + " certificate: "
                    + e.getMessage());
          }
        } else if (version == PqAnchorV3.VERSION) {
          final PqAnchorV3.Certificate v3;
          try {
            v3 = PqAnchorV3.decode(certificateRaw);
          } catch (final RuntimeException e) {
            throw new RLPException(
                "AERE ANCHOR V3: the header's certificate does not decode as a canonical v3"
                    + " certificate: "
                    + e.getMessage());
          }
          hybridSeals = v3.seals();
          certificateRound = v3.round();
        } else {
          throw new RLPException(
              PqAnchorV3.V3_03
                  + ": the header's certificate names version "
                  + version
                  + "; this build understands the v1 list, 2 and 3");
        }
      } else {
        hybridSeals = Collections.emptyList();
        falconSeals =
            new BytesValueRLPInput(certificateRaw, false)
                .readList(
                    rlp -> {
                      rlp.enterList();
                      final int idx = rlp.readIntScalar();
                      final Bytes sig = rlp.readBytes();
                      rlp.leaveList();
                      return new FalconSeal(idx, sig);
                    });
      }
    } else {
      falconSeals = Collections.emptyList();
      hybridSeals = Collections.emptyList();
    }

    // AERE AIP-22 stage 5: an OPTIONAL seventh element, the proposer's seal [index, signature], after
    // the certificate slot. When it is present the certificate slot is ALWAYS written (an empty list
    // when the header carries no certificate), so the POSITION tells the two apart, never the shape
    // (a proposer seal from index 2 would otherwise look like the head of a v2 certificate), and the
    // canonical round trip below keeps every value to exactly one encoding.
    Optional<FalconSeal> proposerSeal = Optional.empty();
    if (!rlpInput.isEndOfCurrentList()) {
      rlpInput.enterList();
      final int idx = rlpInput.readIntScalar();
      final Bytes sig = rlpInput.readBytes();
      rlpInput.leaveList();
      proposerSeal = Optional.of(new FalconSeal(idx, sig));
    }

    // AERE FIX-MALEABILITATE-BLOC (2026-08-01), gate 1 of 2: the leave is STRICT.
    //
    // Upstream ends this decode with leaveListLenient(), which silently discards anything still
    // left in the outer list. That is not survivable here, because the QBFT block hash and the
    // committed-seal pre-image are BOTH computed from a RE-ENCODE of the decoded BftExtraData
    // (BftBlockHashing.calculateHashOfBftBlockOnchain line 84-91, calculateDataHashForCommittedSeal
    // line 53-75). Anything the decoder discards is therefore dropped before hashing, so two
    // different header byte strings carry the same block hash and the same genuine validator
    // seals. leaveList() rejects exactly the inputs that have content left over, and is
    // byte-for-byte identical to the lenient leave on every input that has not.
    rlpInput.leaveList();

    final BftExtraData decoded =
        new BftExtraData(
            vanityData,
            seals,
            vote,
            round,
            validators,
            falconSeals,
            hybridSeals,
            certificateRound,
            proposerSeal);

    // AERE FIX-MALEABILITATE-BLOC (2026-08-01), gate 2 of 2: CANONICAL ROUND TRIP.
    //
    // The strict leave alone does not close the hole. The Falcon element is OPTIONAL on the wire
    // and the encoder omits it when the certificate is empty, so a header carrying an explicit
    // EMPTY Falcon list decodes to exactly the same value as a header carrying no Falcon element
    // at all: the trailing 0xc0 is CONSUMED, not left over, so no leave, strict or lenient, can
    // see it. Requiring the full re-encode to reproduce the received bytes makes the accepted
    // encoding unique by construction, and closes every present and future shape of this defect
    // rather than the one instance of it we happened to look for.
    //
    // Backward compatibility: the re-encode used here is the same EncodingType.ALL the block
    // producer uses, so every header any Aere or stock Besu node has ever produced round trips
    // unchanged. Headers with no Falcon element re-encode with no Falcon element, which is why
    // the whole pre-Falcon history of the chain still decodes.
    final Bytes canonical = encode(decoded, EncodingType.ALL);
    if (!canonical.equals(input)) {
      throw new RLPException(
          "Non-canonical BFT extra data: the header's extraData is "
              + input.size()
              + " bytes but its canonical re-encoding is "
              + canonical.size()
              + " bytes. A QBFT block hash is computed over the re-encoded form, so a non-canonical"
              + " encoding would give two header byte strings one block hash. Rejected.");
    }

    return decoded;
  }

  @Override
  protected Bytes encode(final BftExtraData bftExtraData, final EncodingType encodingType) {
    final BytesValueRLPOutput encoder = new BytesValueRLPOutput();
    encoder.startList();
    encoder.writeBytes(bftExtraData.getVanityData());
    encoder.writeList(
        bftExtraData.getValidators(), (validator, rlp) -> rlp.writeBytes(validator.getBytes()));

    if (bftExtraData.getVote().isPresent()) {
      encodeVote(encoder, bftExtraData.getVote().get());
    } else {
      encoder.writeList(Collections.emptyList(), (o, rlpOutput) -> {});
    }

    if (encodingType != EncodingType.EXCLUDE_COMMIT_SEALS_AND_ROUND_NUMBER) {
      encoder.writeIntScalar(bftExtraData.getRound());
      if (encodingType != EncodingType.EXCLUDE_COMMIT_SEALS) {
        encoder.writeList(
            bftExtraData.getSeals(), (committer, rlp) -> rlp.writeBytes(committer.encodedBytes()));
        // AERE hybrid PQC: only the full (stored-header) encoding carries the parallel Falcon
        // quorum certificate, and only when it is non-empty. The exclude encodings omit it so the
        // committed-seal hash and the on-chain block hash are byte-identical to upstream Besu, and a
        // header with no certificate is byte-identical to upstream too, so the Falcon seals are
        // never part of any signed pre-image and never disturb the block hash.
        if (bftExtraData.getCertificateRound().isPresent()) {
          // AERE 1(b): the v3 certificate, canonical bytes, in the same slot. Written whenever a round is
          // named, EMPTY included ([3, 0, []] at K_eff = 0, decision H5), so the slot is never omitted
          // for a v3 and the round trip stays unique.
          encoder.writeRaw(
              PqAnchorV3.encode(
                  new PqAnchorV3.Certificate(
                      bftExtraData.getCertificateRound().getAsInt(),
                      bftExtraData.getHybridSeals())));
        } else if (!bftExtraData.getHybridSeals().isEmpty()) {
          // AERE ANCHOR V2: the scheme-tagged certificate, canonical bytes, in the same slot.
          encoder.writeRaw(PqAnchorV2.encode(bftExtraData.getHybridSeals()));
        } else if (!bftExtraData.getFalconSeals().isEmpty()) {
          encoder.writeList(
              bftExtraData.getFalconSeals(),
              (falconSeal, rlp) -> {
                rlp.startList();
                rlp.writeIntScalar(falconSeal.getValidatorIndex());
                rlp.writeBytes(falconSeal.getSignature());
                rlp.endList();
              });
        } else if (bftExtraData.getPqProposerSeal().isPresent()) {
          // AERE AIP-22 stage 5: the certificate slot stays in place, empty, so the seal is element 6
          encoder.writeEmptyList();
        }
        if (bftExtraData.getPqProposerSeal().isPresent()) {
          final FalconSeal ps = bftExtraData.getPqProposerSeal().get();
          encoder.startList();
          encoder.writeIntScalar(ps.getValidatorIndex());
          encoder.writeBytes(ps.getSignature());
          encoder.endList();
        }
      } else {
        encoder.writeEmptyList();
      }
    } else {
      encoder.writeIntScalar(0);
      encoder.writeEmptyList();
    }
    encoder.endList();

    return encoder.encoded();
  }

  /**
   * Encode vote.
   *
   * @param rlpOutput the rlp output
   * @param vote the vote
   */
  protected void encodeVote(final RLPOutput rlpOutput, final Vote vote) {
    final VoteType voteType = vote.isAuth() ? VoteType.ADD : VoteType.DROP;
    rlpOutput.startList();
    rlpOutput.writeBytes(vote.getRecipient().getBytes());
    if (voteType == VoteType.ADD) {
      rlpOutput.writeByte(ADD_BYTE_VALUE);
    } else {
      rlpOutput.writeNull();
    }
    rlpOutput.endList();
  }

  /**
   * Decode vote.
   *
   * @param rlpInput the rlp input
   * @return the vote
   */
  protected Vote decodeVote(final RLPInput rlpInput) {
    rlpInput.enterList();
    final Address recipient = Address.readFrom(rlpInput);

    final VoteType vote;
    if (rlpInput.nextSize() == 0) {
      rlpInput.skipNext();
      vote = VoteType.DROP;
    } else {
      vote = voteToValue.inverse().get(rlpInput.readByte());
    }

    if (vote == null) {
      throw new RLPException("Vote field was of an incorrect binary value.");
    }
    rlpInput.leaveList();

    return new Vote(recipient, vote);
  }
}
