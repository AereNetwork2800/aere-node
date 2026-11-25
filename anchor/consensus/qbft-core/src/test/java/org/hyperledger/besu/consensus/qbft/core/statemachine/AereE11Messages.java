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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparePayload;
import org.hyperledger.besu.consensus.qbft.core.payload.PreparedRoundMetadata;
import org.hyperledger.besu.consensus.qbft.core.payload.ProposalPayload;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPInput;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * AERE stage E (b), package E11 (written 2026-11-11): the consensus messages of height H_e or above, built as the emitter of 10.7
 * builds them (E over the message with an empty slot, WIRE-1, the Falcon-512 seal of the row in the slot; nested messages and a
 * Prepare with the slot of 65 zero bytes), with the real Falcon-512 keys of {@link AereD412Fixture}. Every payload is a value that
 * can be reused, so a nested message can carry the very bytes of a message that arrived alone (the memo's case), and a variant can
 * change ONE field (the seal bytes, the envelope) and nothing else.
 */
final class AereE11Messages {

  static final ECodec CODEC = new ECodec();

  private final AereD412Fixture fx;

  AereE11Messages(final AereD412Fixture fx) {
    this.fx = fx;
  }

  static EBlock block(final long n, final int salt) {
    return new EBlock(n, Bytes.of(salt, salt));
  }

  // ---------------------------------------------------------------------------------------------------------- payloads

  Bytes preparePayload(final int signer, final long h, final int round, final Hash digest) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 msg = new PreparePayload(r, digest, Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return new PreparePayload(r, digest, Optional.of(fx.falconSeal(signer, signer, msg))).encoded();
  }

  /** A prepare payload whose PREPARE-1 seal is garbage bytes under the index of {@code index}. */
  static Bytes preparePayloadGarbage(final int index, final long h, final int round, final Hash digest) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    return new PreparePayload(r, digest, Optional.of(new FalconSeal(index, Bytes.repeat((byte) 5, 600)))).encoded();
  }

  Bytes roundChangePayload(final int signer, final long h, final int round, final Optional<PreparedRoundMetadata> meta) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 msg = new RoundChangePayload(r, meta, Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return new RoundChangePayload(r, meta, Optional.of(fx.falconSeal(signer, signer, msg))).encoded();
  }

  Bytes proposalPayload(final int signer, final long h, final int round, final EBlock b) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 msg =
        new ProposalPayload(r, b, CODEC, Optional.empty(), Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return new ProposalPayload(r, b, CODEC, Optional.empty(), Optional.of(fx.falconSeal(signer, signer, msg))).encoded();
  }

  Bytes commitPayload(final int signer, final long h, final int round, final Hash digest) {
    final ConsensusRoundIdentifier r = new ConsensusRoundIdentifier(h, round);
    final Bytes32 msg = new PreparePayload(r, digest, Optional.empty()).pqSealMessage(AereD412Fixture.CHAIN).orElseThrow();
    return new CommitPayload(r, digest, CommitPayload.ZERO_COMMIT_SEAL, Optional.of(fx.falconSeal(signer, signer, msg)), List.of())
        .encoded();
  }

  // ---------------------------------------------------------------------------------------------------------- messages

  /** A prepare of 10.7: the signed data itself, slot 65 zero bytes. */
  static Bytes prepare(final Bytes payload) {
    return signedData(payload, AereWireSeal.ZERO_SLOT);
  }

  /** A nested message (a round change in a proposal, a prepare in a list): slot 65 zero bytes. */
  static Bytes nested(final Bytes payload) {
    return signedData(payload, AereWireSeal.ZERO_SLOT);
  }

  /** The outer commit with an empty slot. */
  static Bytes commitOuter(final Bytes payload) {
    return signedData(payload, Bytes.EMPTY);
  }

  /** The outer round change with an empty slot: [sd, block or 0xc0, 0x80, prepares]. */
  static Bytes roundChangeOuter(final Bytes payload, final Optional<EBlock> prepared, final List<Bytes> prepares) {
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(signedData(payload, Bytes.EMPTY));
    if (prepared.isPresent()) {
      CODEC.writeTo(prepared.get(), o);
    } else {
      o.writeEmptyList();
    }
    o.writeBytes(Bytes.EMPTY);
    o.startList();
    for (final Bytes p : prepares) {
      o.writeRaw(p);
    }
    o.endList();
    o.endList();
    return o.encoded();
  }

  /** The outer proposal with an empty slot: [sd, [round changes, prepares]]. */
  static Bytes proposalOuter(final Bytes payload, final List<Bytes> roundChanges, final List<Bytes> prepares) {
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(signedData(payload, Bytes.EMPTY));
    o.startList();
    o.startList();
    for (final Bytes rc : roundChanges) {
      o.writeRaw(rc);
    }
    o.endList();
    o.startList();
    for (final Bytes p : prepares) {
      o.writeRaw(p);
    }
    o.endList();
    o.endList();
    o.endList();
    return o.encoded();
  }

  /** The emitter's second step (10.7): the Falcon-512 seal of {@code signer} over WIRE-1 of E, in the slot. */
  Bytes wireSealed(final int code, final Bytes outerEmptySlot, final int signer) {
    final Bytes e = AereWireSeal.e(code, outerEmptySlot);
    final Bytes32 w = AereWireSeal.wire1(AereD412Fixture.CHAIN, code, e);
    return AereWireSeal.withSlot(code, outerEmptySlot, fx.falconSeal(signer, signer, w).getSignature());
  }

  /** The same message with garbage bytes in its wire-seal slot. */
  static Bytes garbageWire(final int code, final Bytes outerEmptySlot) {
    return AereWireSeal.withSlot(code, outerEmptySlot, Bytes.repeat((byte) 5, 600));
  }

  Bytes commit(final int signer, final long h, final int round, final Hash digest) {
    return wireSealed(QbftV1.COMMIT, commitOuter(commitPayload(signer, h, round, digest)), signer);
  }

  Bytes roundChange(final int signer, final long h, final int round, final Optional<EBlock> prepared, final List<Bytes> prepares) {
    final Optional<PreparedRoundMetadata> meta = prepared.map(b -> new PreparedRoundMetadata(b.getHash(), round - 1));
    return wireSealed(QbftV1.ROUND_CHANGE, roundChangeOuter(roundChangePayload(signer, h, round, meta), prepared, prepares), signer);
  }

  List<Bytes> prepares(final long h, final int round, final Hash digest, final int... signers) {
    final List<Bytes> out = new ArrayList<>();
    for (final int s : signers) {
      out.add(prepare(preparePayload(s, h, round, digest)));
    }
    return out;
  }

  Bytes nestedRoundChange(final int signer, final long h, final int round, final Optional<PreparedRoundMetadata> meta) {
    return nested(roundChangePayload(signer, h, round, meta));
  }

  /** A proposal of {@code proposer} at round {@code round} with the given lists. */
  Bytes proposal(
      final int proposer, final long h, final int round, final EBlock b, final List<Bytes> rcs, final List<Bytes> prepares) {
    return wireSealed(QbftV1.PROPOSAL, proposalOuter(proposalPayload(proposer, h, round, b), rcs, prepares), proposer);
  }

  static Bytes signedData(final Bytes payload, final Bytes slot) {
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(payload);
    o.writeBytes(slot);
    o.endList();
    return o.encoded();
  }

  /** A block of a height and a content, hashed on both. */
  static final class EBlock implements QbftBlock {
    private final long number;
    private final Bytes content;
    private final Hash hash;

    EBlock(final long number, final Bytes content) {
      this.number = number;
      this.content = content;
      this.hash = Hash.hash(Bytes.concatenate(Bytes.ofUnsignedLong(number), content));
    }

    @Override
    public QbftBlockHeader getHeader() {
      final EBlock self = this;
      return new QbftBlockHeader() {
        @Override
        public long getNumber() {
          return self.number;
        }

        @Override
        public long getTimestamp() {
          return 0L;
        }

        @Override
        public Address getCoinbase() {
          return Address.ZERO;
        }

        @Override
        public Hash getHash() {
          return self.hash;
        }

        @SuppressWarnings("MissingOverride")
        public Hash getParentHash() {
          return Hash.ZERO;
        }
      };
    }

    @Override
    public boolean isEmpty() {
      return true;
    }

    @Override
    public Hash getHash() {
      return hash;
    }
  }

  /** The codec of {@link EBlock}: [number, content]. */
  static final class ECodec implements QbftBlockCodec {
    @Override
    public QbftBlock readFrom(final RLPInput in) {
      in.enterList();
      final long n = in.readLongScalar();
      final Bytes c = in.readBytes();
      in.leaveList();
      return new EBlock(n, c);
    }

    @Override
    public void writeTo(final QbftBlock block, final RLPOutput out) {
      final EBlock e = (EBlock) block;
      out.startList();
      out.writeLongScalar(e.number);
      out.writeBytes(e.content);
      out.endList();
    }
  }
}
