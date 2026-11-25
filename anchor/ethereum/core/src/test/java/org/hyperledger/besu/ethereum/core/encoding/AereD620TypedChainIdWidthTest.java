/*
 * Copyright contributors to the Aere Network.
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
package org.hyperledger.besu.ethereum.core.encoding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPException;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

/**
 * AERE D-620 cidw (2026-11-12): the chain id of a typed transaction is a uint256 and is read with the bounded reader, so a wider
 * one is refused at DECODE for its width, before any validator renders it into an error message (BigInteger.toString is
 * superlinear: 0.79 s at 128 KiB, measured on JDK 21). Each case decodes a one-element list holding only the chain id: a 33-byte
 * one must fail ON THE CHAIN ID with the width message; a 32-byte one must pass the chain id and fail only on the missing next field.
 */
public class AereD620TypedChainIdWidthTest {

  private static final String WIDTH_REFUSAL = "expecting a maximum of 32 bytes";
  // the reader says "reached end of current list" in upstream and "input is fully consumed" in our base when the list ends with the
  // input (measured 2026-11-18 on the copy); both are the nonce failing, so the control asks for the part they share
  private static final String NEXT_FIELD = "Cannot read a long scalar, ";
  // 2^256: 0x01 followed by 32 zero bytes, a canonical 33-byte scalar
  private static final Bytes WIDE = Bytes.concatenate(Bytes.of(1), Bytes32.ZERO);
  // 2^256 - 1: the largest chain id that fits in 32 bytes
  private static final Bytes MAX32 = Bytes.fromHexString("0x" + "ff".repeat(32));

  /** One decoder entry point, Bytes (type byte included) to transaction. */
  private interface Decoder {
    Transaction decode(final Bytes input);
  }

  private static Bytes typed(final int type, final Bytes chainIdScalar) {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(chainIdScalar);
    out.endList();
    return Bytes.concatenate(Bytes.of(type), out.encoded());
  }

  private static void refusedForItsWidth(final String name, final Decoder decoder, final int type) {
    final Throwable thrown = catchThrowable(() -> decoder.decode(typed(type, WIDE)));
    assertThat(thrown)
        .as("AERE-D620-CIDW " + name + ": a 33-byte chain id must be refused at decode, for its width")
        .isInstanceOf(RLPException.class)
        .hasMessageContaining(WIDTH_REFUSAL);
  }

  private static void readUpTo32Bytes(final String name, final Decoder decoder, final int type) {
    final Throwable thrown = catchThrowable(() -> decoder.decode(typed(type, MAX32)));
    // the next field of each decoder is the nonce, a long scalar: failing THERE proves the chain id was read
    assertThat(thrown)
        .as("AERE-D620-CIDW " + name + ": control, the one-element list must fail after the chain id")
        .isInstanceOf(RLPException.class)
        .hasMessageContaining(NEXT_FIELD);
    assertThat(String.valueOf(thrown.getMessage()))
        .as("AERE-D620-CIDW " + name + ": control, a 32-byte chain id is still read")
        .doesNotContain("expecting a maximum of");
  }

  @Test
  void eip1559ChainIdOver32BytesIsRefusedForItsWidth() {
    refusedForItsWidth("EIP-1559", EIP1559TransactionDecoder::decode, 0x02);
  }

  @Test
  void eip1559ChainIdOf32BytesIsStillRead() {
    readUpTo32Bytes("EIP-1559", EIP1559TransactionDecoder::decode, 0x02);
  }

  @Test
  void codeDelegationChainIdOver32BytesIsRefusedForItsWidth() {
    refusedForItsWidth("EIP-7702", CodeDelegationTransactionDecoder::decode, 0x04);
  }

  @Test
  void codeDelegationChainIdOf32BytesIsStillRead() {
    readUpTo32Bytes("EIP-7702", CodeDelegationTransactionDecoder::decode, 0x04);
  }

  @Test
  void blobChainIdOver32BytesIsRefusedForItsWidth() {
    refusedForItsWidth("blob", BlobTransactionDecoder::decode, 0x03);
  }

  @Test
  void blobChainIdOf32BytesIsStillRead() {
    readUpTo32Bytes("blob", BlobTransactionDecoder::decode, 0x03);
  }

  @Test
  void aerePqChainIdOver32BytesIsRefusedForItsWidth() {
    refusedForItsWidth("AERE 0x50", AerePqTransactionDecoder::decode, 0x50);
  }

  @Test
  void aerePqChainIdOf32BytesIsStillRead() {
    readUpTo32Bytes("AERE 0x50", AerePqTransactionDecoder::decode, 0x50);
  }
}
