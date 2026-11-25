/*
 * Copyright contributors to Besu.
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

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLP;
import org.hyperledger.besu.ethereum.rlp.RLPException;

import java.math.BigInteger;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.units.bigints.UInt256;
import org.junit.jupiter.api.Test;

/**
 * AERE D-620 (2026-11-11, GHSA-pmrq-5v5f-x6mf, upstream 26.6.0): the chainId of an EIP-7702 authorization is at most 256 bits and an
 * oversized one is refused at DECODE (an RLP error, like any malformed message), not later by an IllegalArgumentException thrown from
 * the validator into the transaction pool.
 */
public class AereD620CodeDelegationChainIdTest {

  private static Bytes authorization(final Bytes chainIdScalar) {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(chainIdScalar);
    out.writeBytes(Address.ZERO.getBytes()); // 2026-11-11: Address is not Bytes in Besu 26 (the lot did not compile at 19:19Z)
    out.writeLongScalar(0);
    out.writeIntScalar(0);
    out.writeUInt256Scalar(UInt256.ONE);
    out.writeUInt256Scalar(UInt256.ONE);
    out.endList();
    return out.encoded();
  }

  @Test
  void anAuthorizationChainIdOf2To256IsRefusedAtDecode() {
    // 2^256: 0x01 followed by 32 zero bytes, a canonical 33-byte scalar
    final Bytes encoded = authorization(Bytes.concatenate(Bytes.of(1), Bytes32.ZERO));
    final Throwable thrown =
        catchThrowable(() -> CodeDelegationTransactionDecoder.decodeInnerPayload(RLP.input(encoded)));
    assertThat(thrown)
        .as("AERE-D620-PMRQ: an authorization chainId of 2^256 must be refused at decode")
        .isInstanceOf(RLPException.class);
  }

  @Test
  void theLargest256BitChainIdStillDecodes() {
    final Bytes32 max = Bytes32.fromHexString("0x" + "ff".repeat(32));
    final org.hyperledger.besu.datatypes.CodeDelegation decoded =
        CodeDelegationTransactionDecoder.decodeInnerPayload(RLP.input(authorization(max)));
    assertThat(decoded.chainId())
        .as("AERE-D620-PMRQ: control, 2^256-1 is still a chainId")
        .isEqualTo(BigInteger.TWO.pow(256).subtract(BigInteger.ONE));
  }
}
