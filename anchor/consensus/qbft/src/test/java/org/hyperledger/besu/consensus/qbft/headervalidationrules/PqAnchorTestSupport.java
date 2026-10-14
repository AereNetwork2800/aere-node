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
package org.hyperledger.besu.consensus.qbft.headervalidationrules;

import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/** Header construction shared by the two anchor rule test classes. */
public final class PqAnchorTestSupport {

  /** The chain the rules under test are configured for. */
  public static final long CHAIN_ID = 2800L;

  /** The activation height H used throughout these tests. */
  public static final long H = 1_000L;

  /** The QBFT validator addresses used as the parent's validator set. */
  public static final List<Address> VALIDATORS =
      List.of(
          Address.fromHexString("0x0000000000000000000000000000000000000a01"),
          Address.fromHexString("0x0000000000000000000000000000000000000a02"),
          Address.fromHexString("0x0000000000000000000000000000000000000a03"),
          Address.fromHexString("0x0000000000000000000000000000000000000a04"),
          Address.fromHexString("0x0000000000000000000000000000000000000a05"),
          Address.fromHexString("0x0000000000000000000000000000000000000a06"),
          Address.fromHexString("0x0000000000000000000000000000000000000a07"));

  private static final QbftExtraDataCodec CODEC = new QbftExtraDataCodec();

  private PqAnchorTestSupport() {}

  /**
   * A deterministic stand-in for a Falcon-512 signature. {@code variant} lets a test produce a
   * DIFFERENT but equally well formed signature under the same index, which is what an "equally
   * valid certificate, different bytes" substitution looks like on the wire.
   *
   * @param index the validator index the signature belongs to
   * @param variant a discriminator so two signatures for one index differ
   * @return 655 deterministic bytes, the measured mean Falcon-512 signature length
   */
  public static Bytes signature(final int index, final int variant) {
    final byte[] bytes = new byte[655];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) ((i * 31 + index * 7 + variant * 101) & 0xFF);
    }
    return Bytes.wrap(bytes);
  }

  /**
   * A seal for a validator index.
   *
   * @param index the validator index
   * @return the seal
   */
  public static FalconSeal seal(final int index) {
    return new FalconSeal(index, signature(index, 0));
  }

  /**
   * Build the extraData bytes of a header carrying a given certificate and a given vanity field.
   *
   * @param vanity the 32-byte vanity field, which from H is the anchor digest D
   * @param certificate the carried certificate C, in the order it is to be written
   * @return canonical extraData bytes
   */
  public static Bytes extraData(final Bytes vanity, final Collection<FalconSeal> certificate) {
    return CODEC.encode(
        new BftExtraData(
            vanity, Collections.emptyList(), Optional.empty(), 0, VALIDATORS, certificate, java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND));
  }

  /**
   * Build a header at a height, over a parent hash, carrying a certificate whose anchor digest is
   * written into vanityData. This is what an HONEST proposer produces.
   *
   * @param number the height of the header
   * @param parentHash the parent hash the header names
   * @param certificate the certificate over the parent
   * @return the header
   */
  public static BlockHeader honestHeader(
      final long number, final Hash parentHash, final List<FalconSeal> certificate) {
    final List<FalconSeal> sorted = PqAnchor.sortedByIndex(certificate);
    final Bytes32 digest = PqAnchor.anchorDigest(CHAIN_ID, number - 1L, parentHash.getBytes(), sorted);
    return header(number, parentHash, extraData(digest, sorted));
  }

  /**
   * Build a header with explicit extraData bytes, so a test can tamper with the certificate while
   * leaving vanityData as the honest proposer wrote it.
   *
   * @param number the height of the header
   * @param parentHash the parent hash the header names
   * @param extraData the exact extraData bytes
   * @return the header
   */
  public static BlockHeader header(
      final long number, final Hash parentHash, final Bytes extraData) {
    return new BlockHeaderTestFixture()
        .number(number)
        .parentHash(parentHash)
        .extraData(extraData)
        .buildHeader();
  }

  /**
   * The parent header a test uses, whose hash is what the child names.
   *
   * @param number the parent's height
   * @return the parent header
   */
  public static BlockHeader parentHeader(final long number) {
    return new BlockHeaderTestFixture()
        .number(number)
        .extraData(extraData(Bytes32.ZERO, Collections.emptyList()))
        .buildHeader();
  }
}
