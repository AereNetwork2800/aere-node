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
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0013-aere-pq-fleet-2m-upstream-fixes.patch.
 */
package org.hyperledger.besu.consensus.common.bft.payload;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.rlp.RLPOutput;

import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

class SignedDataTest {

  private final Payload payload = new TestPayload();

  // AERE D-620 2vfg (2026-11-21, D-668): on our base the null this fix refuses comes only from BouncyCastle with a signature it
  // recovers to nothing (NonRecoverableSignature.emptyOnBouncyCastle); upstream's r-not-on-the-curve signature THROWS on both of our
  // backends instead (measured below). So this test runs on BouncyCastle and puts the backend back after.
  @Test
  void createRejectsASignatureThatDoesNotRecoverToAnAddress() {
    final SignatureAlgorithm algorithm = SignatureAlgorithmFactory.getInstance();
    final boolean wasNative = algorithm.isNative();
    algorithm.disableNative();
    try {
      final SECPSignature signature = NonRecoverableSignature.emptyOnBouncyCastle();
      // the signature really does not recover for this payload's own hash
      assertThat(Util.signatureToAddress(signature, payload.hashForSignature())).isNull();

      assertThatThrownBy(() -> SignedData.create(payload, signature))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining("does not recover to an address");
    } finally {
      if (wasNative) {
        algorithm.maybeEnableNative();
      }
    }
  }

  /** AERE (D-668): on OUR base an r that is not on the curve is refused at decode on both backends, by the backend's exception. */
  @Test
  void onOurBaseAnRNotOnTheCurveIsRefusedAtDecodeOnBothBackends() {
    final SignatureAlgorithm algorithm = SignatureAlgorithmFactory.getInstance();
    final boolean wasNative = algorithm.isNative();
    final SECPSignature signature = NonRecoverableSignature.create();
    try {
      algorithm.disableNative();
      assertThatThrownBy(() -> SignedData.create(payload, signature))
          .as("BouncyCastle")
          .isInstanceOf(IllegalArgumentException.class);
      assumeTrue(algorithm.maybeEnableNative(), "the native backend is not available");
      assertThatThrownBy(() -> SignedData.create(payload, signature))
          .as("native")
          .isInstanceOf(IllegalArgumentException.class);
    } finally {
      if (wasNative) {
        algorithm.maybeEnableNative();
      } else {
        algorithm.disableNative();
      }
    }
  }

  @Test
  void createRecoversTheAuthorOfAValidSignature() {
    final NodeKey nodeKey = NodeKeyUtils.generate();
    final SignedData<Payload> signedData =
        SignedData.create(
            payload, nodeKey.sign(Bytes32.wrap(payload.hashForSignature().getBytes())));

    assertThat(signedData.getAuthor()).isEqualTo(Util.publicKeyToAddress(nodeKey.getPublicKey()));
  }

  private static class TestPayload implements Payload {
    private final ConsensusRoundIdentifier roundIdentifier = new ConsensusRoundIdentifier(1, 0);

    @Override
    public void writeTo(final RLPOutput rlpOutput) {
      rlpOutput.startList();
      rlpOutput.writeLongScalar(roundIdentifier.getSequenceNumber());
      rlpOutput.writeIntScalar(roundIdentifier.getRoundNumber());
      rlpOutput.endList();
    }

    @Override
    public int getMessageType() {
      return 0;
    }

    @Override
    public Hash hashForSignature() {
      return Hash.hash(encoded());
    }

    @Override
    public ConsensusRoundIdentifier getRoundIdentifier() {
      return roundIdentifier;
    }
  }
}
