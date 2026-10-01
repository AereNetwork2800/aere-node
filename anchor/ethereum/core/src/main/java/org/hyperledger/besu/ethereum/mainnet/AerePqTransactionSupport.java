/*
 * Copyright contributors to the AERE Network.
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
package org.hyperledger.besu.ethereum.mainnet;

import org.hyperledger.besu.datatypes.AerePqAlgorithm;
import org.hyperledger.besu.datatypes.AerePqAuthorization;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.transaction.TransactionInvalidReason;

import java.util.Optional;

import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AIP-20 support on the validation path: the activation height and the ML-DSA verification of a
 * type-0x50 transaction.
 *
 * <p>Activation follows every other Aere rule: a per-node system property, {@code
 * aere.pqtx.forkBlock}, set uniformly on every node that validates or reads blocks. Absent means
 * NEVER: a binary that has this code and no property behaves exactly like one that does not have
 * it, which is what makes staging the binary ahead of the height safe.
 *
 * <p>Verification is FIPS 204 ML-DSA in the pure interface with the empty context string, over the
 * 32-byte signing hash of AIP-20. Bouncy Castle's {@link MLDSASigner} implements exactly that
 * interface when initialised without a context parameter.
 */
public final class AerePqTransactionSupport {

  private static final Logger LOG = LoggerFactory.getLogger(AerePqTransactionSupport.class);

  /** The system property that names the activation height; absent means never. */
  public static final String FORK_BLOCK_PROPERTY = "aere.pqtx.forkBlock";

  private static final long NEVER = Long.MAX_VALUE;
  private static final long FORK_BLOCK = readForkBlock();

  private AerePqTransactionSupport() {
    // static
  }

  private static long readForkBlock() {
    final String raw = System.getProperty(FORK_BLOCK_PROPERTY);
    if (raw == null || raw.isBlank()) {
      LOG.info("AERE PQ-TX: {} absent, type 0x50 transactions are never accepted", FORK_BLOCK_PROPERTY);
      return NEVER;
    }
    try {
      final long value = Long.parseLong(raw.trim());
      if (value < 0) {
        throw new IllegalArgumentException("negative");
      }
      LOG.info("AERE PQ-TX: type 0x50 transactions accepted from block {}", value);
      return value;
    } catch (final IllegalArgumentException e) {
      throw new IllegalStateException(
          "AERE PQ-TX: "
              + FORK_BLOCK_PROPERTY
              + " must be a non-negative block number, got '"
              + raw
              + "'. Refusing to start with an unreadable consensus parameter.",
          e);
    }
  }

  /**
   * The configured activation height.
   *
   * @return the height, or {@link Long#MAX_VALUE} when the type is never active
   */
  public static long forkBlock() {
    return FORK_BLOCK;
  }

  /**
   * Whether type-0x50 transactions are valid in a block at this height.
   *
   * @param blockNumber the block number being validated or built
   * @return true at or above the activation height
   */
  public static boolean isActiveAt(final long blockNumber) {
    return blockNumber >= FORK_BLOCK;
  }

  /**
   * The message for a type-0x50 transaction seen below the activation height.
   *
   * @param blockNumber the block number
   * @return a human-readable reason
   */
  public static String inactiveMessage(final long blockNumber) {
    return FORK_BLOCK == NEVER
        ? "AIP-20 type 0x50 transactions are not enabled on this node ("
            + FORK_BLOCK_PROPERTY
            + " absent)"
        : "AIP-20 type 0x50 transactions are valid from block "
            + FORK_BLOCK
            + ", this is block "
            + blockNumber;
  }

  /**
   * Validates the post-quantum authorization of a type-0x50 transaction: presence, exact lengths,
   * chain id presence, and the ML-DSA signature over the AIP-20 signing hash. On success the sender
   * is derivable from the public key (no recovery is involved).
   *
   * @param transaction the transaction, type 0x50
   * @return valid, or INVALID_SIGNATURE / INVALID_TRANSACTION_FORMAT with the reason
   */
  public static ValidationResult<TransactionInvalidReason> validateAuthorization(
      final Transaction transaction) {
    final Optional<AerePqAuthorization> maybeAuth = transaction.getPqAuthorization();
    if (maybeAuth.isEmpty()) {
      return ValidationResult.invalid(
          TransactionInvalidReason.INVALID_TRANSACTION_FORMAT,
          "type 0x50 transaction carries no post-quantum authorization");
    }
    final AerePqAuthorization auth = maybeAuth.get();
    if (!auth.lengthsValid()) {
      return ValidationResult.invalid(
          TransactionInvalidReason.INVALID_SIGNATURE,
          "post-quantum key or signature length does not match " + auth.algorithm());
    }
    if (transaction.getChainId().isEmpty()) {
      return ValidationResult.invalid(
          TransactionInvalidReason.INVALID_TRANSACTION_FORMAT,
          "type 0x50 transaction must carry a chain id");
    }
    final Bytes32 signingHash;
    try {
      signingHash = Bytes32.wrap(transaction.getPqSigningHash());
    } catch (final RuntimeException e) {
      return ValidationResult.invalid(
          TransactionInvalidReason.INVALID_TRANSACTION_FORMAT,
          "type 0x50 signing pre-image could not be computed: " + e.getMessage());
    }
    final boolean ok;
    try {
      ok = verify(auth.algorithm(), auth.publicKey().toArrayUnsafe(), signingHash.toArrayUnsafe(), auth.signature().toArrayUnsafe());
    } catch (final RuntimeException e) {
      // A malformed key that the length check let through: the verifier throws, the tx is invalid.
      return ValidationResult.invalid(
          TransactionInvalidReason.INVALID_SIGNATURE,
          "post-quantum verification failed to run: " + e.getClass().getSimpleName());
    }
    if (!ok) {
      return ValidationResult.invalid(
          TransactionInvalidReason.INVALID_SIGNATURE,
          "post-quantum signature does not verify over the AIP-20 signing hash");
    }
    return ValidationResult.valid();
  }

  /**
   * FIPS 204 ML-DSA verification, pure interface, empty context.
   *
   * @param algorithm the parameter set
   * @param publicKey the raw public key
   * @param message the message (here the 32-byte signing hash)
   * @param signature the raw signature
   * @return true when the signature verifies
   */
  public static boolean verify(
      final AerePqAlgorithm algorithm,
      final byte[] publicKey,
      final byte[] message,
      final byte[] signature) {
    final MLDSAParameters parameters =
        switch (algorithm) {
          case ML_DSA_44 -> MLDSAParameters.ml_dsa_44;
          case ML_DSA_65 -> MLDSAParameters.ml_dsa_65;
          case ML_DSA_87 -> MLDSAParameters.ml_dsa_87;
        };
    final MLDSAPublicKeyParameters pub = new MLDSAPublicKeyParameters(parameters, publicKey);
    final MLDSASigner verifier = new MLDSASigner();
    verifier.init(false, pub);
    verifier.update(message, 0, message.length);
    return verifier.verifySignature(signature);
  }
}
