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
package org.hyperledger.besu.consensus.qbft.jsonrpc.methods;

import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.api.jsonrpc.RpcMethod;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.JsonRpcRequestContext;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.exception.InvalidJsonRpcParameters;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.methods.AbstractBlockParameterMethod;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.parameters.BlockParameter;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.parameters.JsonRpcParameter.JsonRpcParameterException;
import org.hyperledger.besu.ethereum.api.jsonrpc.internal.response.RpcErrorType;
import org.hyperledger.besu.ethereum.api.query.BlockchainQueries;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;

import org.apache.tuweni.bytes.Bytes;

/**
 * AIP-21 (AERE, 2026-09-18), first half: the post-quantum finality of ONE block, verifiable per block,
 * without growing the header.
 *
 * <p>WHAT IT ANSWERS. Every block of chain 2800 is committed with a Falcon-512 seal on each Commit
 * message (enforced since H1, 2026-09-05), and every validator keeps the seals it heard for recent
 * blocks in {@link PqSealCache}. Those seals never reach the header (only every 128th block carries a
 * certificate, over its parent), so until now the immediate post-quantum finality of a block was true
 * and NOT observable. This method exposes it: for a block it returns the seals heard, re-verifies each
 * one right now against the anchored registry over the exact message the validators signed, and gives
 * the verdict "verified distinct signers &gt;= the chain's commit quorum".
 *
 * <p>WHAT IT DOES NOT CLAIM. Seals travel only on Commit messages, which validators send to
 * validators: a reader node hears none and answers {@code finality: "unavailable"} honestly. The
 * retention window is the cache's (system property {@code aere.pq.finality.window}, blocks; default
 * 256), so an older block answers "unavailable" too, and the permanent record for it is the anchor
 * certificate. Hybrid extras (SLH-DSA seals on anchor parents) are listed as heard but NOT verified
 * here ({@code verified: null}); their verification is the anchor certificate's job. Below the anchor
 * form (never on a live chain today) the signed message is the round-specific commit digest, which
 * cannot be rebuilt from the header, so the method says so instead of guessing.
 *
 * <p>NON-CONSENSUS. Nothing here changes what a block is; a node with or without this method imports
 * the same chain. That is why it needs no activation height.
 */
public class AereGetPqFinality extends AbstractBlockParameterMethod {

  /** Verifies one Falcon seal over the message signed for a block; injectable for tests. */
  @FunctionalInterface
  public interface SealVerifier {
    /**
     * Verify.
     *
     * @param blockNumber the height
     * @param validatorIndex the signer index in the anchored registry
     * @param message the message that was signed
     * @param signature the Falcon signature
     * @return true iff it verifies against the key bound at that height
     */
    boolean verify(long blockNumber, int validatorIndex, Bytes message, Bytes signature);
  }

  /** Rebuilds the message the seals of a block signed, when that is possible from the header. */
  @FunctionalInterface
  public interface MessageBuilder {
    /**
     * The signed message.
     *
     * @param blockNumber the height
     * @param onchainHash the round-independent on-chain hash
     * @return the message, or empty when the form at that height cannot be rebuilt from the header
     */
    Optional<Bytes> messageFor(long blockNumber, Hash onchainHash);
  }

  private final ValidatorProvider validatorProvider;
  private final PqSealCache cache;
  private final SealVerifier verifier;
  private final MessageBuilder messageBuilder;

  /**
   * Production wiring: the process-wide seal cache, the anchored Falcon registry at the block's
   * height, and the anchor-form commit message.
   *
   * @param blockchainQueries the blockchain queries
   * @param validatorProvider the read-only validator provider
   */
  public AereGetPqFinality(
      final BlockchainQueries blockchainQueries, final ValidatorProvider validatorProvider) {
    this(
        blockchainQueries,
        validatorProvider,
        PqSealCache.instance(),
        (n, i, m, s) -> PqSignerRegistry.falconSealSupport().verifyAtHistoric(n, i, m, s),
        (n, h) ->
            PqAnchorProducer.sealMessageIsAnchorForm(n)
                ? Optional.of(PqAnchorProducer.commitSealMessage(n, h.getBytes(), Hash.ZERO))
                : Optional.empty());
  }

  /**
   * Full wiring, for tests.
   *
   * @param blockchainQueries the blockchain queries
   * @param validatorProvider the validator provider
   * @param cache the seal cache to read
   * @param verifier the seal verifier
   * @param messageBuilder the signed-message builder
   */
  public AereGetPqFinality(
      final BlockchainQueries blockchainQueries,
      final ValidatorProvider validatorProvider,
      final PqSealCache cache,
      final SealVerifier verifier,
      final MessageBuilder messageBuilder) {
    super(blockchainQueries);
    this.validatorProvider = validatorProvider;
    this.cache = cache;
    this.verifier = verifier;
    this.messageBuilder = messageBuilder;
  }

  @Override
  public String getName() {
    return RpcMethod.AERE_GET_PQ_FINALITY.getMethodName();
  }

  @Override
  protected BlockParameter blockParameter(final JsonRpcRequestContext request) {
    try {
      return request.getOptionalParameter(0, BlockParameter.class).orElse(BlockParameter.LATEST);
    } catch (final JsonRpcParameterException e) {
      throw new InvalidJsonRpcParameters(
          "Invalid block parameter (index 0)", RpcErrorType.INVALID_BLOCK_PARAMS, e);
    }
  }

  @Override
  protected Object pendingResult(final JsonRpcRequestContext request) {
    return describe(getBlockchainQueries().headBlockHeader());
  }

  @Override
  protected Object resultByBlockNumber(final JsonRpcRequestContext request, final long blockNumber) {
    return getBlockchainQueries().getBlockHeaderByNumber(blockNumber).map(this::describe).orElse(null);
  }

  /**
   * The finality record of one block.
   *
   * @param header the block's header
   * @return the JSON-shaped record
   */
  public Map<String, Object> describe(final BlockHeader header) {
    final long number = header.getNumber();
    final Hash hash = header.getHash();
    final int validators = validatorProvider.getValidatorsForBlock(header).size();
    final int quorum = validators == 0 ? 0 : BftHelpers.calculateRequiredValidatorQuorum(validators);
    final Optional<Bytes> message = messageBuilder.messageFor(number, hash);
    final List<FalconSeal> heard = cache.sealsFor(number, hash);
    final List<SchemeSeal> extras = cache.extrasFor(number, hash);

    final List<Map<String, Object>> seals = new ArrayList<>();
    final TreeSet<Integer> verifiedSigners = new TreeSet<>();
    for (final FalconSeal seal : heard) {
      final boolean ok =
          message.isPresent()
              && verifier.verify(number, seal.getValidatorIndex(), message.get(), seal.getSignature());
      if (ok) {
        verifiedSigners.add(seal.getValidatorIndex());
      }
      final Map<String, Object> s = new LinkedHashMap<>();
      s.put("scheme", "falcon-512");
      s.put("index", seal.getValidatorIndex());
      s.put("verified", ok);
      s.put("signature", seal.getSignature().toHexString());
      seals.add(s);
    }
    final List<Map<String, Object>> hybrid = new ArrayList<>();
    for (final SchemeSeal seal : extras) {
      final Map<String, Object> s = new LinkedHashMap<>();
      s.put(
          "scheme",
          SealSchemes.byWireId(seal.getSchemeWireId()).map(x -> x.id()).orElse("wire-" + (seal.getSchemeWireId() & 0xff)));
      s.put("index", seal.getValidatorIndex());
      s.put("verified", null);
      s.put("signature", seal.getSignature().toHexString());
      hybrid.add(s);
    }

    final String finality;
    final String note;
    if (message.isEmpty()) {
      finality = "unverifiable-form";
      note =
          "below the anchor form the signed message is the round-specific commit digest, which this node cannot rebuild from the header; nothing is guessed";
    } else if (heard.isEmpty()) {
      finality = "unavailable";
      note =
          "no seal heard for this block: seals travel on Commit messages between validators, so a reader node hears none, and a validator keeps only the last "
              + cache.retentionBlocks()
              + " blocks; the permanent record for older blocks is the anchor certificate";
    } else if (verifiedSigners.size() >= quorum && quorum > 0) {
      finality = "post-quantum";
      note = "at least the commit quorum of distinct validators sealed this block hash with Falcon-512 and every counted seal verifies now against the anchored registry";
    } else if (!verifiedSigners.isEmpty()) {
      finality = "partial";
      note = "fewer verified distinct signers than the commit quorum: this node did not hear enough seals, or some it heard no longer verify";
    } else {
      finality = "none";
      note = "seals were heard but none verifies against the anchored registry at this height";
    }

    final Map<String, Object> out = new LinkedHashMap<>();
    out.put("blockNumber", number);
    out.put("blockHash", hash.getBytes().toHexString());
    out.put("validators", validators);
    out.put("quorum", quorum);
    out.put("sealForm", message.isPresent() ? "anchor" : "commit-digest");
    out.put("signedMessage", message.map(Bytes::toHexString).orElse(null));
    out.put("falconSealsHeard", heard.size());
    out.put("falconSealsVerified", verifiedSigners.size());
    out.put("verifiedIndexes", new ArrayList<>(verifiedSigners));
    out.put("falconSeals", seals);
    out.put("hybridSeals", hybrid);
    out.put("finality", finality);
    out.put("retentionBlocks", cache.retentionBlocks());
    out.put("note", note);
    return out;
  }
}
