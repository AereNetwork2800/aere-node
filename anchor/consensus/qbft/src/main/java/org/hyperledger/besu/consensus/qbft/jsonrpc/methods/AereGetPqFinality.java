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

  /**
   * 1(b) (2026-10-01): rebuilds the message the seals of a block signed IN A ROUND, from H_r - 1 (M_r).
   */
  @FunctionalInterface
  public interface RoundMessageBuilder {
    /**
     * The signed message of round r.
     *
     * @param blockNumber the height
     * @param onchainHash the round-independent on-chain hash
     * @param round the round
     * @return the message, or empty when none exists for that round
     */
    Optional<Bytes> messageFor(long blockNumber, Hash onchainHash, int round);
  }

  /**
   * 1(b), review of step 4 (2026-10-01): the member the registry binds an index to at a height (the HISTORY door), so
   * that from H_r - 1 a round counts distinct eligible members, not indices.
   */
  @FunctionalInterface
  public interface MemberResolver {
    /**
     * The member bound to this index.
     *
     * @param blockNumber the height
     * @param validatorIndex the registry index
     * @return the member, or null when the index is bound to nobody
     */
    org.hyperledger.besu.datatypes.Address memberAt(long blockNumber, int validatorIndex);
  }

  private final ValidatorProvider validatorProvider;
  private final PqSealCache cache;
  private final SealVerifier verifier;
  private final MessageBuilder messageBuilder;
  private final RoundMessageBuilder roundMessageBuilder;
  private final MemberResolver memberResolver;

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
        // 1(b) (2026-10-01): through the one place. Below H_r COMMIT-1 exactly as before (ROUND_FREE: the round is
        // ignored), empty below the anchor form, as before; from H_r - 1 this record is not used (the per-round
        // record below is, with M_r of each round from the same place)
        (n, h) ->
            PqAnchorProducer.commitSealFormAt(PqAnchorProducer.config(), n)
                    == PqAnchorProducer.CommitSealForm.ROUND_FREE
                ? PqAnchorProducer.anchorSealMessage(PqAnchorProducer.config(), n, h.getBytes(), 0)
                    .<Bytes>map(m -> m)
                : Optional.empty(),
        (n, h, r) ->
            PqAnchorProducer.anchorSealMessage(PqAnchorProducer.config(), n, h.getBytes(), r)
                .<Bytes>map(m -> m));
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
    this(blockchainQueries, validatorProvider, cache, verifier, messageBuilder, (n, h, r) -> messageBuilder.messageFor(n, h));
  }

  /**
   * Full wiring with the per-round message (1(b)), for tests.
   *
   * @param blockchainQueries the blockchain queries
   * @param validatorProvider the validator provider
   * @param cache the seal cache to read
   * @param verifier the seal verifier
   * @param messageBuilder the signed-message builder below H_r
   * @param roundMessageBuilder the signed-message builder of a round, from H_r - 1
   */
  public AereGetPqFinality(
      final BlockchainQueries blockchainQueries,
      final ValidatorProvider validatorProvider,
      final PqSealCache cache,
      final SealVerifier verifier,
      final MessageBuilder messageBuilder,
      final RoundMessageBuilder roundMessageBuilder) {
    this(
        blockchainQueries,
        validatorProvider,
        cache,
        verifier,
        messageBuilder,
        roundMessageBuilder,
        (n, i) -> PqSignerRegistry.falconSealSupport().addressForIndexAtHistoric(n, i));
  }

  /**
   * Full wiring with the per-round message and the member door (1(b)), for tests.
   *
   * @param blockchainQueries the blockchain queries
   * @param validatorProvider the validator provider
   * @param cache the seal cache to read
   * @param verifier the seal verifier
   * @param messageBuilder the signed-message builder below H_r
   * @param roundMessageBuilder the signed-message builder of a round, from H_r - 1
   * @param memberResolver the member an index is bound to, from H_r - 1
   */
  public AereGetPqFinality(
      final BlockchainQueries blockchainQueries,
      final ValidatorProvider validatorProvider,
      final PqSealCache cache,
      final SealVerifier verifier,
      final MessageBuilder messageBuilder,
      final RoundMessageBuilder roundMessageBuilder,
      final MemberResolver memberResolver) {
    super(blockchainQueries);
    this.validatorProvider = validatorProvider;
    this.cache = cache;
    this.verifier = verifier;
    this.messageBuilder = messageBuilder;
    this.roundMessageBuilder = roundMessageBuilder;
    this.memberResolver = memberResolver;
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
    final java.util.Collection<org.hyperledger.besu.datatypes.Address> set =
        validatorProvider.getValidatorsForBlock(header);
    final int validators = set.size();
    final int quorum = validators == 0 ? 0 : BftHelpers.calculateRequiredValidatorQuorum(validators);
    if (PqAnchorProducer.commitSealFormAt(PqAnchorProducer.config(), number)
        == PqAnchorProducer.CommitSealForm.ROUND_BOUND) {
      // review of step 4: the Commits of rounds r > 0 heard without the proposal wait under their digest; they are
      // moved under their round before the record is read (the node's own import never runs in that case)
      PqAnchorProducer.resolvePendingFor(header);
      return describeRounds(number, hash, validators, quorum, set);
    }
    final Optional<Bytes> message = messageBuilder.messageFor(number, hash);
    final List<FalconSeal> heard = cache.sealsFor(number, hash, PqSealCache.ANY_ROUND);
    final List<SchemeSeal> extras = cache.extrasFor(number, hash, PqSealCache.ANY_ROUND);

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

  /**
   * AERE 1(b), section 3.1 H: the record of a block whose commit seals are ROUND-BOUND (from H_r - 1). Each round
   * is verified over its own M_r and counted on its own; the block is "post-quantum" iff ONE round reaches the
   * quorum of verified distinct signers ({@code decidedRound}, the smallest such round). A sum over rounds never
   * counts: seals of different rounds are different statements. The fields of the record below H_r stay, and speak
   * about {@code decidedRound} or, when there is none, about the round with the most verified signers (the smaller
   * round on a tie), named in {@code recordRound}.
   */
  private Map<String, Object> describeRounds(
      final long number,
      final Hash hash,
      final int validators,
      final int quorum,
      final java.util.Collection<org.hyperledger.besu.datatypes.Address> set) {
    final java.util.NavigableMap<Integer, PqSealCache.RoundSeals> held = cache.roundsFor(number, hash);
    final List<Map<String, Object>> rounds = new ArrayList<>();
    final List<Map<String, Object>> seals = new ArrayList<>();
    final List<Map<String, Object>> hybrid = new ArrayList<>();
    Integer decidedRound = null;
    Integer recordRound = null;
    int recordVerified = -1;
    final Map<Integer, Optional<Bytes>> messages = new LinkedHashMap<>();
    final Map<Integer, TreeSet<Integer>> verifiedByRound = new LinkedHashMap<>();
    int heardTotal = 0;
    for (final Map.Entry<Integer, PqSealCache.RoundSeals> e : held.entrySet()) {
      final int r = e.getKey();
      final Optional<Bytes> message = roundMessageBuilder.messageFor(number, hash, r);
      messages.put(r, message);
      final TreeSet<Integer> verified = new TreeSet<>();
      // review of step 4 (2026-10-01): from H_r - 1 a seal counts only for a DISTINCT ELIGIBLE MEMBER of the set that
      // decides the block (section 0 point 4), as R2 and decidedBy count; an index bound to nobody, to a non-member,
      // or a second index of a member counted already, verifies nothing here
      final java.util.Set<org.hyperledger.besu.datatypes.Address> members = new java.util.HashSet<>();
      for (final FalconSeal seal : e.getValue().falcon()) {
        org.hyperledger.besu.datatypes.Address who;
        try {
          who = memberResolver.memberAt(number, seal.getValidatorIndex());
        } catch (final RuntimeException ex) {
          who = null;
        }
        final boolean ok =
            message.isPresent()
                && who != null
                && set.contains(who)
                && !members.contains(who)
                && verifier.verify(number, seal.getValidatorIndex(), message.get(), seal.getSignature());
        if (ok) {
          members.add(who);
          verified.add(seal.getValidatorIndex());
        }
        final Map<String, Object> s = new LinkedHashMap<>();
        s.put("scheme", "falcon-512");
        s.put("round", r);
        s.put("index", seal.getValidatorIndex());
        s.put("verified", ok);
        s.put("signature", seal.getSignature().toHexString());
        seals.add(s);
      }
      for (final SchemeSeal seal : e.getValue().extras()) {
        final Map<String, Object> s = new LinkedHashMap<>();
        s.put(
            "scheme",
            SealSchemes.byWireId(seal.getSchemeWireId()).map(x -> x.id()).orElse("wire-" + (seal.getSchemeWireId() & 0xff)));
        s.put("round", r);
        s.put("index", seal.getValidatorIndex());
        s.put("verified", null);
        s.put("signature", seal.getSignature().toHexString());
        hybrid.add(s);
      }
      heardTotal += e.getValue().falcon().size();
      verifiedByRound.put(r, verified);
      final Map<String, Object> ro = new LinkedHashMap<>();
      ro.put("round", r);
      ro.put("signedMessage", message.map(Bytes::toHexString).orElse(null));
      ro.put("falconSealsHeard", e.getValue().falcon().size());
      ro.put("falconSealsVerified", verified.size());
      ro.put("verifiedIndexes", new ArrayList<>(verified));
      rounds.add(ro);
      if (decidedRound == null && quorum > 0 && verified.size() >= quorum) {
        decidedRound = r;
      }
      if (verified.size() > recordVerified) {
        recordVerified = verified.size();
        recordRound = r;
      }
    }
    if (decidedRound != null) {
      recordRound = decidedRound;
    }
    final TreeSet<Integer> recordSigners =
        recordRound == null ? new TreeSet<>() : verifiedByRound.get(recordRound);
    final String finality;
    final String note;
    if (heardTotal == 0) {
      finality = "unavailable";
      note =
          "no seal heard for this block: seals travel on Commit messages between validators, so a reader node hears none, and a validator keeps only the last "
              + cache.retentionBlocks()
              + " blocks; the permanent record for older blocks is the anchor certificate";
    } else if (decidedRound != null) {
      finality = "post-quantum";
      note =
          "in ONE round at least the commit quorum of distinct validators sealed this block with Falcon-512 over the message of that round, and every counted seal verifies now; seals of different rounds are never added up";
    } else if (verifiedByRound.values().stream().anyMatch(v -> !v.isEmpty())) {
      finality = "partial";
      note =
          "no single round reaches the commit quorum of verified distinct signers (seals of different rounds are never added up): this node did not hear enough seals of one round, or some no longer verify";
    } else {
      finality = "none";
      note = "seals were heard but none verifies, over the message of its round, against the anchored registry at this height";
    }
    final Map<String, Object> out = new LinkedHashMap<>();
    out.put("blockNumber", number);
    out.put("blockHash", hash.getBytes().toHexString());
    out.put("validators", validators);
    out.put("quorum", quorum);
    out.put("sealForm", "anchor-round");
    out.put("commitRoundBlock", PqAnchorProducer.config().commitRoundBlock());
    out.put("decidedRound", decidedRound);
    out.put("recordRound", recordRound);
    out.put(
        "signedMessage",
        recordRound == null ? null : messages.get(recordRound).map(Bytes::toHexString).orElse(null));
    out.put("falconSealsHeard", heardTotal);
    out.put("falconSealsVerified", recordSigners.size());
    out.put("verifiedIndexes", new ArrayList<>(recordSigners));
    out.put("rounds", rounds);
    out.put("falconSeals", seals);
    out.put("hybridSeals", hybrid);
    out.put("finality", finality);
    out.put("retentionBlocks", cache.retentionBlocks());
    out.put("note", note);
    return out;
  }
}
