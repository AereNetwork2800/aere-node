/* AERE D-412 / the decided head, step 1: the shared fixture of the single-predicate tests and of the collector tests.
 *
 * Two actors, two contents, two positions (the house rule): real QBFT nodes (real ECDSA keys, messages signed with upstream's
 * MessageFactory), REAL Falcon-512 keys through the scheme layer, a test registry that binds index i to node i and COUNTS the
 * verifications, and a block model in which the hash depends on the round exactly as in QBFT: the message digest keeps the round,
 * the on-chain hash (round 0) does not. Nothing is mocked on the cryptographic path.
 *
 * 2026-09-30 (the review of step 1):
 *  - commit() no longer goes through AereVoteCounts.Target (the function measured): it follows, line by line, the EMITTER's path in
 *    QbftRound (commitHashFor -> createCommitBlock, pqOnchainHashOf, pqSealMessageFor -> PqAnchorProducer.commitSealMessage,
 *    createCommit(round, block.getHash(), ...)), on the round's PROPOSED block; with the anchor armed
 *    (PqAnchorProducer.useConfigForTesting) the PQ seal signs the anchor form. The link with real blocks and messages is measured by
 *    AereD412RealHeadersTest (consensus/qbft) and AereD412RealRoundTest (integration);
 *  - installFinality(): the REAL regime from H_fin (AerePqIdentity + AerePqFinality installed, as in AereFinalityMessageTest), in
 *    which the author of a Commit is the id of the index in its seal when that is the signer of the commit seal, so the envelope no
 *    longer decides the author;
 *  - the registry can be set PENDING (nothing bound, like a late anchor not yet activated, D-358) and has a generation that changes
 *    on every pass;
 *  - the block can declare a size (sizeOf), and the interface counts the round replacements.
 * 2026-09-30, second review: hybridArmed() (Falcon + SLH-DSA required at every height, as at an anchor parent) and
 * commit(..., extras), so that one key can ask the predicate for the most expensive refusal: the Falcon seal verified, then the
 * message refused for SLH-DSA. */
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.mockito.Mockito.mock;

import org.hyperledger.besu.consensus.common.bft.AerePqFinality;
import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.AereWireSeal;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.HybridSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.PqSchemeSchedule;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.payload.CommitPayload;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/** Shared fixture for the D-412 step-1 proofs. */
public final class AereD412Fixture {

  /** The chain id of the post-quantum messages in the finality regime. */
  public static final long CHAIN = 28001L;

  /** H_id = H_k = the bind height of the one v3 epoch of the finality regime. */
  public static final long H_ID = 10L;

  /** H_fin of the finality regime. */
  public static final long H_FIN = 20L;

  /** A block model whose hash depends on the round, like a QBFT committed-seal hash. */
  public static final class TBlock implements QbftBlock {
    private final long number;
    private final Hash parent;
    private final Bytes content;
    private final long declaredBytes;
    // the round is not kept as a field: it only enters the hash, as in a QBFT committed-seal hash
    private final Hash hash;

    /**
     * @param number the height
     * @param parent the on-chain hash of the parent
     * @param content what distinguishes siblings
     * @param round the round written in the block
     */
    public TBlock(final long number, final Hash parent, final Bytes content, final int round) {
      this(number, parent, content, round, 0L);
    }

    /**
     * @param number the height
     * @param parent the on-chain hash of the parent
     * @param content what distinguishes siblings
     * @param round the round written in the block
     * @param declaredBytes the size the block declares (charged by sizeOf, not allocated)
     */
    public TBlock(
        final long number,
        final Hash parent,
        final Bytes content,
        final int round,
        final long declaredBytes) {
      this.number = number;
      this.parent = parent;
      this.content = content;
      this.declaredBytes = declaredBytes;
      this.hash =
          Hash.hash(
              Bytes.concatenate(
                  Bytes.ofUnsignedLong(number),
                  parent.getBytes(),
                  content,
                  Bytes.ofUnsignedLong(declaredBytes),
                  Bytes.ofUnsignedInt(round)));
    }

    /**
     * The same block at another round.
     *
     * @param r the round
     * @return the block at round r
     */
    public TBlock atRound(final int r) {
      return new TBlock(number, parent, content, r, declaredBytes);
    }

    /**
     * The on-chain hash, round 0.
     *
     * @return the hash
     */
    public Hash onchain() {
      return atRound(0).getHash();
    }

    /**
     * The height.
     *
     * @return the number
     */
    public long number() {
      return number;
    }

    @Override
    public QbftBlockHeader getHeader() {
      final TBlock self = this;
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

        // QbftBlockHeader.getParentHash() is D-437's (lab and delivery tree); the FLEET tree, from which the
        // AIP-22 stage 4 binary is built, does not declare it. Without @Override the fixture compiles on both
        // (t4-livrare.sh, 2026-10-01: with it, the fleet tree refused to compile the fixture).
        @SuppressWarnings("MissingOverride")
        public Hash getParentHash() {
          return self.parent;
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

  /** Replaces the round, as the QBFT block interface does, and counts the replacements. */
  public static final class TInterface implements QbftBlockInterface {
    private final AtomicLong replacements = new AtomicLong();

    @Override
    public QbftBlock replaceRoundForCommitBlock(final QbftBlock proposalBlock, final int roundNumber) {
      replacements.incrementAndGet();
      return ((TBlock) proposalBlock).atRound(roundNumber);
    }

    @Override
    public QbftBlock replaceRoundAndProposerForProposalBlock(
        final QbftBlock proposalBlock, final int roundNumber, final Address proposer) {
      return replaceRoundForCommitBlock(proposalBlock, roundNumber);
    }

    /**
     * How many round replacements were made (the recoding work of the collector).
     *
     * @return the count
     */
    public long replacements() {
      return replacements.get();
    }
  }

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private final Map<Integer, Address> bindings = new HashMap<>();
  private final Map<Integer, byte[]> falconPublic = new HashMap<>();
  private final Map<Integer, SealScheme.PrivateHandle> falconPrivate = new HashMap<>();
  private final AtomicLong pqVerifyCalls = new AtomicLong();
  private final AtomicLong generation = new AtomicLong();
  private volatile boolean pending;
  private volatile boolean v3;
  private final List<Address> ids = new ArrayList<>();

  /** The nodes; node i owns Falcon index i. */
  public final QbftNodeList nodes;

  /** The block interface. */
  public final TInterface blockInterface = new TInterface();

  /**
   * Registry: index i bound to node i (to id i in the finality regime), verification by the REAL
   * Falcon scheme, counted. While PENDING nothing is bound and nothing verifies, as a late-anchor
   * registry before activation.
   */
  public final PqSignerRegistry registry =
      new PqSignerRegistry() {
        @Override
        public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
          return addressForIndexAtOwnHead(blockNumber, validatorIndex);
        }

        @Override
        public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
          if (pending) {
            return null;
          }
          if (v3) {
            return AerePqIdentity.v3IdAt(blockNumber, validatorIndex).orElse(null);
          }
          return bindings.get(validatorIndex);
        }

        @Override
        public boolean verifyAtHistoric(
            final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
          return verifyAtOwnHead(blockNumber, validatorIndex, message, signature);
        }

        @Override
        public boolean verifyAtOwnHead(
            final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
          pqVerifyCalls.incrementAndGet();
          if (pending) {
            return false;
          }
          final byte[] pk = falconPublic.get(validatorIndex);
          return pk != null
              && SealSchemes.FALCON_512.verifyRaw(pk, message.toArray(), signature.toArray());
        }
      };

  /**
   * @param count how many nodes (and Falcon keys)
   * @param falconKeys whether to generate Falcon keys (the flood proof does not need them)
   */
  public AereD412Fixture(final int count, final boolean falconKeys) {
    nodes = QbftNodeList.createNodes(count, mock(QbftBlockCodec.class));
    for (int i = 0; i < count; i++) {
      bindings.put(i, nodes.getNode(i).getAddress());
      if (falconKeys) {
        final SealScheme.GeneratedPair pair = SealSchemes.FALCON_512.generate(random);
        falconPublic.put(i, pair.publicRegistryForm());
        falconPrivate.put(i, pair.privateKey());
      }
    }
  }

  /**
   * How many Falcon verifications the registry performed.
   *
   * @return the count
   */
  public long pqVerifyCalls() {
    return pqVerifyCalls.get();
  }

  /**
   * The verifier generation: changes every time the registry changes state.
   *
   * @return the generation
   */
  public long generation() {
    return generation.get();
  }

  /**
   * Put the registry PENDING (nothing bound, nothing verifies) or active; either way the generation
   * moves.
   *
   * @param isPending the new state
   */
  public void setRegistryPending(final boolean isPending) {
    pending = isPending;
    generation.incrementAndGet();
  }

  /**
   * The bytes a block is charged: 100 for the header plus what a TBlock declares.
   *
   * @param block the block
   * @return the bytes
   */
  public long sizeOf(final QbftBlock block) {
    return 100L + (block instanceof TBlock t ? t.declaredBytes : 0L);
  }

  /**
   * The author of node i: its address, or its post-quantum id in the finality regime.
   *
   * @param i the node
   * @return the author
   */
  public Address address(final int i) {
    return v3 ? ids.get(i) : nodes.getNode(i).getAddress();
  }

  /**
   * The authors of the given nodes.
   *
   * @param idx the nodes
   * @return the authors, in that order
   */
  public List<Address> addresses(final int... idx) {
    final List<Address> out = new ArrayList<>();
    for (final int i : idx) {
      out.add(address(i));
    }
    return out;
  }

  /**
   * An armed enforcement over the counted registry.
   *
   * @return the enforcement, armed from height 0
   */
  public PqCommitEnforcement armed() {
    return new PqCommitEnforcement(0L, registry);
  }

  /**
   * An armed HYBRID enforcement (2026-09-30, second review of step 1): Falcon through the counted
   * registry, plus SLH-DSA demanded at every height (as at an anchor parent, D-329), with a hybrid
   * registry binding index i to node i. A commit with a valid Falcon seal and no valid SLH-DSA seal is
   * refused BY THE MESSAGE after its Falcon seal was verified: the most expensive refusal a key can
   * make the predicate pay for.
   *
   * @return the enforcement, armed from height 0
   */
  public PqCommitEnforcement hybridArmed() {
    final Properties p = new Properties();
    p.setProperty("formatVersion", HybridSignerRegistry.FORMAT_VERSION);
    p.setProperty("chainId", Long.toString(CHAIN));
    p.setProperty("count", Integer.toString(falconPublic.size()));
    for (final Map.Entry<Integer, byte[]> e : falconPublic.entrySet()) {
      p.setProperty(e.getKey() + ".addr", nodes.getNode(e.getKey()).getAddress().toHexString());
      p.setProperty(
          e.getKey() + ".key." + SealSchemes.FALCON_512.id(), Bytes.wrap(e.getValue()).toHexString());
    }
    return new PqCommitEnforcement(
        0L,
        registry,
        PqSchemeSchedule.parse(
            "0:" + SealSchemes.FALCON_512.id() + "+" + SealSchemes.SLH_DSA_128S.id()),
        HybridSignerRegistry.fromProperties(p, "aere-d412-fixture"),
        h -> true);
  }

  /**
   * Installs the finality regime (AIP-22 stage 4) for these nodes, as AereFinalityMessageTest does: one
   * v3 epoch bound at H_ID with each node's Falcon key and ECDSA claim, identity from H_ID (keys from
   * H_ID), H_FIN with the production-shaped verifier. From then on authors are ids.
   */
  public void installFinality() {
    final SealScheme falcon = SealSchemes.FALCON_512;
    final int n = falconPrivate.size();
    if (n == 0) {
      throw new IllegalStateException("the finality regime needs the Falcon keys");
    }
    final List<PqRegistryV3.Row> rows = new ArrayList<>();
    for (int i = 0; i < n; i++) {
      final NodeKey nk = nodes.getNode(i).getNodeKey();
      final byte[] std = new byte[897];
      std[0] = 0x09;
      System.arraycopy(falconPublic.get(i), 0, std, 1, 896);
      final byte[] id = PqRegistryV3.idOf(std);
      final Bytes32 popMsg = PqRegistryV3.popMessage(CHAIN, H_ID, n, i, id, falcon.wireId(), std);
      final byte[] pop = falcon.sign(falconPrivate.get(i), popMsg.toArrayUnsafe()).orElseThrow();
      final TreeMap<Integer, PqRegistryV3.Key> keys = new TreeMap<>();
      keys.put(falcon.wireId() & 0xff, new PqRegistryV3.Key(falcon, std, pop));
      final PqRegistryV3.Row bare = new PqRegistryV3.Row(i, id, keys, null, Map.of(), null, null);
      final Bytes32 rh = PqRegistryV3.rowHash(CHAIN, H_ID, n, bare);
      final SECPSignature claim = nk.sign(PqRegistryV3.claimDigest(CHAIN, rh));
      rows.add(
          new PqRegistryV3.Row(
              i,
              id,
              keys,
              null,
              Map.of(),
              nodes.getNode(i).getAddress().getBytes().toArrayUnsafe(),
              claim.encodedBytes().toArrayUnsafe()));
      ids.add(Address.wrap(Bytes.wrap(id)));
    }
    final List<Bytes32> hashes = new ArrayList<>();
    for (final PqRegistryV3.Row r : rows) {
      hashes.add(PqRegistryV3.rowHash(CHAIN, H_ID, n, r));
    }
    final Bytes32 root = PqRegistryV3.merkleRoot(hashes);
    final PqRegistryV3.Registry reg =
        new PqRegistryV3.Registry(
            CHAIN, H_ID, n, rows, hashes, root, PqRegistryV3.registryHash(CHAIN, H_ID, n, root));
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(H_ID, reg);
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs, H_ID));
    AerePqFinality.install(
        H_FIN,
        CHAIN,
        (h, i, m, s) ->
            AerePqIdentity.v3KeyAt(h, i, "falcon-512")
                .map(k -> falcon.verifyRaw(k, m.toArrayUnsafe(), s.toArrayUnsafe()))
                .orElse(false));
    v3 = true;
  }

  /** Disarms the finality regime (and the anchor form). */
  public static void uninstallAll() {
    AerePqFinality.uninstall();
    AerePqIdentity.uninstall();
    PqAnchorProducer.useConfigForTesting(null);
  }

  /**
   * A commit of node {@code author} for {@code block} at round {@code round}, built on the EMITTER's
   * path (QbftRound), not on AereVoteCounts.Target: the proposal of the round is the block at round r;
   * the ECDSA commit seal signs commitHashFor(proposal) = replaceRoundForCommitBlock(proposal, r);
   * the post-quantum message is PqAnchorProducer.commitSealMessage(number, round-0 hash of the
   * proposal, commitHash), as pqSealMessageFor; the payload carries proposal.getHash(). The Falcon
   * seal CLAIMS index {@code claimedIndex} and is signed by the key of {@code signerIndex} (no seal
   * when claimedIndex < 0).
   *
   * @param author the ECDSA author
   * @param block the block voted, any round form
   * @param round the round
   * @param claimedIndex the index written in the seal, or -1 for no seal
   * @param signerIndex whose Falcon key signs
   * @return the commit
   */
  public Commit commit(
      final int author, final TBlock block, final int round, final int claimedIndex, final int signerIndex) {
    return commit(author, block, round, claimedIndex, signerIndex, List.of());
  }

  /**
   * As {@link #commit(int, TBlock, int, int, int)}, carrying extra scheme seals beside the Falcon one
   * (the whole payload, extras included, signed by the author's ECDSA key, as MessageFactory does).
   *
   * @param author the ECDSA author
   * @param block the block voted, any round form
   * @param round the round
   * @param claimedIndex the index written in the seal, or -1 for no seal
   * @param signerIndex whose Falcon key signs
   * @param extras the extra scheme seals
   * @return the commit
   */
  public Commit commit(
      final int author,
      final TBlock block,
      final int round,
      final int claimedIndex,
      final int signerIndex,
      final List<SchemeSeal> extras) {
    final TBlock proposal = block.atRound(round);
    final Hash commitHash = blockInterface.replaceRoundForCommitBlock(proposal, round).getHash();
    final SECPSignature ecdsa =
        nodes.getNode(author).getNodeKey().sign(Bytes32.wrap(commitHash.getBytes()));
    final Bytes32 pqMessage =
        PqAnchorProducer.commitSealMessage(
            proposal.number(),
            () -> blockInterface.replaceRoundForCommitBlock(proposal, 0).getHash().getBytes(),
            commitHash,
            round).orElseThrow();
    Optional<FalconSeal> seal = Optional.empty();
    if (claimedIndex >= 0) {
      seal = Optional.of(falconSeal(claimedIndex, signerIndex, pqMessage));
    }
    return nodes
        .getMessageFactory(author)
        .createCommit(
            new ConsensusRoundIdentifier(proposal.number(), round), proposal.getHash(), ecdsa, seal, extras);
  }

  /**
   * A Falcon seal claiming {@code claimedIndex}, signed by the key of {@code signerIndex} over
   * {@code message}.
   *
   * @param claimedIndex the index written in the seal
   * @param signerIndex whose key signs
   * @param message the signed message
   * @return the seal
   */
  public FalconSeal falconSeal(final int claimedIndex, final int signerIndex, final Bytes32 message) {
    final byte[] sig =
        SealSchemes.FALCON_512.sign(falconPrivate.get(signerIndex), message.toArray()).orElseThrow();
    return new FalconSeal(claimedIndex, Bytes.wrap(sig));
  }

  /**
   * A copy of {@code original} as another key can make it: the original commit seal and digest, the
   * given round and seal, the envelope signed by {@code envelopeNode}.
   *
   * @param original the commit copied
   * @param envelopeNode the node whose key signs the envelope
   * @param round the round written in the copy
   * @param seal the post-quantum seal written in the copy
   * @return the copy
   */
  public Commit copyOf(
      final Commit original, final int envelopeNode, final int round, final Optional<FalconSeal> seal) {
    return nodes
        .getMessageFactory(envelopeNode)
        .createCommit(
            new ConsensusRoundIdentifier(original.getRoundIdentifier().getSequenceNumber(), round),
            original.getDigest(),
            original.getCommitSeal(),
            seal);
  }

  /**
   * AERE stage E (b), E07 (2026-11-08; AIP-22 10.4 (b), 10.5): node {@code author}'s honest commit in the form of stage E, as the
   * DECODER admits it: the payload of {@link #honest} with the commit seal field at 65 zero bytes, the wire seal of the node's row
   * over WIRE-1 of E in the slot, decoded by {@code Commit.decode} (so its author is the row its wire seal verified under, and
   * its frame is {@code encode()}). Needs {@link #installFinality} and H_e at or below the block's height.
   *
   * @param author the node
   * @param block the block
   * @param round the round
   * @return the decoded commit
   */
  public Commit stageE(final int author, final TBlock block, final int round) {
    final Commit today = honest(author, block, round);
    final Bytes payload =
        new CommitPayload(
                today.getRoundIdentifier(), today.getDigest(), CommitPayload.ZERO_COMMIT_SEAL, today.getFalconSeal(), List.of())
            .encoded();
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeRaw(payload);
    o.writeBytes(Bytes.EMPTY);
    o.endList();
    final Bytes empty = o.encoded();
    final Bytes32 w = AereWireSeal.wire1(CHAIN, QbftV1.COMMIT, AereWireSeal.e(QbftV1.COMMIT, empty));
    return Commit.decode(AereWireSeal.withSlot(QbftV1.COMMIT, empty, falconSeal(author, author, w).getSignature()));
  }

  /**
   * An honest commit: own ECDSA, own Falcon index and key.
   *
   * @param author the node
   * @param block the block
   * @param round the round
   * @return the commit
   */
  public Commit honest(final int author, final TBlock block, final int round) {
    return commit(author, block, round, author, author);
  }

  /**
   * A commit with an arbitrary digest (a flood message): valid message signature of the author, a
   * fixed commit seal and a garbage Falcon seal.
   *
   * @param author the node
   * @param height the height
   * @param round the round
   * @param digest the digest
   * @param commitSeal a commit seal (not checked by anything a flood reaches)
   * @return the commit
   */
  public Commit flood(
      final int author, final long height, final int round, final Hash digest, final SECPSignature commitSeal) {
    return nodes
        .getMessageFactory(author)
        .createCommit(
            new ConsensusRoundIdentifier(height, round),
            digest,
            commitSeal,
            Optional.of(new FalconSeal(author, Bytes.repeat((byte) 7, 64))));
  }
}
