/*
 * AERE D-412 / the decided head, step 1 (2026-09-30, after review): the collector's target on REAL headers of chains 2800 and 28001.
 *
 * WHY IT EXISTS. The collector looks up the votes of a STORED block under AereVoteCounts.Target.atRound(block, n, r): the digest and
 * the ECDSA seal digest of round r, and the message the post-quantum seal signs. The unit tests use a model block, so equality with
 * what the REAL validators signed was assumed (the review: "ASSUMED, not measured"). Here it is measured on their signatures, with no
 * private key: [parent, anchor] pairs taken from the live chains on 28 Sept (the anchor fuzzer's corpus, extracted by
 * an internal extraction tool, with its source fingerprints), with Besu's real adaptor
 * and codec.
 *
 * WHAT IT MEASURES, each with its own control (the same method must be able to come out red):
 *  - each header re-encodes to its own hash (otherwise nothing else measures anything);
 *  - the ECDSA SEALS in the headers of 2800 (the seals of the commits that decided the block, copied into the header) recover over
 *    Target.atRound(stored block, n, round from element 3).commitDigest() to validators of the set, at least Q; INCLUDING three anchors
 *    decided in ROUND 1. Control: at another round no recovery falls in the set;
 *  - the CERTIFICATES of anchors (v1 at 13.2 million, hybrid v2 at 20.4 million on 2800, hybrid v2 above H_hdr on 28001) carry the
 *    post-quantum seals of the COMMITS on the parent; each verifies over Target.atRound(stored parent, ...).pqSealMessage(), with the
 *    anchor armed as on chain: Falcon with the registry's public keys, and on 28001 SLH-DSA too, with the keys of the v3 epoch.
 *    Control: over the message from before the anchor (the seal digest) no seal verifies;
 *  - ROUND > 0 and the PQ message: anchor 13,267,824 is in window E of 2800 (10 Aug, anchor DISARMED, attachment on). Measured in the
 *    pre-flight of 30 Sept (a search over every key and every form): its certificate is the OLD per-block one, i.e. the Falcon seals of
 *    the commits on the block ITSELF, over its commit digest at its round, round 1. So there Target.atRound(stored block, n, 1)
 *    .pqSealMessage(), with the anchor disarmed, must be exactly what the validators signed; control: round 0 and the parent's
 *    anchor form;
 *  - above H_hdr (28001, stage 5, no ECDSA seals in the header): the proposer seal in element 6 verifies over the proposal message
 *    built from Target.atRound(stored block, n, r).digest(). Control: at round r+1 it does not verify; and (second review, 30 Sept)
 *    two controls that each change ONE thing: another digest at the same round, another round over the same digest (the r+1 control
 *    changes both at once, so it did not isolate the digest).
 * WHAT IT DOES NOT MEASURE: Commit messages captured off the network (we do not have them; the seals in the header and in the
 * certificate are their signatures), the SLH-DSA seals of 2800 (2800's hybrid keys are not in the resources), and any block of round
 * > 0 above H_hdr. Every parent in the corpus and both headers of 28001 are of round 0 (counted on element 3, 30 Sept), so no planting
 * on the round path of Target can turn the above-H_hdr test red, nor the certificates over the parent; the old certificate of window E
 * (round 1, the block itself) is the only real PQ message at a round > 0.
 */
package org.hyperledger.besu.consensus.qbft;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockInterfaceAdaptor;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.BlobGas;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.LogsBloomFilter;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;
import org.hyperledger.besu.ethereum.core.Util;

import java.io.InputStream;
import java.net.URL;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

public class AereD412RealHeadersTest {

  private static final String DIR = "/aere-d412/";
  private static final QbftExtraDataCodec CODEC = new QbftExtraDataCodec();
  private static final QbftBlockInterface BLOCK_INTERFACE =
      new QbftBlockInterfaceAdaptor(new BftBlockInterface(CODEC));
  private static final long CHAIN_2800 = 2800L;
  private static final long ANCHOR_2800 = 13014000L;
  private static final long CHAIN_28001 = 28001L;
  private static final long ANCHOR_28001 = 64L;
  private static final long H_ID_28001 = 3080010L;
  // the pins the published epochs are loaded with (the same as aips/aip22-conformitate/besu/ruleaza-harness-besu.sh)
  private static final String PINS_28001 =
      "3080010:0xd19eef4a2d0db81b71d856e7c7dfa27825711f299c4f0b692f2549e6db32635b,"
          + "3097600:0xb5847f46f5a6ce3eb9dc1dc0f0c48eefd98d835e7bd4b27398879807ac26a678";
  private static final SealScheme FALCON = SealSchemes.FALCON_512;

  /** One vector: the parent and the anchor, as the chain served them. */
  private static final class Pair {
    private final String id;
    private final long chain;
    private final BlockHeader parent;
    private final BlockHeader anchor;

    Pair(final String id, final long chain, final BlockHeader parent, final BlockHeader anchor) {
      this.id = id;
      this.chain = chain;
      this.parent = parent;
      this.anchor = anchor;
    }
  }

  @AfterEach
  public void disarm() {
    PqAnchorProducer.useConfigForTesting(null);
    AerePqIdentity.uninstall();
    for (final String k :
        List.of(
            AerePqIdentity.PROPERTY_BLOCK,
            AerePqIdentity.PROPERTY_REGISTRIES,
            AerePqIdentity.PROPERTY_HASHES,
            AerePqIdentity.PROPERTY_KEYS_FROM)) {
      System.clearProperty(k);
    }
  }

  private static JsonNode json(final String name) throws Exception {
    try (InputStream in = AereD412RealHeadersTest.class.getResourceAsStream(DIR + name)) {
      assertThat(in).as("resource %s", name).isNotNull();
      return new ObjectMapper().readTree(in);
    }
  }

  private static List<Pair> pairs() throws Exception {
    final List<Pair> out = new ArrayList<>();
    for (final JsonNode v : json("blocuri-reale.json").path("vectori")) {
      final JsonNode b = v.path("blocks");
      out.add(new Pair(v.path("id").asText(), v.path("chainId").asLong(), header(b.get(0)), header(b.get(1))));
    }
    return out;
  }

  private static QbftBlock block(final BlockHeader h) {
    return new QbftBlockAdaptor(new Block(h, new BlockBody(Collections.emptyList(), Collections.emptyList())));
  }

  private static BftExtraData extra(final BlockHeader h) {
    return CODEC.decodeRaw(h.getExtraData());
  }

  private static AereVoteCounts.Target targetOf(final BlockHeader h, final int round) {
    return AereVoteCounts.Target.atRound(BLOCK_INTERFACE, block(h), h.getNumber(), round);
  }

  private static Set<Address> recovered(final BlockHeader h, final Hash commitDigest) {
    final Set<Address> out = new HashSet<>();
    for (final SECPSignature s : extra(h).getSeals()) {
      out.add(Util.signatureToAddress(s, commitDigest));
    }
    return out;
  }

  /** The Falcon keys of a 2800 manifest, by index. */
  private static Map<Integer, byte[]> manifest2800(final long height) throws Exception {
    final JsonNode m = json(height < 18082816L ? "2800-manifest-13014000.json" : "2800-manifest-18082816.json");
    final Map<Integer, byte[]> keys = new java.util.HashMap<>();
    for (int i = 0; i < m.path("count").asInt(); i++) {
      keys.put(i, Bytes.fromHexString(m.path(Integer.toString(i)).path("pk").asText()).toArrayUnsafe());
    }
    return keys;
  }

  private static void install28001Identity() throws Exception {
    final URL a = AereD412RealHeadersTest.class.getResource(DIR + "28001-registry-v3-3080010.json");
    final URL b = AereD412RealHeadersTest.class.getResource(DIR + "28001-registry-v3-3097600.json");
    assertThat(a).isNotNull();
    assertThat(b).isNotNull();
    System.setProperty(AerePqIdentity.PROPERTY_BLOCK, Long.toString(H_ID_28001));
    System.setProperty(
        AerePqIdentity.PROPERTY_REGISTRIES, Path.of(a.toURI()) + "," + Path.of(b.toURI()));
    System.setProperty(AerePqIdentity.PROPERTY_HASHES, PINS_28001);
    System.setProperty(AerePqIdentity.PROPERTY_KEYS_FROM, Long.toString(H_ID_28001));
    AerePqIdentity.uninstall();
    AerePqIdentity.installFromSystemProperties(CHAIN_28001, h -> List.of("falcon-512", "slh-dsa-sha2-128s"));
  }

  @Test
  public void theHeadersRebuildToTheChainsHashes() throws Exception {
    int n = 0;
    for (final JsonNode v : json("blocuri-reale.json").path("vectori")) {
      for (final JsonNode b : v.path("blocks")) {
        assertThat(header(b).getHash().toHexString())
            .as("%s block %s", v.path("id").asText(), b.path("number").asText())
            .isEqualToIgnoringCase(b.path("hash").asText());
        n++;
      }
    }
    assertThat(n).isEqualTo(10);
  }

  @Test
  public void theCommittedSealsSignTheCollectorsCommitDigest() throws Exception {
    int roundAboveZero = 0;
    int judged = 0;
    for (final Pair p : pairs()) {
      if (p.chain != CHAIN_2800) {
        continue;
      }
      final Collection<Address> setOfAnchor = extra(p.parent).getValidators();
      for (final boolean isAnchor : new boolean[] {false, true}) {
        final BlockHeader h = isAnchor ? p.anchor : p.parent;
        // the set that decides h: the validators after its parent (the parent's list for the anchor; the block's own list for
        // the parent, whose own parent is not in the vector, at heights where the set did not change)
        final Collection<Address> set = isAnchor ? setOfAnchor : extra(h).getValidators();
        final int r = extra(h).getRound();
        final Set<Address> signers = recovered(h, targetOf(h, r).commitDigest());
        // the collector looks a vote up by the MESSAGE digest; for a block proposed with its own round (what an honest proposer
        // builds) that is the very digest the commit seals sign
        assertThat(targetOf(h, r).digest())
            .as("%s %s: digest_r of the stored block is its commit digest at r", p.id, h.getNumber())
            .isEqualTo(targetOf(h, r).commitDigest());
        assertThat(set).as("%s %s: every committed seal is a validator's", p.id, h.getNumber()).containsAll(signers);
        assertThat(signers.size())
            .as("%s %s: a quorum of distinct validators", p.id, h.getNumber())
            .isGreaterThanOrEqualTo(BftHelpers.calculateRequiredValidatorQuorum(set.size()));
        final Set<Address> wrongRound = recovered(h, targetOf(h, r == 0 ? 1 : 0).commitDigest());
        wrongRound.retainAll(set);
        assertThat(wrongRound).as("%s %s: control, at another round no seal is a validator's", p.id, h.getNumber()).isEmpty();
        if (r > 0) {
          roundAboveZero++;
        }
        judged++;
      }
    }
    assertThat(judged).isEqualTo(8);
    assertThat(roundAboveZero).as("the corpus carries the three anchors decided at round 1").isEqualTo(3);
  }

  @Test
  public void theCertificatesSignTheCollectorsPqMessageOfTheParent() throws Exception {
    int falcon = 0;
    int slh = 0;
    int skipped = 0;
    int ownRoundOne = 0;
    for (final Pair p : pairs()) {
      // window E of 2800 (10 Aug): the anchor DISABLED on the nodes, the seal attachment on. Measured in the pre-flight of
      // 30 Sept: its certificate is the LEGACY per-block one, the commits' Falcon seals over the block's OWN commit digest at its
      // round (round 1 here), not the anchor form over the parent. There the collector's message is the one of the stored block
      // itself at round 1 under a disabled anchor configuration, and the controls are round 0 and the anchor form of the parent.
      final boolean ownBlock = p.id.contains("reguli-oprite");
      final List<SchemeSeal> seals = new ArrayList<>(extra(p.anchor).getHybridSeals());
      for (final FalconSeal f : extra(p.anchor).getFalconSeals()) {
        seals.add(new SchemeSeal(FALCON.wireId(), f.getValidatorIndex(), f.getSignature()));
      }
      assertThat(seals).as("%s: the anchor carries a certificate", p.id).isNotEmpty();
      final long np = p.parent.getNumber();
      final int rp = extra(p.parent).getRound();
      final int ra = extra(p.anchor).getRound();
      final Map<Integer, byte[]> keys2800 = p.chain == CHAIN_2800 ? manifest2800(np) : Map.of();
      if (p.chain == CHAIN_28001) {
        install28001Identity();
      }
      PqAnchorProducer.useConfigForTesting(PqAnchorConfig.never(p.chain));
      final Bytes32 preAnchor = Bytes32.wrap(targetOf(p.parent, rp).pqSealMessage().orElseThrow().getBytes());
      final Bytes32 ownRound = Bytes32.wrap(targetOf(p.anchor, ra).pqSealMessage().orElseThrow().getBytes());
      final Bytes32 ownOtherRound = Bytes32.wrap(targetOf(p.anchor, ra == 0 ? 1 : 0).pqSealMessage().orElseThrow().getBytes());
      PqAnchorProducer.useConfigForTesting(
          new PqAnchorConfig(
              p.chain,
              p.chain == CHAIN_2800 ? ANCHOR_2800 : ANCHOR_28001,
              Map.of(p.chain == CHAIN_2800 ? ANCHOR_2800 : ANCHOR_28001, 0),
              OptionalInt.empty(),
              false));
      final Bytes32 message = Bytes32.wrap(targetOf(p.parent, rp).pqSealMessage().orElseThrow().getBytes());
      assertThat(message).as("%s: control, the anchor form differs from the pre-anchor form", p.id).isNotEqualTo(preAnchor);
      assertThat(message)
          .as("%s: the anchor form over the parent's chain hash", p.id)
          .isEqualTo(PqAnchor.commitMessage(p.chain, np, p.parent.getHash().getBytes()));
      if (ownBlock) {
        assertThat(ra).as("%s: the window E vector is a block decided at round 1", p.id).isEqualTo(1);
      }
      final Bytes32 expected = ownBlock ? ownRound : message;
      final List<Bytes32> controls = ownBlock ? List.of(ownOtherRound, message) : List.of(preAnchor);
      for (final SchemeSeal s : seals) {
        final SealScheme scheme = SealSchemes.byWireId(s.getSchemeWireId()).orElseThrow();
        final Optional<byte[]> key =
            p.chain == CHAIN_2800
                ? (scheme.wireId() == FALCON.wireId()
                    ? Optional.ofNullable(keys2800.get(s.getValidatorIndex()))
                    : Optional.empty())
                : AerePqIdentity.v3KeyAt(np, s.getValidatorIndex(), scheme.id());
        if (key.isEmpty()) {
          assertThat(p.chain).as("%s: only the 2800 SLH-DSA keys are not in the resources", p.id).isEqualTo(CHAIN_2800);
          skipped++;
          continue;
        }
        assertThat(scheme.verifyRaw(key.get(), expected.toArrayUnsafe(), s.getSignature().toArrayUnsafe()))
            .as("%s: %s seal of index %s over the collector's message", p.id, scheme.id(), s.getValidatorIndex())
            .isTrue();
        for (final Bytes32 control : controls) {
          assertThat(scheme.verifyRaw(key.get(), control.toArrayUnsafe(), s.getSignature().toArrayUnsafe()))
              .as("%s: control, index %s not over another message", p.id, s.getValidatorIndex())
              .isFalse();
        }
        if (scheme.wireId() == FALCON.wireId()) {
          falcon++;
        } else {
          slh++;
        }
        if (ownBlock) {
          ownRoundOne++;
        }
      }
      PqAnchorProducer.useConfigForTesting(null);
      AerePqIdentity.uninstall();
    }
    // counted in the corpus (rezultate/extragere-blocuri-reale.txt): 3 v1 certificates of 3, 9 + 9 on 2800 at 20.4M, 5 + 5 on 28001
    assertThat(ownRoundOne).as("window E: the three seals over the stored block's own round-1 message").isEqualTo(3);
    assertThat(falcon).as("Falcon seals verified over the collector's message").isEqualTo(3 * 3 + 9 + 5);
    assertThat(slh).as("SLH-DSA seals verified (28001)").isEqualTo(5);
    assertThat(skipped).as("SLH-DSA seals of 2800 not judged (keys not in the resources)").isEqualTo(9);
  }

  @Test
  public void aboveHhdrTheProposerSealSignsTheCollectorsDigest() throws Exception {
    install28001Identity();
    int judged = 0;
    for (final Pair p : pairs()) {
      if (p.chain != CHAIN_28001) {
        continue;
      }
      for (final BlockHeader h : List.of(p.parent, p.anchor)) {
        final BftExtraData e = extra(h);
        assertThat(e.getSeals()).as("%s %s: from H_hdr the header carries no ECDSA seals", p.id, h.getNumber()).isEmpty();
        final FalconSeal ps = e.getPqProposerSeal().orElseThrow();
        final byte[] key = AerePqIdentity.v3KeyAt(h.getNumber(), ps.getValidatorIndex(), FALCON.id()).orElseThrow();
        final int r = e.getRound();
        final Bytes32 message =
            PqAnchor.proposalMessage(CHAIN_28001, h.getNumber(), r, targetOf(h, r).digest().getBytes());
        assertThat(FALCON.verifyRaw(key, message.toArrayUnsafe(), ps.getSignature().toArrayUnsafe()))
            .as("%s %s: element 6 over the proposal message of the collector's digest", p.id, h.getNumber())
            .isTrue();
        final Bytes32 otherRound =
            PqAnchor.proposalMessage(CHAIN_28001, h.getNumber(), r + 1, targetOf(h, r + 1).digest().getBytes());
        assertThat(FALCON.verifyRaw(key, otherRound.toArrayUnsafe(), ps.getSignature().toArrayUnsafe()))
            .as("%s %s: control, not at another round", p.id, h.getNumber())
            .isFalse();
        // 2026-09-30, second review: the control above changes the round of the message AND the digest together, so it does not
        // isolate the digest. These change one thing each: the seal binds the collector's digest, and the round, separately.
        assertThat(targetOf(h, r + 1).digest()).as("%s %s: digest_r+1 differs from digest_r", p.id, h.getNumber())
            .isNotEqualTo(targetOf(h, r).digest());
        final Bytes32 otherDigestSameRound =
            PqAnchor.proposalMessage(CHAIN_28001, h.getNumber(), r, targetOf(h, r + 1).digest().getBytes());
        assertThat(FALCON.verifyRaw(key, otherDigestSameRound.toArrayUnsafe(), ps.getSignature().toArrayUnsafe()))
            .as("%s %s: control, not over another digest at the same round", p.id, h.getNumber())
            .isFalse();
        final Bytes32 sameDigestOtherRound =
            PqAnchor.proposalMessage(CHAIN_28001, h.getNumber(), r + 1, targetOf(h, r).digest().getBytes());
        assertThat(FALCON.verifyRaw(key, sameDigestOtherRound.toArrayUnsafe(), ps.getSignature().toArrayUnsafe()))
            .as("%s %s: control, not at another round over the same digest", p.id, h.getNumber())
            .isFalse();
        judged++;
      }
    }
    assertThat(judged).isEqualTo(2);
  }

  private static long hexLong(final JsonNode b, final String field) {
    return Long.decode(b.path(field).asText());
  }

  /** The header as the chain served it (the parser of aips/aip22-conformitate/besu/Aip22AnchorVectorsConformanceTest). */
  private static BlockHeader header(final JsonNode b) {
    final BlockHeaderTestFixture f =
        new BlockHeaderTestFixture()
            .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(CODEC))
            .parentHash(Hash.fromHexString(b.path("parentHash").asText()))
            .ommersHash(Hash.fromHexString(b.path("sha3Uncles").asText()))
            .coinbase(Address.fromHexString(b.path("miner").asText()))
            .stateRoot(Hash.fromHexString(b.path("stateRoot").asText()))
            .transactionsRoot(Hash.fromHexString(b.path("transactionsRoot").asText()))
            .receiptsRoot(Hash.fromHexString(b.path("receiptsRoot").asText()))
            .logsBloom(new LogsBloomFilter(Bytes.fromHexString(b.path("logsBloom").asText())))
            .difficulty(Difficulty.of(hexLong(b, "difficulty")))
            .number(hexLong(b, "number"))
            .gasLimit(hexLong(b, "gasLimit"))
            .gasUsed(hexLong(b, "gasUsed"))
            .timestamp(hexLong(b, "timestamp"))
            .extraData(Bytes.fromHexString(b.path("extraData").asText()))
            .mixHash(Hash.fromHexString(b.path("mixHash").asText()))
            .nonce(Bytes.fromHexString(b.path("nonce").asText()).toLong());
    if (b.hasNonNull("baseFeePerGas")) {
      f.baseFeePerGas(Wei.fromHexString(b.path("baseFeePerGas").asText()));
    }
    if (b.hasNonNull("withdrawalsRoot")) {
      f.withdrawalsRoot(Hash.fromHexString(b.path("withdrawalsRoot").asText()));
    }
    if (b.hasNonNull("blobGasUsed")) {
      f.blobGasUsed(hexLong(b, "blobGasUsed"));
    }
    if (b.hasNonNull("excessBlobGas")) {
      f.excessBlobGas(BlobGas.fromHexString(b.path("excessBlobGas").asText()));
    }
    if (b.hasNonNull("parentBeaconBlockRoot")) {
      f.parentBeaconBlockRoot(Optional.of(Bytes32.fromHexString(b.path("parentBeaconBlockRoot").asText())));
    }
    if (b.hasNonNull("requestsHash")) {
      f.requestsHash(Hash.fromHexString(b.path("requestsHash").asText()));
    }
    return f.buildHeader();
  }
}
