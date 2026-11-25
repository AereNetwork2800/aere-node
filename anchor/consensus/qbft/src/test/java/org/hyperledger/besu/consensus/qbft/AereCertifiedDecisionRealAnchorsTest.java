/*
 * AERE thesis Q3 / D-470 (2026-10-01), project 1(a): THE DIFFERENTIAL BELOW H_hdr, on REAL headers of chain 2800.
 *
 * WHY IT EXISTS. AereCertifiedDecision changes what Q3, the finalized tag (B1) and the restart name, but only from H_hdr; below H_hdr
 * (at the time of writing, on 2800, everywhere) it must give EXACTLY what B1 gave until then: the parent of a canonical anchor that
 * carries a certificate. It is measured on every real [parent, anchor] pair of 2800 kept on the laptop (ancore-2800-diferential.json,
 * extracted by an internal extraction tool: v1 from 13.1 million, window E included, hybrid v2 at 20.4 million),
 * with the real codec and the anchor configuration of 2800 (H = 13,014,000, the grid of 32, on which the grid of 128 also sits).
 *
 * WHAT IT MEASURES, each with its own control:
 *  - each header re-encodes to its own hash (otherwise nothing else measures anything);
 *  - on every anchor: the decision below H_hdr == B1's form until then (the parent, if it carries a certificate), 0 divergences,
 *    and without a single question to the registry or to the chain (below H_hdr nothing is verified: the cost is zero);
 *  - a control of the method: the same anchors under the regime FROM H_hdr and with a registry without keys decide nothing (so the
 *    test would see a decision that ignores H_hdr).
 * WHAT IT DOES NOT MEASURE: 1000 anchors (the project asked for them; the local corpus has as many as the test says, the rest would
 * need an extraction from the chain, i.e. a host) and the regime from H_hdr on real headers (on 2800 it did not exist on 2026-10-01;
 * on 28001 H_ev was not set, so it would decide nothing).
 */
package org.hyperledger.besu.consensus.qbft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.AerePqFinalityTags;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.BlobGas;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.LogsBloomFilter;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

public class AereCertifiedDecisionRealAnchorsTest {

  private static final String RESOURCE = "/aere-d412/ancore-2800-diferential.json";
  private static final QbftExtraDataCodec CODEC = new QbftExtraDataCodec();
  private static final long CHAIN_2800 = 2800L;
  private static final long ANCHOR_2800 = 13_014_000L;
  // the configuration of the anchor on 2800 that the corpus needs: H, the base grid of 32 (the grid of 128 from 17.225.968 sits
  // on it), K as it stands; Keff plays no part in the decision
  private static final PqAnchorConfig CONFIG_2800 =
      new PqAnchorConfig(
          CHAIN_2800,
          ANCHOR_2800,
          Map.of(ANCHOR_2800, 6),
          OptionalInt.empty(),
          false,
          OptionalInt.empty(),
          OptionalInt.of(32));

  /** One vector: the parent and the anchor, as the chain served them. */
  private static final class Pair {
    private final String id;
    private final BlockHeader parent;
    private final BlockHeader anchor;

    Pair(final String id, final BlockHeader parent, final BlockHeader anchor) {
      this.id = id;
      this.parent = parent;
      this.anchor = anchor;
    }
  }

  private static JsonNode corpus() throws Exception {
    try (InputStream in = AereCertifiedDecisionRealAnchorsTest.class.getResourceAsStream(RESOURCE)) {
      assertThat(in).as("resource %s", RESOURCE).isNotNull();
      return new ObjectMapper().readTree(in);
    }
  }

  private static List<Pair> pairs() throws Exception {
    final List<Pair> out = new ArrayList<>();
    for (final JsonNode v : corpus().path("vectori")) {
      final JsonNode b = v.path("blocks");
      out.add(new Pair(v.path("id").asText(), header(b.get(0)), header(b.get(1))));
    }
    return out;
  }

  /** A registry that refuses everything and counts nothing: below H_hdr nothing may ask it. */
  private static PqSignerRegistry emptyRegistry() {
    return new PqSignerRegistry() {
      @Override
      public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
        return null;
      }

      @Override
      public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
        return null;
      }

      @Override
      public boolean verifyAtHistoric(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        return false;
      }

      @Override
      public boolean verifyAtOwnHead(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        return false;
      }
    };
  }

  /** What B1 named until 2026-10-01: the parent of an anchor height that carries a certificate. */
  private static Optional<AereDecidedHead.Decided> b1Today(final BlockHeader anchor) {
    if (!CONFIG_2800.anchorAppliesAt(anchor.getNumber())
        || !AerePqFinalityTags.carriesCertificate(CODEC.decodeRaw(anchor.getExtraData()))) {
      return Optional.empty();
    }
    return Optional.of(new AereDecidedHead.Decided(anchor.getNumber() - 1L, anchor.getParentHash()));
  }

  @Test
  public void theRealHeadersRebuildToTheChainsHashes() throws Exception {
    int n = 0;
    for (final JsonNode v : corpus().path("vectori")) {
      for (final JsonNode b : v.path("blocks")) {
        assertThat(header(b).getHash().toHexString())
            .as("%s block %s", v.path("id").asText(), b.path("number").asText())
            .isEqualToIgnoringCase(b.path("hash").asText());
        n++;
      }
    }
    assertThat(n).as("two headers per vector, the whole local corpus of 2800").isEqualTo(2 * pairs().size());
  }

  @Test
  public void belowHhdrTheDecisionIsTheParentOnEveryRealAnchorOf2800() throws Exception {
    final List<Pair> pairs = pairs();
    final Blockchain chain = mock(Blockchain.class);
    final AereCertifiedDecision decision =
        new AereCertifiedDecision(
            CONFIG_2800, CODEC, emptyRegistry(), h -> List.of(), h -> false, Long.MAX_VALUE);
    int parents = 0;
    int certified = 0;
    final List<String> divergent = new ArrayList<>();
    for (final Pair p : pairs) {
      assertThat(p.anchor.getParentHash()).as("%s: the anchor is the parent's child", p.id).isEqualTo(p.parent.getHash());
      final Optional<AereDecidedHead.Decided> expected = b1Today(p.anchor);
      if (expected.isPresent()) {
        certified++;
      }
      final Optional<AereDecidedHead.Decided> got = decision.decidedBy(chain, p.anchor);
      if (!got.equals(expected)) {
        divergent.add(p.id + ": B1 " + expected + ", decision " + got);
      }
      if (got.isPresent() && got.get().hash().equals(p.parent.getHash())) {
        parents++;
      }
    }
    assertThat(divergent).as("AERE D-470 differential below H_hdr: divergences on %s real anchors", pairs.size()).isEmpty();
    assertThat(certified).as("control: the corpus holds certified anchors").isGreaterThan(0);
    assertThat(parents)
        .as("control: on every certified real anchor the decision is the parent of the vector")
        .isEqualTo(certified);
    verifyNoInteractions(chain);
    System.out.println(
        "AERE D-470 differential below H_hdr: " + pairs.size() + " real anchors of 2800, " + certified
            + " certified, " + parents + " decide their parent, divergences " + divergent.size());
  }

  @Test
  public void controlFromHhdrTheSameAnchorsWithoutKeysDecideNothing() throws Exception {
    final Blockchain chain = mock(Blockchain.class);
    final AereCertifiedDecision decision =
        new AereCertifiedDecision(CONFIG_2800, CODEC, emptyRegistry(), h -> List.of(), h -> true, 0L);
    int decided = 0;
    final List<Pair> pairs = pairs();
    for (final Pair p : pairs) {
      if (decision.decidedBy(chain, p.anchor).isPresent()) {
        decided++;
      }
    }
    assertThat(pairs).as("control: the corpus is not empty").isNotEmpty();
    assertThat(decided)
        .as("control: in the regime from H_hdr, with no key and no parent to look up, nothing is decided")
        .isZero();
  }

  private static long hexLong(final JsonNode b, final String field) {
    return Long.decode(b.path(field).asText());
  }

  /** The header as the chain served it (the parser of AereD412RealHeadersTest). */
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
