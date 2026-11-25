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
package org.hyperledger.besu.consensus.qbft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorLapse;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.crypto.SecureRandomProvider;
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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

/**
 * AERE teza Q3 / D-470 (2026-10-01), project 1(a), part B: the C1 VECTORS. The one answer "which block does this anchor's
 * certificate prove decided?" must be the same in both clients, so this class computes it with the production
 * {@link AereCertifiedDecision} of this client over vectors built with REAL Falcon-512 keys (and over the real anchors of 2800 on
 * this laptop), checks each answer against the label written below BEFORE the run, and, when {@code AERE_C1_OUT} names a file,
 * writes the whole corpus there: the headers as the chain would serve them (each rebuilt here to its own hash), the key set, the
 * regime (H_hdr, H_ev, the anchor grid) and the answer. The second client reads the same file
 * (AereC1DecisionVectorsNmTests) and must give the same answer on every vector.
 *
 * <p>The set that decides p is read the way production reads it, from p's own extraData (getValidatorsForBlock).
 */
public class AereC1DecisionVectorsTest {

  private static final long CHAIN = 220_883L;
  private static final int VALIDATORS = 10;
  private static final int OUTSIDER = 10;
  private static final int SECOND_OF_ZERO = 11;
  private static final long NEVER = Long.MAX_VALUE;

  private static final QbftExtraDataCodec CODEC = new QbftExtraDataCodec();
  private static final ObjectMapper JSON = new ObjectMapper();
  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private final List<Address> validators = new ArrayList<>();
  private final Address outsider = Address.fromHexString("0x" + "0".repeat(38) + "ee");
  private final List<byte[]> falconPublic = new ArrayList<>();
  private final List<SealScheme.PrivateHandle> falconPrivate = new ArrayList<>();
  private long tag;

  /** One synthetic vector: the regime, the headers the chain holds, the anchor, and the label written before the run. */
  private record Case(
      String id,
      long chainId,
      PqAnchorConfig config,
      long hHdr,
      long hEv,
      List<BlockHeader> held,
      BlockHeader anchor,
      String expected) {}

  private PqAnchorConfig config(final long chain, final long anchorBlock, final int k, final int interval) {
    return new PqAnchorConfig(
        chain, anchorBlock, Map.of(anchorBlock, k), OptionalInt.empty(), false, OptionalInt.empty(), OptionalInt.of(interval));
  }

  @Test
  public void theDecisionOfThisClientOnEveryC1VectorIsTheLabelWrittenBeforeTheRun() throws Exception {
    for (int i = 0; i < VALIDATORS; i++) {
      validators.add(Address.fromHexString("0x" + "0".repeat(38) + "d" + i));
    }
    for (int i = 0; i <= SECOND_OF_ZERO; i++) {
      final SealScheme.GeneratedPair pair = SealSchemes.FALCON_512.generate(random);
      assertThat(pair.publicRegistryForm()).as("control: the registry form of a Falcon-512 key is 896 bytes").hasSize(896);
      falconPublic.add(pair.publicRegistryForm());
      falconPrivate.add(pair.privateKey());
    }
    final List<Address> wide = new ArrayList<>(validators);
    for (final String last : new String[] {"e0", "e1", "e2"}) {
      wide.add(Address.fromHexString("0x" + "0".repeat(38) + last));
    }
    wide.sort(Comparator.comparing(Address::toHexString));

    final BlockHeader g = header(0, Hash.ZERO, validators, null, List.of(), List.of());
    final BlockHeader b1 = header(1, g.getHash(), validators, null, List.of(), List.of());
    final BlockHeader b2 = header(2, b1.getHash(), validators, null, List.of(), List.of());
    final BlockHeader p = header(3, b2.getHash(), validators, null, List.of(), List.of());
    final BlockHeader pWide = header(3, b2.getHash(), wide, null, List.of(), List.of());
    final List<BlockHeader> chain = List.of(g, b1, b2, p);
    final List<BlockHeader> chainWide = List.of(g, b1, b2, pWide);
    final PqAnchorConfig cfg = config(CHAIN, 4L, 7, 4);

    final List<Case> cases = new ArrayList<>();
    cases.add(c("c01-below-hhdr-f-plus-one", cfg, 5L, 3L, chain, v1(p, 0, 1, 2, 3), "parent"));
    cases.add(c("c02-below-hhdr-one-seal", cfg, 5L, 3L, chain, v1(p, 0), "parent"));
    cases.add(c("c03-below-hhdr-never", cfg, NEVER, NEVER, chain, v1(p, 0, 1, 2, 3), "parent"));
    cases.add(c("c04-from-hhdr-f-plus-one", cfg, 4L, 3L, chain, v1(p, 0, 1, 2, 3), "grandparent"));
    cases.add(c("c05-from-hhdr-f", cfg, 4L, 3L, chain, v1(p, 0, 1, 2), "none"));
    final List<FalconSeal> bad = sealsOver(CHAIN, p, 0, 1, 2);
    bad.addAll(sealsOver(CHAIN, b2, 3));
    cases.add(c("c06-a-seal-that-does-not-verify", cfg, 4L, 3L, chain, anchorV1(p, bad, true), "none"));
    cases.add(c("c07-parent-below-hev", cfg, 4L, 4L, chain, v1(p, 0, 1, 2, 3), "none"));
    cases.add(c("c08-hev-never", cfg, 4L, NEVER, chain, v1(p, 0, 1, 2, 3), "none"));
    cases.add(c("c09-non-member", cfg, 4L, 3L, chain, v1(p, 0, 1, 2, OUTSIDER), "none"));
    cases.add(c("c10-second-index-of-one-member", cfg, 4L, 3L, chain, v1(p, 0, 1, 2, SECOND_OF_ZERO), "none"));
    cases.add(c("c11-rf1-seven-seals-from-hhdr", cfg, 4L, 3L, chain, v1(p, 0, 1, 2, 4, 5, 6, 9), "grandparent"));
    cases.add(c("c12-rf1-seven-seals-below-hhdr", cfg, 5L, 3L, chain, v1(p, 0, 1, 2, 4, 5, 6, 9), "parent"));
    cases.add(c("c13-set-of-thirteen-four-seals", cfg, 4L, 3L, chainWide, v1(pWide, 0, 1, 2, 3), "none"));
    cases.add(c("c14-set-of-thirteen-five-seals", cfg, 4L, 3L, chainWide, v1(pWide, 0, 1, 2, 3, 4), "grandparent"));
    final PqAnchorConfig live = config(PqAnchorLapse.CHAIN_ID, 13_014_000L, 3, 32);
    final long inside = 13_014_000L + 32L * 9_000L;
    final long outside = 13_014_000L + 32L * 30_000L;
    assertThat(PqAnchorLapse.windowCovering(PqAnchorLapse.CHAIN_ID, inside)).as("control: inside a named window").isPresent();
    assertThat(PqAnchorLapse.windowCovering(PqAnchorLapse.CHAIN_ID, outside)).as("control: outside every window").isEmpty();
    cases.add(lapse("c15-inside-a-lapse-window-of-2800", live, inside, "none"));
    cases.add(lapse("c16-outside-the-lapse-windows-of-2800", live, outside, "grandparent"));
    final BlockHeader noCert = header(4, p.getHash(), validators, null, List.of(), List.of());
    cases.add(c("c17-no-certificate-from-hhdr", cfg, 4L, 3L, chain, noCert, "none"));
    cases.add(c("c18-no-certificate-below-hhdr", cfg, 5L, 3L, chain, noCert, "none"));
    cases.add(c("c19-parent-not-held", cfg, 4L, 3L, List.of(g, b1, b2), v1(p, 0, 1, 2, 3), "none"));
    cases.add(c("c20-not-an-anchor-height", config(CHAIN, 8L, 7, 4), 4L, 3L, chain, v1(p, 0, 1, 2, 3), "none"));
    cases.add(c("c21-v2-falcon-rows-from-hhdr", cfg, 4L, 3L, chain, v2(p, 0, 1, 2, 3), "grandparent"));
    cases.add(c("c22-v2-falcon-rows-f", cfg, 4L, 3L, chain, v2(p, 0, 1, 2), "none"));
    cases.add(c("c23-v2-below-hhdr", cfg, 5L, 3L, chain, v2(p, 0), "parent"));
    // the v1 list as this client's codec reads it: indices in arrival order, a repeated index, an empty signature (window E of 2800
    // carried arrival order; the codec refuses none of the three, the decision counts distinct verified members)
    final List<FalconSeal> arrival = sealsOver(CHAIN, p, 3, 0, 2, 1);
    cases.add(c("c24-v1-arrival-order-from-hhdr", cfg, 4L, 3L, chain, anchorV1(p, arrival, false), "grandparent"));
    final List<FalconSeal> repeated = sealsOver(CHAIN, p, 0, 1, 2, 3);
    repeated.add(1, sealsOver(CHAIN, p, 0).get(0));
    cases.add(c("c25-v1-repeated-index-from-hhdr", cfg, 4L, 3L, chain, anchorV1(p, repeated, false), "grandparent"));
    cases.add(c("c26-v1-repeated-index-below-hhdr", cfg, 5L, 3L, chain, anchorV1(p, repeated, false), "parent"));
    final List<FalconSeal> withEmpty = sealsOver(CHAIN, p, 0, 1, 2, 3);
    withEmpty.add(new FalconSeal(4, Bytes.EMPTY));
    cases.add(c("c27-v1-empty-signature-from-hhdr", cfg, 4L, 3L, chain, anchorV1(p, withEmpty, false), "grandparent"));
    final List<FalconSeal> onlyEmpty = new ArrayList<>(List.of(new FalconSeal(0, Bytes.EMPTY)));
    cases.add(c("c28-v1-only-an-empty-signature-below-hhdr", cfg, 5L, 3L, chain, anchorV1(p, onlyEmpty, false), "parent"));

    final ObjectNode root = JSON.createObjectNode();
    root.put("schema", "aere-c1-decizie-1");
    root.put(
        "descriere",
        "AERE D-470 / 1(a), the C1 vectors: what the certificate of an anchor decides, computed by the Besu-derived client"
            + " (AereCertifiedDecision) on real Falcon-512 keys; the second client must give the same answer on every vector");
    root.set("registry", registryJson());
    final ArrayNode out = root.putArray("cases");
    final List<String> wrong = new ArrayList<>();
    for (final Case k : cases) {
      final Optional<AereDecidedHead.Decided> got = decide(k);
      final Optional<AereDecidedHead.Decided> want = labelled(k);
      if (!got.equals(want)) {
        wrong.add(k.id() + ": label " + k.expected() + " " + want + ", decision " + got);
      }
      out.add(caseJson(k, got));
    }
    assertThat(wrong).as("C1 on the Besu-derived client: decisions that are not the label written before the run").isEmpty();

    // the real anchors of 2800 on this laptop, below H_hdr (the regime of 2800 today): the decision is B1 of before 1(a)
    final PqAnchorConfig c2800 = config(2800L, 13_014_000L, 6, 32);
    final ArrayNode real = root.putArray("real");
    final ObjectNode realCfg = root.putObject("realConfig");
    realCfg.put("chainId", 2800L);
    realCfg.put("anchorBlock", 13_014_000L);
    realCfg.put("interval", 32);
    realCfg.put("k", 6);
    int certified = 0;
    for (final JsonNode v : realCorpus().path("vectori")) {
      final BlockHeader parent = rpcHeader(v.path("blocks").get(0));
      final BlockHeader anchor = rpcHeader(v.path("blocks").get(1));
      assertThat(parent.getHash().toHexString()).isEqualToIgnoringCase(v.path("blocks").get(0).path("hash").asText());
      assertThat(anchor.getHash().toHexString()).isEqualToIgnoringCase(v.path("blocks").get(1).path("hash").asText());
      final Blockchain bc = mock(Blockchain.class);
      when(bc.getBlockHeader(parent.getHash())).thenReturn(Optional.of(parent));
      final Optional<AereDecidedHead.Decided> below =
          new AereCertifiedDecision(c2800, CODEC, registry(), h -> CODEC.decodeRaw(h.getExtraData()).getValidators(), h -> false, NEVER)
              .decidedBy(bc, anchor);
      if (below.isPresent()) {
        certified++;
        assertThat(below.get().hash()).as("%s: below H_hdr the decision is the parent", v.path("id").asText()).isEqualTo(parent.getHash());
      }
      final ObjectNode r = real.addObject();
      r.put("id", v.path("id").asText());
      r.set("parent", v.path("blocks").get(0));
      r.set("anchor", v.path("blocks").get(1));
      r.put("expected", below.isPresent() ? "parent" : "none");
      r.put("expectedNumber", below.map(AereDecidedHead.Decided::number).orElse(-1L));
      r.put("expectedHash", below.map(d -> d.hash().toHexString()).orElse(""));
    }
    assertThat(real.size()).as("control: the real corpus of 2800 is here").isGreaterThan(0);
    assertThat(certified).as("control: it holds certified anchors").isGreaterThan(0);

    final String path = System.getenv("AERE_C1_OUT");
    if (path != null && !path.isBlank()) {
      Files.writeString(Path.of(path), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(root), StandardCharsets.UTF_8);
      System.out.println("AERE C1: " + cases.size() + " synthetic vectors and " + real.size() + " real anchors of 2800 ("
          + certified + " certified) written to " + path);
    }
    System.out.println("AERE C1 on the Besu-derived client: " + cases.size() + " synthetic vectors, " + wrong.size()
        + " not the label; " + real.size() + " real anchors, " + certified + " decide their parent");
  }

  // ------------------------------------------------------------------------------------------
  // the decision, as production computes it
  // ------------------------------------------------------------------------------------------

  private Optional<AereDecidedHead.Decided> decide(final Case k) {
    final Blockchain bc = mock(Blockchain.class);
    for (final BlockHeader h : k.held()) {
      when(bc.getBlockHeader(h.getHash())).thenReturn(Optional.of(h));
    }
    final long hHdr = k.hHdr();
    return new AereCertifiedDecision(
            k.config(), CODEC, registry(), h -> CODEC.decodeRaw(h.getExtraData()).getValidators(), a -> a >= hHdr, k.hEv())
        .decidedBy(bc, k.anchor());
  }

  /** The label written before the run, as a decided block of this vector. */
  private static Optional<AereDecidedHead.Decided> labelled(final Case k) {
    final BlockHeader a = k.anchor();
    if ("parent".equals(k.expected())) {
      return Optional.of(new AereDecidedHead.Decided(a.getNumber() - 1L, a.getParentHash()));
    }
    if ("grandparent".equals(k.expected())) {
      for (final BlockHeader h : k.held()) {
        if (h.getHash().equals(a.getParentHash())) {
          return Optional.of(new AereDecidedHead.Decided(h.getNumber() - 1L, h.getParentHash()));
        }
      }
      throw new IllegalStateException(k.id() + ": labelled grandparent but the parent is not held");
    }
    return Optional.empty();
  }

  // ------------------------------------------------------------------------------------------
  // fixture
  // ------------------------------------------------------------------------------------------

  private Case c(
      final String id,
      final PqAnchorConfig cfg,
      final long hHdr,
      final long hEv,
      final List<BlockHeader> held,
      final BlockHeader anchor,
      final String expected) {
    return new Case(id, cfg.chainId(), cfg, hHdr, hEv, held, anchor, expected);
  }

  private Case lapse(final String id, final PqAnchorConfig live, final long a, final String expected) {
    final BlockHeader grand = header(a - 2L, Hash.ZERO, validators, null, List.of(), List.of());
    final BlockHeader parent = header(a - 1L, grand.getHash(), validators, null, List.of(), List.of());
    final List<FalconSeal> seals = sealsOver(PqAnchorLapse.CHAIN_ID, parent, 0, 1, 2, 3);
    final BlockHeader anchor =
        header(a, parent.getHash(), validators, PqAnchor.anchorDigest(PqAnchorLapse.CHAIN_ID, a - 1L, parent.getHash().getBytes(), seals), seals, List.of());
    return new Case(id, PqAnchorLapse.CHAIN_ID, live, 0L, 0L, List.of(grand, parent), anchor, expected);
  }

  private List<FalconSeal> sealsOver(final long chain, final BlockHeader b, final int... indexes) {
    final Bytes32 message = PqAnchor.commitMessage(chain, b.getNumber(), b.getHash().getBytes());
    final List<FalconSeal> out = new ArrayList<>();
    for (final int i : indexes) {
      out.add(new FalconSeal(i, Bytes.wrap(SealSchemes.FALCON_512.sign(falconPrivate.get(i), message.toArray()).orElseThrow())));
    }
    return out;
  }

  /** A v1 anchor over p (sorted, its digest in vanityData). */
  private BlockHeader v1(final BlockHeader p, final int... indexes) {
    return anchorV1(p, sealsOver(CHAIN, p, indexes), true);
  }

  private BlockHeader anchorV1(final BlockHeader p, final List<FalconSeal> seals, final boolean sortAndDigest) {
    final List<FalconSeal> carried = sortAndDigest ? PqAnchor.sortedByIndex(seals) : seals;
    final Bytes32 vanity = sortAndDigest ? PqAnchor.anchorDigest(CHAIN, p.getNumber(), p.getHash().getBytes(), carried) : null;
    return header(p.getNumber() + 1L, p.getHash(), validators, vanity, carried, List.of());
  }

  /** A v2 (scheme-tagged) anchor over p whose rows are Falcon-512 seals. */
  private BlockHeader v2(final BlockHeader p, final int... indexes) {
    final List<SchemeSeal> rows = new ArrayList<>();
    for (final FalconSeal s : sealsOver(CHAIN, p, indexes)) {
      rows.add(new SchemeSeal(SealSchemes.FALCON_512.wireId(), s.getValidatorIndex(), s.getSignature()));
    }
    return header(p.getNumber() + 1L, p.getHash(), validators, null, List.of(), rows);
  }

  private BlockHeader header(
      final long number,
      final Hash parentHash,
      final List<Address> list,
      final Bytes32 vanity,
      final List<FalconSeal> falcon,
      final List<SchemeSeal> rows) {
    tag++;
    final BftExtraData extra =
        new BftExtraData(
            vanity != null ? vanity : Bytes32.leftPad(Bytes.ofUnsignedLong(tag)),
            List.of(),
            Optional.empty(),
            0,
            list,
            falcon,
            rows, BftExtraData.NO_CERTIFICATE_ROUND);
    return new BlockHeaderTestFixture()
        .number(number)
        .parentHash(parentHash)
        .difficulty(Difficulty.ONE)
        .extraData(CODEC.encode(extra))
        .timestamp(number)
        .coinbase(list.get(0))
        .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(CODEC))
        .buildHeader();
  }

  /** Index i bound to validator i (10 to an outsider, 11 to validator 0), verified with index i's key. */
  private PqSignerRegistry registry() {
    return new PqSignerRegistry() {
      @Override
      public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
        if (validatorIndex == OUTSIDER) {
          return outsider;
        }
        if (validatorIndex == SECOND_OF_ZERO) {
          return validators.get(0);
        }
        return validatorIndex >= 0 && validatorIndex < VALIDATORS ? validators.get(validatorIndex) : null;
      }

      @Override
      public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
        return addressForIndexAtHistoric(blockNumber, validatorIndex);
      }

      @Override
      public boolean verifyAtHistoric(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        return validatorIndex >= 0
            && validatorIndex <= SECOND_OF_ZERO
            && SealSchemes.FALCON_512.verifyRaw(falconPublic.get(validatorIndex), message.toArray(), signature.toArray());
      }

      @Override
      public boolean verifyAtOwnHead(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
      }
    };
  }

  /** The key set in the form the second client's loader reads (AereFalconRegistry.Load). */
  private ObjectNode registryJson() {
    final ObjectNode r = JSON.createObjectNode();
    r.put("count", SECOND_OF_ZERO + 1);
    r.put("chainId", CHAIN);
    r.put("bindHeight", 0);
    for (int i = 0; i <= SECOND_OF_ZERO; i++) {
      final Address bound = i == OUTSIDER ? outsider : i == SECOND_OF_ZERO ? validators.get(0) : validators.get(i);
      final ObjectNode row = r.putObject(Integer.toString(i));
      row.put("addr", bound.toHexString());
      row.put("pk", Bytes.wrap(falconPublic.get(i)).toHexString());
      row.put("alg", "falcon-512");
    }
    return r;
  }

  private ObjectNode caseJson(final Case k, final Optional<AereDecidedHead.Decided> got) {
    final ObjectNode o = JSON.createObjectNode();
    o.put("id", k.id());
    o.put("chainId", k.chainId());
    o.put("anchorBlock", k.config().anchorBlock());
    o.put("interval", k.config().intervalAt(k.anchor().getNumber()));
    o.put("k", k.config().minSealsAt(k.config().anchorBlock()));
    o.put("hHdr", k.hHdr());
    o.put("hEv", k.hEv());
    final ArrayNode held = o.putArray("held");
    for (final BlockHeader h : k.held()) {
      held.add(rpc(h));
    }
    o.set("anchor", rpc(k.anchor()));
    o.put("expected", k.expected());
    o.put("expectedNumber", got.map(AereDecidedHead.Decided::number).orElse(-1L));
    o.put("expectedHash", got.map(d -> d.hash().toHexString()).orElse(""));
    return o;
  }

  /** The header in the form a JSON-RPC node serves it (and the real corpus carries). */
  private static ObjectNode rpc(final BlockHeader h) {
    final ObjectNode b = JSON.createObjectNode();
    b.put("number", "0x" + Long.toHexString(h.getNumber()));
    b.put("hash", h.getHash().toHexString());
    b.put("parentHash", h.getParentHash().toHexString());
    b.put("sha3Uncles", h.getOmmersHash().toHexString());
    b.put("miner", h.getCoinbase().toHexString());
    b.put("stateRoot", h.getStateRoot().toHexString());
    b.put("transactionsRoot", h.getTransactionsRoot().toHexString());
    b.put("receiptsRoot", h.getReceiptsRoot().toHexString());
    b.put("logsBloom", h.getLogsBloom().toHexString());
    b.put("difficulty", "0x" + h.getDifficulty().toBigInteger().toString(16));
    b.put("gasLimit", "0x" + Long.toHexString(h.getGasLimit()));
    b.put("gasUsed", "0x" + Long.toHexString(h.getGasUsed()));
    b.put("timestamp", "0x" + Long.toHexString(h.getTimestamp()));
    b.put("extraData", h.getExtraData().toHexString());
    b.put("mixHash", h.getMixHash().toHexString());
    b.put("nonce", Bytes.ofUnsignedLong(h.getNonce()).toHexString());
    h.getBaseFee().ifPresent(f -> b.put("baseFeePerGas", f.toShortHexString()));
    h.getWithdrawalsRoot().ifPresent(w -> b.put("withdrawalsRoot", w.toHexString()));
    h.getBlobGasUsed().ifPresent(u -> b.put("blobGasUsed", "0x" + Long.toHexString(u)));
    h.getExcessBlobGas().ifPresent(x -> b.put("excessBlobGas", x.toShortHexString()));
    h.getParentBeaconBlockRoot().ifPresent(r -> b.put("parentBeaconBlockRoot", r.toHexString()));
    h.getRequestsHash().ifPresent(r -> b.put("requestsHash", r.toHexString()));
    final BlockHeader back = rpcHeader(b);
    assertThat(back.getHash()).as("control: the served form of header %s rebuilds to its own hash", h.getNumber()).isEqualTo(h.getHash());
    return b;
  }

  private static JsonNode realCorpus() throws Exception {
    try (InputStream in = AereC1DecisionVectorsTest.class.getResourceAsStream("/aere-d412/ancore-2800-diferential.json")) {
      assertThat(in).as("the real corpus of 2800").isNotNull();
      return JSON.readTree(in);
    }
  }

  private static long hexLong(final JsonNode b, final String field) {
    return Long.decode(b.path(field).asText());
  }

  /** The header as the chain served it (the parser of AereCertifiedDecisionRealAnchorsTest). */
  private static BlockHeader rpcHeader(final JsonNode b) {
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
