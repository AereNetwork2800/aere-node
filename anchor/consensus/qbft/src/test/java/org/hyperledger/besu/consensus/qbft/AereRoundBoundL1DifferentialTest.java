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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.AereCertifiedDecision;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.HybridSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqSealStore;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorDigestRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorSealsRule;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.BlobGas;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.LogsBloomFilter;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.chain.Blockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;

import java.io.InputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.quality.Strictness;

/**
 * AERE 1(b), D-470, pasul 5 (2026-10-02): THE L1 DIFFERENTIAL ON REAL ANCHORS OF 2800 (project 5.6, marker AERE-R1B-L1). Below H_r
 * nothing changes, byte for byte: the 1(b) code with H_r UNSET (A) and with H_r set in the FUTURE (B, above every anchor of the
 * corpus) must give the same answer on every real pair [parent, anchor] of 2800 on the laptop (ancore-2800-diferential.json, the
 * corpus of 1(a): v1 from 13,1 million, v2 hybrid at 20,4 million), with the configuration of the fleet (H = 13.014.000, K
 * 0/3/6, grid 32 then 128 from 17.225.968, v2 from 17.047.600) and the Falcon keys of the three published 2800 epochs:
 *
 * <ul>
 *   <li>the commit seal form and the certificate form at every height of the corpus;
 *   <li>the message a seal over the parent signs, for several rounds (COMMIT-1: the round ignored);
 *   <li>the verdicts of R1 and R2 (the real rules, a real context with the parent's set, the real keys);
 *   <li>the decision of the anchor below H_hdr (the parent) and from H_hdr (the branch that COUNTS verified seals);
 *   <li>the seal store: one record per block, the round ignored, and the SEALSTORE-1 head file written and restored as a node
 *       does at startup.
 * </ul>
 *
 * <p>Controls: every header rebuilds to the chain's hash; every real Falcon seal outside window E verifies with the key of its
 * epoch; R1 and R2 accept EVERY real anchor (the fleet did), the 20 hybrid v2 ones included, with the fleet's hybrid support as a
 * reader runs it; the counting branch and the file restore actually ran.
 *
 * <p>What this probe compares is A against B in the 1(b) code: "setting H_r in the future changes nothing below it". The
 * comparison AGAINST TODAY'S BINARY (review of step 5, point 2) is the judge AereL1Judecator (d412-reparatie/r1b), compiled once
 * against the fleet's distribution (wt1b675449) and once against the 1(b) distribution, in the dist5 mode of the harness: the
 * same answers, byte for byte, from the fleet with A, from 1(b) with A and from 1(b) with B.
 *
 * <p>CE NU MASOARA: 1000 + 1000 anchors (the corpus holds what the probe prints; the rest needs an extraction from a host);
 * 28001 (no v1/v2 corpus of it on the laptop); the producer's output on the recorded seals, SEALWINDOW-1 and the AIP-21 answer
 * on real data. The plantation diferenta-sub-hr (round-bound wherever H_r is set) must make this probe RED.
 */
public class AereRoundBoundL1DifferentialTest {

  private static final String DIR = "/aere-d412/";
  private static final QbftExtraDataCodec CODEC = new QbftExtraDataCodec();
  private static final long CHAIN = 2800L;
  private static final long H = 13_014_000L;
  private static final long V2 = 17_047_600L;
  private static final long HR_FUTURE = 30_000_112L;
  private static final PqAnchorConfig A =
      new PqAnchorConfig(
              CHAIN,
              H,
              Map.of(H, 0, 13_034_000L, 3, 14_961_456L, 6),
              OptionalInt.empty(),
              false,
              OptionalInt.empty(),
              OptionalInt.of(32))
          .withAnchorIntervalSchedule(Map.of(17_225_968L, 128))
          .withAnchorV2Block(V2);
  private static final PqAnchorConfig B = A.withCommitRoundBlock(HR_FUTURE);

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

  @TempDir Path tmp;

  /**
   * The hybrid support of the fleet as a READER runs it (aere.pq.schemeSchedule and aere.pq.hybridRegistry of 2800), so R2
   * judges the 20 hybrid v2 anchors of the corpus as the fleet did. Review of step 5, point 3: without
   * it R2 refused all 20 (no scheme named for their SLH-DSA rows) and the differential compared two refusals of the fixture.
   */
  @BeforeEach
  public void armHybridAsTheFleet() throws Exception {
    final URL hib = AereRoundBoundL1DifferentialTest.class.getResource(DIR + "2800-hibrid-10.properties");
    assertThat(hib).as("resource 2800-hibrid-10.properties").isNotNull();
    System.setProperty(HybridSealSupport.PROPERTY_SCHEDULE, "17047568:falcon-512+slh-dsa-sha2-128s");
    System.setProperty(HybridSealSupport.PROPERTY_REGISTRY, Path.of(hib.toURI()).toString());
    // NOT aere.pq.hybrid.attachBlock: that arms EMISSION and asks for this node's own hybrid keys (a validator's), while the
    // rules here are the ones every reader runs (measured 2026-10-02: with it, R2 threw HYBRID-CONF-04 on all 20 v2 anchors)
    HybridSealSupport.resetForTesting();
  }

  @AfterEach
  public void disarm() {
    PqAnchorProducer.useConfigForTesting(null);
    PqSealCache.instance().disablePersistence();
    PqSealCache.instance().clear();
    System.clearProperty(HybridSealSupport.PROPERTY_SCHEDULE);
    System.clearProperty(HybridSealSupport.PROPERTY_REGISTRY);
    System.clearProperty(HybridSealSupport.PROPERTY_ATTACH_BLOCK);
    HybridSealSupport.resetForTesting();
  }

  private static JsonNode json(final String name) throws Exception {
    try (InputStream in = AereRoundBoundL1DifferentialTest.class.getResourceAsStream(DIR + name)) {
      assertThat(in).as("resource %s", name).isNotNull();
      return new ObjectMapper().readTree(in);
    }
  }

  private static List<Pair> pairs() throws Exception {
    final List<Pair> out = new ArrayList<>();
    for (final JsonNode v : json("ancore-2800-diferential.json").path("vectori")) {
      final JsonNode b = v.path("blocks");
      out.add(new Pair(v.path("id").asText(), header(b.get(0)), header(b.get(1))));
    }
    return out;
  }

  /**
   * The three published Falcon epochs of 2800 (registry.history of the fleet: manifest-13014000, registru-v2-13600000, then the
   * epoch of ten from 18.082.816): index to {address, Falcon key}, chosen by the height of the parent. First run of this probe
   * (2026-10-02 23:47Z) had only the two JSON manifests: 309 of 358 real seals verified, the 49 others were the seals of the
   * epoch of nine (13,6 to 18,08 million) judged with the keys of seven. The control below is what showed it.
   */
  private static final Map<String, Map<Integer, String[]>> EPOCHS = new HashMap<>();

  private static Map<Integer, String[]> keysAt(final long parentHeight) throws Exception {
    final String name =
        parentHeight < 13_600_000L
            ? "2800-manifest-13014000.json"
            : parentHeight < 18_082_816L ? "2800-registru-v2-13600000.properties" : "2800-manifest-18082816.json";
    if (!EPOCHS.containsKey(name)) {
      final Map<Integer, String[]> keys = new HashMap<>();
      if (name.endsWith(".json")) {
        final JsonNode m = json(name);
        for (int i = 0; i < m.path("count").asInt(); i++) {
          final JsonNode e = m.path(Integer.toString(i));
          keys.put(i, new String[] {e.path("addr").asText(), e.path("pk").asText()});
        }
      } else {
        final java.util.Properties p = new java.util.Properties();
        try (InputStream in = AereRoundBoundL1DifferentialTest.class.getResourceAsStream(DIR + name)) {
          assertThat(in).as("resource %s", name).isNotNull();
          p.load(in);
        }
        for (int i = 0; i < Integer.parseInt(p.getProperty("count").trim()); i++) {
          keys.put(i, new String[] {p.getProperty(i + ".addr").trim(), p.getProperty(Integer.toString(i)).trim()});
        }
      }
      EPOCHS.put(name, keys);
    }
    return EPOCHS.get(name);
  }

  private static PqSignerRegistry registry() {
    return new PqSignerRegistry() {
      @Override
      public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
        try {
          final String[] e = keysAt(blockNumber).get(validatorIndex);
          return e == null ? null : Address.fromHexString(e[0]);
        } catch (final Exception ex) {
          return null;
        }
      }

      @Override
      public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
        return addressForIndexAtHistoric(blockNumber, validatorIndex);
      }

      @Override
      public boolean verifyAtHistoric(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        try {
          final String[] e = keysAt(blockNumber).get(validatorIndex);
          return e != null
              && SealSchemes.FALCON_512.verifyRaw(
                  Bytes.fromHexString(e[1]).toArrayUnsafe(), message.toArray(), signature.toArray());
        } catch (final Exception ex) {
          return false;
        }
      }

      @Override
      public boolean verifyAtOwnHead(
          final long blockNumber, final int validatorIndex, final Bytes message, final Bytes signature) {
        return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
      }
    };
  }

  private static ProtocolContext context(final Collection<Address> set) {
    final ValidatorProvider vp = mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(vp.getValidatorsForBlock(any())).thenReturn(set);
    when(vp.getValidatorsAfterBlock(any())).thenReturn(set);
    final BftContext bft = mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bft.getValidatorProvider()).thenReturn(vp);
    when(bft.as(any())).thenReturn(bft);
    return new ProtocolContext.Builder().withConsensusContext(bft).build();
  }

  /** Every Falcon seal an anchor carries: the v1 list and the Falcon rows of the v2 list. */
  private static List<FalconSeal> falconSeals(final BlockHeader anchor) {
    final BftExtraData extra = CODEC.decodeRaw(anchor.getExtraData());
    final List<FalconSeal> out = new ArrayList<>(extra.getFalconSeals());
    for (final SchemeSeal s : extra.getHybridSeals()) {
      if (s.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
        out.add(new FalconSeal(s.getValidatorIndex(), s.getSignature()));
      }
    }
    return out;
  }

  // ------------------------------------------------------------------------------------------
  // controls: the corpus and the configuration can show a difference
  // ------------------------------------------------------------------------------------------

  @Test
  public void controlTheCorpusRebuildsTheConfigurationIsTheFleetsAndTheRealSealsVerify() throws Exception {
    final List<Pair> pairs = pairs();
    assertThat(pairs).as("control: the corpus is not empty").isNotEmpty();
    long maxAnchor = 0L;
    int seals = 0;
    int verified = 0;
    int windowE = 0;
    for (final Pair p : pairs) {
      // window E of 2800 (10 Aug, "reguli-oprite"): the anchor rules were OFF on the nodes and the certificate is the LEGACY per-block
      // one, over the block's own commit digest at its round, not COMMIT-1 of the parent (AereD412RealHeadersTest). Second run of
      // this probe (2026-10-01 23:54Z): exactly its 31 seals were the ones not verifying over COMMIT-1. They stay in the
      // differential (A and B must agree on them too) and are counted apart here.
      if (p.id.contains("reguli-oprite")) {
        windowE += falconSeals(p.anchor).size();
        maxAnchor = Math.max(maxAnchor, p.anchor.getNumber());
        continue;
      }
      assertThat(p.anchor.getParentHash()).as("%s: the anchor is the parent's child", p.id).isEqualTo(p.parent.getHash());
      assertThat(A.anchorAppliesAt(p.anchor.getNumber()))
          .as("%s: control, the configuration of the fleet puts an anchor at %s", p.id, p.anchor.getNumber())
          .isTrue();
      maxAnchor = Math.max(maxAnchor, p.anchor.getNumber());
      final long np = p.parent.getNumber();
      final Bytes32 m = PqAnchor.commitMessage(CHAIN, np, p.parent.getHash().getBytes());
      for (final FalconSeal s : falconSeals(p.anchor)) {
        seals++;
        if (registry().verifyAtHistoric(np, s.getValidatorIndex(), m, s.getSignature())) {
          verified++;
        }
      }
    }
    assertThat(B.commitRoundBlock()).as("control: H_r of B").isEqualTo(HR_FUTURE);
    assertThat(A.anchorAppliesAt(HR_FUTURE)).as("control: H_r of B is an anchor height of the fleet's grid").isTrue();
    assertThat(HR_FUTURE).as("control: H_r of B is above every anchor of the corpus").isGreaterThan(maxAnchor + 1L);
    assertThat(seals).as("control: the corpus carries Falcon seals").isGreaterThan(0);
    assertThat(verified)
        .as(
            "control of the method: every real Falcon seal outside window E verifies over COMMIT-1 of its parent with the key of"
                + " its epoch")
        .isEqualTo(seals);
    assertThat(windowE).as("control: the corpus carries window E (rules off), judged in the differential too").isGreaterThan(0);
    System.out.println(
        "AERE-R1B-L1 control: " + pairs.size() + " real anchors of 2800, " + seals + " Falcon seals outside window E, "
            + verified + " verify; window E " + windowE + " legacy seals");
  }

  // ------------------------------------------------------------------------------------------
  // the differential
  // ------------------------------------------------------------------------------------------

  @Test
  public void belowHrSettingHrInTheFutureChangesNothingOnAnyRealAnchorOf2800() throws Exception {
    final List<Pair> pairs = pairs();
    final List<String> divergent = new ArrayList<>();
    final PqSignerRegistry registry = registry();
    final Blockchain chain = mock(Blockchain.class);
    int r1Accepted = 0;
    int r2Accepted = 0;
    int decided = 0;
    int counted = 0;
    int restored = 0;
    for (final Pair p : pairs) {
      final long np = p.parent.getNumber();
      final long a = p.anchor.getNumber();
      final Bytes ph = p.parent.getHash().getBytes();
      final Collection<Address> set = CODEC.decodeRaw(p.parent.getExtraData()).getValidators();
      // the counting branch reads the parent from the chain (its number and its parent hash)
      when(chain.getBlockHeader(p.parent.getHash())).thenReturn(Optional.of(p.parent));
      final Map<String, Object> answers = new HashMap<>();
      for (final PqAnchorConfig cfg : List.of(A, B)) {
        PqAnchorProducer.useConfigForTesting(cfg);
        final String k = cfg == A ? "A" : "B";
        answers.put(k + ".form-commit", PqAnchorProducer.commitSealFormAt(cfg, np));
        answers.put(k + ".form-certificate", cfg.certificateFormAt(a));
        for (final int r : new int[] {0, 1, 3, 1024}) {
          answers.put(k + ".message-" + r, PqAnchorProducer.anchorSealMessage(cfg, np, ph, r));
        }
        answers.put(k + ".r1", new PqAnchorDigestRule(cfg).validate(p.anchor, p.parent));
        answers.put(k + ".r2", new PqAnchorSealsRule(cfg, registry).validate(p.anchor, p.parent, context(set)));
        final Optional<AereDecidedHead.Decided> d =
            new AereCertifiedDecision(cfg, CODEC, registry, h -> set, h -> false, Long.MAX_VALUE).decidedBy(chain, p.anchor);
        answers.put(k + ".decision", d);
        // review of step 5, point 4: the branch that COUNTS seals (from H_hdr, H_ev = 0, the regime of 28001 below H_r): the
        // verified members of the round-free certificate over COMMIT-1 of the parent, with the real keys
        final Optional<AereDecidedHead.Decided> dc =
            new AereCertifiedDecision(cfg, CODEC, registry, h -> set, h -> true, 0L).decidedBy(chain, p.anchor);
        answers.put(k + ".decision-counted", dc);
        final List<FalconSeal> seals = falconSeals(p.anchor);
        PqSealCache.instance().clear();
        PqSealCache.instance().record(np, p.parent.getHash(), 3, seals);
        answers.put(k + ".store-rounds", PqSealCache.instance().roundsFor(np, p.parent.getHash()).keySet().toString());
        answers.put(k + ".store-round0", PqSealCache.instance().sealsFor(np, p.parent.getHash(), 0).size());
        // and the head FILE below H_r: SEALSTORE-1 written as a node writes it, restored as a node restores it at startup
        final Path data = tmp.resolve(k + "-" + a);
        Files.createDirectories(data);
        PqSealStore.writeAtomically(PqSealStore.fileIn(data), PqSealStore.encode(CHAIN, np, ph, seals));
        PqSealCache.instance().clear();
        PqSealCache.instance().enablePersistence(data, CHAIN);
        answers.put(k + ".file-restored", PqSealCache.instance().restoreFromDisk(np, p.parent.getHash(), registry));
        answers.put(k + ".file-round0", PqSealCache.instance().sealsFor(np, p.parent.getHash(), 0).toString());
        PqSealCache.instance().disablePersistence();
        PqSealCache.instance().clear();
      }
      for (final String field :
          List.of(
              "form-commit", "form-certificate", "message-0", "message-1", "message-3", "message-1024", "r1", "r2",
              "decision", "decision-counted", "store-rounds", "store-round0", "file-restored", "file-round0")) {
        if (!answers.get("A." + field).equals(answers.get("B." + field))) {
          divergent.add(p.id + " " + field + ": A " + answers.get("A." + field) + ", B " + answers.get("B." + field));
        }
      }
      if (Boolean.TRUE.equals(answers.get("A.r1"))) {
        r1Accepted++;
      }
      if (Boolean.TRUE.equals(answers.get("A.r2"))) {
        r2Accepted++;
      }
      if (((Optional<?>) answers.get("A.decision")).isPresent()) {
        decided++;
      }
      if (((Optional<?>) answers.get("A.decision-counted")).isPresent()) {
        counted++;
      }
      if ((Integer) answers.get("A.file-restored") > 0) {
        restored++;
      }
    }
    PqAnchorProducer.useConfigForTesting(null);
    System.out.println(
        "AERE-R1B-L1: " + pairs.size() + " real anchors of 2800, R1 accepts " + r1Accepted + ", R2 accepts " + r2Accepted
            + ", decided " + decided + ", decided by counting " + counted + ", head file restored " + restored
            + " (A); divergences A/B " + divergent.size());
    assertThat(divergent)
        .as("AERE-R1B-L1: with H_r in the future nothing below it changes, on %s real anchors", pairs.size())
        .isEmpty();
    // controls (review of step 5, point 3): the fleet accepted every one of these anchors, so R1 and R2 must accept all of them
    // here too, with the fleet's configuration; otherwise the differential compares refusals of the fixture
    assertThat(r1Accepted).as("control: R1 accepts every real anchor").isEqualTo(pairs.size());
    assertThat(r2Accepted).as("control: R2 accepts every real anchor, the 20 hybrid v2 ones included").isEqualTo(pairs.size());
    assertThat(counted).as("control: the counting branch decides on real anchors (it ran)").isGreaterThan(0);
    assertThat(restored).as("control: the SEALSTORE-1 head file restores on real anchors (it ran)").isGreaterThan(0);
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
