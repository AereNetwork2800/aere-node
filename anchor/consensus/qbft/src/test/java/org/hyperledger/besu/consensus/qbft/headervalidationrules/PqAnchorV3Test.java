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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.fail;

import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV2;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV3;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.consensus.qbft.core.validation.RoundChangePayloadValidator;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), step 3 (2026-10-01): the v3 certificate (PROIECT-1B 1.3, 1.4) on the Besu side, against the COMMON
 * vectors (classes VC, VD, and the per-round seals of VS, signed by a third implementation with synthetic keys):
 * the codec, D3, the form codes of R1 and R2 through the real rules, and the seal codes through {@link
 * PqAnchorV3#judgeSeals}, the function R2, the producer and decidedBy share. Every negative differs from an accepted
 * case in ONE field and asks for the CODE. The full rules on real anchors (VR) come from the rehearsal (steps 5, 7).
 */
public class PqAnchorV3Test {

  private static final String RES = "/aere-r1b/VECTORI-R1B.json";
  private static final QbftExtraDataCodec CODEC = new QbftExtraDataCodec();
  private static final byte FALCON = SealSchemes.FALCON_512.wireId();
  private static final byte SLH = SealSchemes.SLH_DSA_128S.wireId();

  private static JsonNode vectors() {
    try (InputStream in = PqAnchorV3Test.class.getResourceAsStream(RES)) {
      if (in == null) {
        fail("AERE-R1B-VECTORI: the resource " + RES + " is missing; the harness copies it, a run without it measures nothing");
      }
      return new ObjectMapper().readTree(in);
    } catch (final java.io.IOException e) {
      throw new IllegalStateException("AERE-R1B-VECTORI: " + e.getMessage(), e);
    }
  }

  private static List<SchemeSeal> rows(final JsonNode arr) {
    final List<SchemeSeal> out = new ArrayList<>();
    for (final JsonNode r : arr) {
      out.add(new SchemeSeal((byte) r.get("scheme").asInt(), r.get("index").asInt(), Bytes.fromHexString(r.get("signature").asText())));
    }
    return out;
  }

  /** extraData written by hand, with the certificate bytes as given, and an optional proposer seal after it. */
  private static Bytes extraWith(final Bytes certificate, final Optional<FalconSeal> proposerSeal) {
    final BytesValueRLPOutput o = new BytesValueRLPOutput();
    o.startList();
    o.writeBytes(Bytes32.ZERO);
    o.writeList(PqAnchorTestSupport.VALIDATORS, (a, rlp) -> rlp.writeBytes(a.getBytes()));
    o.writeEmptyList();
    o.writeIntScalar(0);
    o.writeEmptyList();
    o.writeRaw(certificate);
    proposerSeal.ifPresent(
        ps -> {
          o.startList();
          o.writeIntScalar(ps.getValidatorIndex());
          o.writeBytes(ps.getSignature());
          o.endList();
        });
    o.endList();
    return o.encoded();
  }

  @Test
  public void vcEveryValidVectorRoundTripsAndEveryInvalidOneIsRefusedWithV303() {
    final JsonNode vc = vectors().get("VC");
    assertThat(vc.size()).as("AERE-R1B-VC: the class is present").isEqualTo(25);
    int valid = 0;
    int refused = 0;
    for (final JsonNode x : vc) {
      final String id = x.get("id").asText();
      final Bytes bytes = Bytes.fromHexString(x.get("bytes").asText());
      if (x.get("valid").asBoolean()) {
        final PqAnchorV3.Certificate c = PqAnchorV3.decode(bytes);
        assertThat(c.round()).as("AERE-R1B-VC %s: round", id).isEqualTo(x.get("round").asInt());
        assertThat(c.seals()).as("AERE-R1B-VC %s: rows", id).isEqualTo(rows(x.get("rows")));
        assertThat(PqAnchorV3.encode(c)).as("AERE-R1B-VC %s: canonical re-encoding", id).isEqualTo(bytes);
        valid++;
      } else {
        assertThat(x.get("code").asText()).isEqualTo(PqAnchorV3.V3_03);
        assertThatThrownBy(() -> PqAnchorV3.decode(bytes))
            .as("AERE-R1B-VC %s: refused with the code", id)
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageStartingWith(PqAnchorV3.V3_03);
        refused++;
      }
    }
    assertThat(valid).isEqualTo(8);
    assertThat(refused).isEqualTo(17);
  }

  @Test
  public void vcInsideAHeaderTheCodecCarriesTheRoundBeforeTheProposerSealAndRefusesEveryInvalidForm() {
    final FalconSeal ps = new FalconSeal(2, PqAnchorTestSupport.signature(2, 9));
    for (final JsonNode x : vectors().get("VC")) {
      final String id = x.get("id").asText();
      final Bytes cert = Bytes.fromHexString(x.get("bytes").asText());
      for (final Optional<FalconSeal> seal : List.of(Optional.<FalconSeal>empty(), Optional.of(ps))) {
        final Bytes extra = extraWith(cert, seal);
        if (x.get("valid").asBoolean()) {
          final BftExtraData d = CODEC.decodeRaw(extra);
          assertThat(d.getCertificateRound()).as("AERE-R1B-VC %s: round in the header", id).hasValue(x.get("round").asInt());
          assertThat(d.getHybridSeals()).isEqualTo(rows(x.get("rows")));
          assertThat(d.getFalconSeals()).isEmpty();
          assertThat(d.getPqProposerSeal()).isEqualTo(seal);
          assertThat(CODEC.encode(d)).as("AERE-R1B-VC %s: the header round-trips", id).isEqualTo(extra);
          assertThat(CODEC.encode(d.withSeals(Collections.emptyList(), seal)))
              .as("AERE-R1B-VC %s: withSeals keeps the round (D-328)", id)
              .isEqualTo(extra);
        } else {
          assertThatThrownBy(() -> CODEC.decodeRaw(extra))
              .as("AERE-R1B-VC %s: the codec refuses it inside a header", id)
              .isInstanceOf(RuntimeException.class);
        }
      }
    }
    // an empty v3 is written even without a proposer seal: the slot is never omitted for a v3
    final BftExtraData empty =
        new BftExtraData(Bytes32.ZERO, List.of(), Optional.empty(), 0, PqAnchorTestSupport.VALIDATORS, List.of(), List.of(), 0);
    assertThat(CODEC.encode(empty)).isEqualTo(extraWith(Bytes.fromHexString("0xc30380c0"), Optional.empty()));
    assertThat(CODEC.decodeRaw(CODEC.encode(empty)).getCertificateRound()).hasValue(0);
    // and the v2 of the same rows still decodes as v2 (no round)
    final List<SchemeSeal> two = List.of(new SchemeSeal(FALCON, 0, Bytes.fromHexString("0xaaaaaaaa")));
    final BftExtraData v2 =
        new BftExtraData(Bytes32.ZERO, List.of(), Optional.empty(), 0, PqAnchorTestSupport.VALIDATORS, List.of(), two, BftExtraData.NO_CERTIFICATE_ROUND);
    assertThat(CODEC.decodeRaw(CODEC.encode(v2)).getCertificateRound()).isEmpty();
    assertThat(CODEC.decodeRaw(CODEC.encode(v2)).getHybridSeals()).isEqualTo(two);
  }

  @Test
  public void vdTheDigestDependsOnTheRoundAndDiffersFromV2() {
    final JsonNode vd = vectors().get("VD");
    assertThat(vd.size()).isEqualTo(6);
    for (final JsonNode x : vd) {
      final String id = x.get("id").asText();
      final long chain = x.get("chainId").asLong();
      final long p = x.get("parentNumber").asLong();
      final Bytes32 hp = Bytes32.fromHexString(x.get("parentHash").asText());
      if (x.has("certificate")) {
        final PqAnchorV3.Certificate c = PqAnchorV3.decode(Bytes.fromHexString(x.get("certificate").asText()));
        assertThat(PqAnchorV3.anchorDigestV3(chain, p, hp, c)).as("AERE-R1B-VD %s", id).isEqualTo(Bytes32.fromHexString(x.get("d3").asText()));
      } else {
        final List<SchemeSeal> v2 = PqAnchorV2.decode(Bytes.fromHexString(x.get("certificateV2").asText()));
        assertThat(PqAnchorV2.anchorDigestV2(chain, p, hp, v2)).as("AERE-R1B-VD %s (control D2)", id).isEqualTo(Bytes32.fromHexString(x.get("d2").asText()));
        final Bytes32 d3r0 = PqAnchorV3.anchorDigestV3(chain, p, hp, new PqAnchorV3.Certificate(0, v2));
        final Bytes32 d3r3 = PqAnchorV3.anchorDigestV3(chain, p, hp, new PqAnchorV3.Certificate(3, v2));
        assertThat(d3r0).isNotEqualTo(d3r3).isNotEqualTo(Bytes32.fromHexString(x.get("d2").asText()));
      }
    }
  }

  @Test
  public void maxRoundIsOneConstantAcrossTheStageFiveRuleAndTheRoundChangeCap() {
    assertThat(PqAnchorV3.MAX_ROUND).isEqualTo(PqHeaderSealRule.MAX_ROUND);
    assertThat(PqAnchorV3.MAX_ROUND).isGreaterThanOrEqualTo(RoundChangePayloadValidator.MAX_ALLOWED_ROUND);
  }

  @Test
  public void bftExtraDataKeepsTheV3Invariants() {
    final List<SchemeSeal> one = List.of(new SchemeSeal(FALCON, 0, Bytes.fromHexString("0xaa")));
    final List<FalconSeal> v1 = List.of(new FalconSeal(0, Bytes.fromHexString("0xaa")));
    assertThatThrownBy(() -> new BftExtraData(Bytes32.ZERO, List.of(), Optional.empty(), 0, List.of(), v1, List.of(), 0))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new BftExtraData(Bytes32.ZERO, List.of(), Optional.empty(), 0, List.of(), List.of(), List.of(), 3))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new BftExtraData(Bytes32.ZERO, List.of(), Optional.empty(), 0, List.of(), List.of(), one, 1025))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new BftExtraData(Bytes32.ZERO, List.of(), Optional.empty(), 0, List.of(), List.of(), one, -2))
        .isInstanceOf(IllegalArgumentException.class);
    final BftExtraData ok = new BftExtraData(Bytes32.ZERO, List.of(), Optional.empty(), 0, List.of(), List.of(), one, 7);
    assertThat(ok.getCertificateRound()).hasValue(7);
    assertThat(ok.withSeals(List.of(), Optional.empty()).getCertificateRound()).hasValue(7);
    assertThat(new BftExtraData(Bytes32.ZERO, List.of(), Optional.empty(), 0, List.of()).getCertificateRound()).isEmpty();
  }

  // ------------------------------------------------------------------------------------------------
  // R1 and R2 through the REAL rules: the form by height, both directions (01, 02), the digest (04)
  // ------------------------------------------------------------------------------------------------

  private static final long HR = 1_100L;

  private static PqAnchorConfig cfg() {
    return new PqAnchorConfig(PqAnchorTestSupport.CHAIN_ID, PqAnchorTestSupport.H, Map.of(PqAnchorTestSupport.H, 0), OptionalInt.empty(), false)
        .withAnchorV2Block(PqAnchorTestSupport.H)
        .withCommitRoundBlock(HR);
  }

  private static final List<SchemeSeal> ROWS =
      List.of(
          new SchemeSeal(FALCON, 0, PqAnchorTestSupport.signature(0, 0)),
          new SchemeSeal(FALCON, 2, PqAnchorTestSupport.signature(2, 0)));

  /** A header at a over parent, with the given certificate round (or none: v2) and the vanity it names. */
  private static BlockHeader header(final BlockHeader parent, final int round, final int digestRound) {
    final long a = parent.getNumber() + 1L;
    final Bytes32 vanity =
        digestRound < 0
            ? PqAnchorV2.anchorDigestV2(PqAnchorTestSupport.CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(), ROWS)
            : PqAnchorV3.anchorDigestV3(PqAnchorTestSupport.CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(), new PqAnchorV3.Certificate(digestRound, ROWS));
    final Bytes extra =
        CODEC.encode(new BftExtraData(vanity, List.of(), Optional.empty(), 0, PqAnchorTestSupport.VALIDATORS, List.of(), ROWS, round));
    return PqAnchorTestSupport.header(a, parent.getHash(), extra);
  }

  private static String r1Code(final BlockHeader h) {
    final BftExtraData d = CODEC.decodeRaw(h.getExtraData());
    final PqAnchorV3.Verdict v =
        PqAnchorV3.judgeForm(cfg().certificateFormAt(h.getNumber()), d.getCertificateRound(), d.getHybridSeals(), d.getVanityData(), PqAnchorTestSupport.CHAIN_ID, h.getNumber(), h.getParentHash().getBytes());
    return v.accepted() ? "accepted" : v.code();
  }

  @Test
  public void r1TheFormByHeightBothDirectionsAndTheDigest() {
    final PqAnchorDigestRule r1 = new PqAnchorDigestRule(cfg());
    final BlockHeader pAtHr = PqAnchorTestSupport.parentHeader(HR - 1L);
    final BlockHeader pBelow = PqAnchorTestSupport.parentHeader(HR - 51L);
    final BlockHeader honest = header(pAtHr, 3, 3);
    assertThat(r1Code(honest)).isEqualTo("accepted");
    assertThat(r1.validate(honest, pAtHr)).as("an honest v3 at H_r").isTrue();
    final BlockHeader otherRound = header(pAtHr, 3, 2);
    assertThat(r1Code(otherRound)).isEqualTo(PqAnchorV3.V3_04);
    assertThat(r1.validate(otherRound, pAtHr)).as("D3 of another round in the vanity").isFalse();
    final BlockHeader v2AtHr = header(pAtHr, BftExtraData.NO_CERTIFICATE_ROUND, -1);
    assertThat(r1Code(v2AtHr)).isEqualTo(PqAnchorV3.V3_02);
    assertThat(r1.validate(v2AtHr, pAtHr)).as("a v2 at H_r").isFalse();
    final BlockHeader v3Below = header(pBelow, 3, 3);
    assertThat(r1Code(v3Below)).isEqualTo(PqAnchorV3.V3_01);
    assertThat(r1.validate(v3Below, pBelow)).as("a v3 below H_r").isFalse();
    final BlockHeader v2Below = header(pBelow, BftExtraData.NO_CERTIFICATE_ROUND, -1);
    assertThat(r1Code(v2Below)).isEqualTo("accepted");
    assertThat(r1.validate(v2Below, pBelow)).as("control: the v2 below H_r is still accepted").isTrue();
    final BlockHeader v1AtHr =
        PqAnchorTestSupport.header(
            HR, pAtHr.getHash(),
            PqAnchorTestSupport.extraData(
                PqAnchor.anchorDigest(PqAnchorTestSupport.CHAIN_ID, HR - 1L, pAtHr.getHash().getBytes(), List.of(PqAnchorTestSupport.seal(0))),
                List.of(PqAnchorTestSupport.seal(0))));
    assertThat(r1Code(v1AtHr)).isEqualTo(PqAnchorV3.V3_02);
    assertThat(r1.validate(v1AtHr, pAtHr)).as("a v1 at H_r").isFalse();
    // without H_r the same honest v3 header is refused and the v2 accepted: below H_r nothing changes (L1)
    final PqAnchorDigestRule noHr =
        new PqAnchorDigestRule(
            new PqAnchorConfig(PqAnchorTestSupport.CHAIN_ID, PqAnchorTestSupport.H, Map.of(PqAnchorTestSupport.H, 0), OptionalInt.empty(), false)
                .withAnchorV2Block(PqAnchorTestSupport.H));
    assertThat(noHr.validate(honest, pAtHr)).isFalse();
    assertThat(noHr.validate(v2AtHr, pAtHr)).isTrue();
  }

  // ------------------------------------------------------------------------------------------------
  // The seal codes (05, 06, 07, 08) through judgeSeals, with the synthetic keys and per-round seals of VS
  // ------------------------------------------------------------------------------------------------

  private static class Keys implements PqAnchorV3.Signers {
    final Map<Integer, Address> members = new HashMap<>();
    final Map<Integer, byte[]> falcon = new HashMap<>();
    final Map<Integer, byte[]> slh = new HashMap<>();
    Collection<Address> set;

    @Override
    public Collection<Address> parentSet() {
      return set;
    }

    @Override
    public Address memberAt(final int index) {
      return members.get(index);
    }

    @Override
    public boolean verifyFalcon(final int index, final Bytes32 message, final Bytes signature) {
      final byte[] pk = falcon.get(index);
      return pk != null && SealSchemes.FALCON_512.verifyRaw(pk, message.toArray(), signature.toArray());
    }

    @Override
    public Optional<byte[]> extraKey(final int index, final SealScheme scheme) {
      return SealSchemes.SLH_DSA_128S.id().equals(scheme.id()) ? Optional.ofNullable(slh.get(index)) : Optional.empty();
    }
  }

  private static Keys keys(final JsonNode v) {
    final Keys k = new Keys();
    final List<Address> set = new ArrayList<>();
    for (final JsonNode key : v.get("keys")) {
      final int i = key.get("index").asInt();
      final Address a = Address.fromHexString(key.get("address").asText());
      k.members.put(i, a);
      set.add(a);
      k.falcon.put(i, Bytes.fromHexString(key.get("falcon-512").get("publicKeyRegistry").asText()).toArray());
      final JsonNode s = key.get("slh-dsa-sha2-128s");
      if (s != null && s.has("publicKey")) {
        k.slh.put(i, Bytes.fromHexString(s.get("publicKey").asText()).toArray());
      }
    }
    k.set = set;
    return k;
  }

  private static List<SchemeSeal> sortedCopy(final List<SchemeSeal> rows) {
    final List<SchemeSeal> sorted = new ArrayList<>(rows);
    sorted.sort(PqAnchorV2.CANONICAL);
    return sorted;
  }

  private static PqAnchorConfig vsCfg() {
    return new PqAnchorConfig(28001L, 64L, Map.of(64L, 0), OptionalInt.empty(), false).withAnchorV2Block(64L).withCommitRoundBlock(1000L);
  }

  private static String seals(final Keys k, final int round, final List<SchemeSeal> rows, final int kEff, final Set<String> named, final Set<String> required) {
    final List<SchemeSeal> sorted = new ArrayList<>(rows);
    sorted.sort(PqAnchorV2.CANONICAL);
    final PqAnchorV3.Verdict v =
        PqAnchorV3.judgeSeals(vsCfg(), 1001L, Bytes32.fromHexString("0x" + "33".repeat(32)), new PqAnchorV3.Certificate(round, sorted), kEff, named, required, k);
    return v.accepted() ? "accepted:" + v.falconMembers() : v.code();
  }

  @Test
  public void judgeSealsGivesTheCodeOfTheFirstFailureInTheFixedOrder() {
    final JsonNode v = vectors();
    final JsonNode vs = v.get("VS").get(0);
    assertThat(vs.get("n").asLong()).isEqualTo(1000L);
    final List<SchemeSeal> r0 = rows(vs.get("groups").get(0).get("rows"));
    final List<SchemeSeal> r2 = rows(vs.get("groups").get(1).get("rows"));
    assertThat(vs.get("groups").get(0).get("round").asInt()).isEqualTo(0);
    assertThat(vs.get("groups").get(1).get("round").asInt()).isEqualTo(2);
    final Keys k = keys(v);
    final String slh = SealSchemes.SLH_DSA_128S.id();
    // positive control of the METHOD: a Falcon row of round 0 verifies over M_0 and not over M_2
    final Bytes32 hash = Bytes32.fromHexString("0x" + "33".repeat(32));
    final SchemeSeal f0 = r0.stream().filter(s -> s.getSchemeWireId() == FALCON && s.getValidatorIndex() == 0).findFirst().orElseThrow();
    assertThat(k.verifyFalcon(0, PqAnchor.commitMessageRound(28001L, 1000L, 0, hash), f0.getSignature())).isTrue();
    assertThat(k.verifyFalcon(0, PqAnchor.commitMessageRound(28001L, 1000L, 2, hash), f0.getSignature())).isFalse();

    // accepted: round 0, two Falcon members, its SLH seal over the same M_0
    assertThat(seals(k, 0, r0, 2, Set.of(slh), Set.of())).isEqualTo("accepted:2");
    assertThat(seals(k, 0, r0, 1, Set.of(slh), Set.of(slh))).isEqualTo("accepted:2");
    assertThat(seals(k, 2, r2, 2, Set.of(slh), Set.of())).as("round 2 with its own seals").isEqualTo("accepted:2");
    assertThat(seals(k, 2, r2, 1, Set.of(slh), Set.of(slh))).as("round 2, its one SLH seal required at K=1").isEqualTo("accepted:2");
    // 05: below K, and a required scheme below K
    assertThat(seals(k, 0, r0, 3, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_05);
    assertThat(seals(k, 0, r0, 2, Set.of(slh), Set.of(slh))).isEqualTo(PqAnchorV3.V3_05);
    // 07: the seals of round 0 under a certificate that names round 2; a mix of the two rounds
    assertThat(seals(k, 2, r0, 2, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_07);
    final List<SchemeSeal> mixed = List.of(r0.get(0), r2.stream().filter(s -> s.getSchemeWireId() == FALCON && s.getValidatorIndex() == 1).findFirst().orElseThrow());
    assertThat(seals(k, 0, mixed, 2, Set.of(slh), Set.of())).as("a seal of round 2 in a round-0 certificate").isEqualTo(PqAnchorV3.V3_07);
    // 06: unbound, a non-member, two indices on one member, an unresolvable set, no key for the extra
    final Keys unbound = keys(v);
    unbound.members.remove(2);
    assertThat(seals(unbound, 0, r0, 2, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_06);
    final Keys outsider = keys(v);
    outsider.set = List.of(outsider.members.get(0), outsider.members.get(1), outsider.members.get(3));
    assertThat(seals(outsider, 0, r0, 2, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_06);
    final Keys twice = keys(v);
    twice.members.put(2, twice.members.get(0));
    assertThat(seals(twice, 0, r0, 2, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_06);
    final Keys noSet = keys(v);
    noSet.set = List.of();
    assertThat(seals(noSet, 0, r0, 2, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_06);
    final Keys noSlhKey = keys(v);
    noSlhKey.slh.clear();
    assertThat(seals(noSlhKey, 0, r0, 2, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_06);
    // 08: an extra of a scheme not named, an extra without the Falcon of its index
    assertThat(seals(k, 0, r0, 2, Set.of(), Set.of())).isEqualTo(PqAnchorV3.V3_08);
    final List<SchemeSeal> noFalconZero = r0.stream().filter(s -> !(s.getSchemeWireId() == FALCON && s.getValidatorIndex() == 0)).toList();
    assertThat(seals(k, 0, noFalconZero, 1, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_08);
    // 07 for an extra: the round-0 SLH seal of index 0 with one byte changed, beside valid Falcon seals
    final List<SchemeSeal> badExtra = new ArrayList<>();
    for (final SchemeSeal s : r0) {
      if (s.getSchemeWireId() == SLH) {
        final byte[] sig = s.getSignature().toArray();
        sig[100] ^= 1;
        badExtra.add(new SchemeSeal(SLH, s.getValidatorIndex(), Bytes.wrap(sig)));
      } else {
        badExtra.add(s);
      }
    }
    assertThat(seals(k, 0, badExtra, 2, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_07);
    // the order is fixed, Falcon rows before extras: an unbound Falcon index (06) AND a bad extra (07) give 06
    final Keys unboundAndBadExtra = keys(v);
    unboundAndBadExtra.members.remove(2);
    assertThat(seals(unboundAndBadExtra, 0, badExtra, 2, Set.of(slh), Set.of()))
        .as("the Falcon rows are judged before the extras")
        .isEqualTo(PqAnchorV3.V3_06);
    // and the count before any row: 2 Falcon of K = 3 with an unbound index gives 05, not 06
    assertThat(seals(unboundAndBadExtra, 0, r0, 3, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_05);
    // TOTAL (H11): a door that throws gives the code of what it was asked, never an exception out of the judge
    final Keys throwing =
        new Keys() {
          @Override
          public Collection<Address> parentSet() {
            throw new IllegalStateException("AERE-R1B-PROBA: the set cannot be read");
          }
        };
    throwing.members.putAll(k.members);
    throwing.falcon.putAll(k.falcon);
    throwing.slh.putAll(k.slh);
    assertThat(seals(throwing, 0, r0, 2, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_06);
    final Keys throwingMember =
        new Keys() {
          @Override
          public Address memberAt(final int index) {
            throw new IllegalStateException("AERE-R1B-PROBA: no binding at this height");
          }
        };
    throwingMember.set = k.set;
    assertThat(seals(throwingMember, 0, r0, 2, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_06);
    // the precondition: over a parent that is NOT round-bound (H_r unset) the judge refuses by name (01) instead of
    // judging the seals over COMMIT-1
    final PqAnchorV3.Verdict roundFree =
        PqAnchorV3.judgeSeals(
            new PqAnchorConfig(28001L, 64L, Map.of(64L, 0), OptionalInt.empty(), false).withAnchorV2Block(64L),
            1001L,
            hash,
            new PqAnchorV3.Certificate(0, sortedCopy(r0)),
            2,
            Set.of(slh),
            Set.of(),
            k);
    assertThat(roundFree.code()).isEqualTo(PqAnchorV3.V3_01);
    // H5: the empty certificate is valid only at K_eff = 0, and proves nothing (0 members)
    assertThat(seals(k, 0, List.of(), 0, Set.of(slh), Set.of())).isEqualTo("accepted:0");
    assertThat(seals(k, 0, List.of(), 1, Set.of(slh), Set.of())).isEqualTo(PqAnchorV3.V3_05);
  }
}
