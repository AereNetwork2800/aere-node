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
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorNotReadyException;
import org.hyperledger.besu.consensus.common.bft.PqRegistryHash;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqV2Fixture;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconSigner;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.quality.Strictness;

/**
 * AERE 1(b), D-470, pasul 4 (2026-10-01): the PENDING seals of a round r &gt; 0 (D-339 / D-227: Commits heard without the
 * proposal, held under the digest they name) are moved under their round by the producer of the next anchor, which
 * rebuilds the parent's digest at each round from its header with the chain's QBFT codec, and then make the certificate.
 * The review of step 4 found this drive untested: the store's own probe fed it a fake digest function. Here the parent is
 * a real QBFT header, the Commit's digest is the one a Commit of round 2 names (the header at round 2, committed-seal
 * form), and the codec is the production one. Pairs: without the codec installed nothing resolves and the proposer is
 * not ready; a pending entry that names the on-chain hash under round 2 is not this block's round-2 digest and stays.
 */
public class AereProducerPendingRoundTest {

  private static final long CHAIN_ID = 220_891L;
  private static final long H = 1_000L;
  private static final long V2 = 1_005L;
  private static final long HR = 1_100L;
  private static final int N = 10;
  private static final int Q = 7;

  @TempDir private Path tmp;

  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();
  private final List<FalconPrivateKeyParameters> keys = new ArrayList<>();
  private final List<Address> validators = new ArrayList<>();

  @BeforeEach
  void setUp() throws Exception {
    final KeccakDigest kd = new KeccakDigest(256);
    final StringBuilder manifest = new StringBuilder();
    manifest.append("{\"config\":{\"aereFalconRegistry\":{").append(PqV2Fixture.manifestHeader(N, CHAIN_ID, H));
    for (int i = 0; i < N; i++) {
      keys.add(PqV2Fixture.privateKey(i));
      validators.add(PqV2Fixture.address(i));
      final byte[] row = PqV2Fixture.anchorPreimageRow(i);
      kd.update(row, 0, row.length);
      manifest.append(',').append(PqV2Fixture.manifestEntry(i, N, CHAIN_ID, H));
    }
    manifest
        .append("}},\"alloc\":{\"0000000000000000000000000000000000000fa1\":{\"storage\":{\"0x")
        .append("0".repeat(64))
        .append("\":\"0x");
    final byte[] anchoredHash = new byte[32];
    kd.doFinal(anchoredHash, 0);
    manifest.append(Bytes.wrap(anchoredHash).toUnprefixedHexString()).append("\"}}}}");
    final Path genesis = tmp.resolve("genesis-registry.json");
    Files.writeString(genesis, manifest.toString());
    System.setProperty("aere.falcon.genesis", genesis.toAbsolutePath().toString());
    System.setProperty("aere.falcon.attachBlock", Long.toString(H - 100L));
    resetFalconSingleton();
    final PqRegistryHash.Registry held = PqRegistryHash.loadAuto(genesis);
    String hash = PqRegistryHash.hashFor(held, CHAIN_ID);
    if (!hash.startsWith("0x")) {
      hash = "0x" + hash;
    }
    final Path schedule = tmp.resolve("genesis-schedule.json");
    Files.writeString(schedule, "{\"config\":{\"pqRegistryHash\":[{\"block\":" + H + ",\"hash\":\"" + hash + "\"}]}}");
    FalconSealSupport.instance()
        .verifyRegistryBindingOrAbort(0L, CHAIN_ID, PqRegistryHash.loadScheduleFromGenesis(schedule));
    PqSealCache.instance().clear();
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(CHAIN_ID, H, Map.of(H, Q), OptionalInt.empty(), false, OptionalInt.empty(), OptionalInt.empty(), V2)
            .withCommitRoundBlock(HR));
  }

  @AfterEach
  void tearDown() throws Exception {
    PqAnchorProducer.useExtraDataCodec(null);
    PqAnchorProducer.useConfigForTesting(null);
    PqSealCache.instance().clear();
    System.clearProperty("aere.falcon.genesis");
    System.clearProperty("aere.falcon.attachBlock");
    resetFalconSingleton();
  }

  @Test
  void theProducerMovesThePendingSealsOfRoundTwoUnderItAndCertifiesThatRound() {
    PqAnchorProducer.useExtraDataCodec(codec);
    final BlockHeader parent = parentAt(HR + 49L);
    final Hash digestAtTwo = digestAt(parent, 2);
    assertThat(digestAtTwo).as("control: the round-2 digest is not the on-chain hash").isNotEqualTo(parent.getHash());
    PqSealCache.instance()
        .recordPendingRound(parent.getNumber(), digestAtTwo, 2, validators.get(0), sealsOver(parent, 2, 0, Q), List.of());
    final BftExtraData produced = PqAnchorProducer.apply(base(), parent, contextWith(validators));
    assertThat(produced.getCertificateRound()).hasValue(2);
    assertThat(produced.getHybridSeals()).hasSize(Q);
    assertThat(PqSealCache.instance().pendingCount()).isZero();
  }

  @Test
  void withoutTheCodecNothingResolvesAndTheProposerIsNotReady() {
    final BlockHeader parent = parentAt(HR + 49L);
    PqSealCache.instance()
        .recordPendingRound(
            parent.getNumber(), digestAt(parent, 2), 2, validators.get(0), sealsOver(parent, 2, 0, Q), List.of());
    assertThatThrownBy(() -> PqAnchorProducer.apply(base(), parent, contextWith(validators)))
        .isInstanceOf(PqAnchorNotReadyException.class);
    assertThat(PqSealCache.instance().pendingCount()).isEqualTo(1);
  }

  @Test
  void aPendingEntryThatNamesTheOnchainHashUnderRoundTwoStays() {
    PqAnchorProducer.useExtraDataCodec(codec);
    final BlockHeader parent = parentAt(HR + 49L);
    PqSealCache.instance()
        .recordPendingRound(parent.getNumber(), parent.getHash(), 2, validators.get(0), sealsOver(parent, 2, 0, Q), List.of());
    assertThatThrownBy(() -> PqAnchorProducer.apply(base(), parent, contextWith(validators)))
        .isInstanceOf(PqAnchorNotReadyException.class);
    assertThat(PqSealCache.instance().pendingCount())
        .as("the on-chain hash is the round-0 digest, never the round-2 one: the entry is not this block's")
        .isEqualTo(1);
  }

  // ------------------------------------------------------------------------------------------------------------------

  /** A stored QBFT header (round 0, on-chain header functions), as the chain holds the anchor's parent. */
  private BlockHeader parentAt(final long number) {
    final BftExtraData extra =
        new BftExtraData(Bytes32.leftPad(Bytes.of(0x77)), List.of(), Optional.empty(), 0, validators);
    return new BlockHeaderTestFixture()
        .number(number)
        .extraData(codec.encode(extra))
        .coinbase(validators.get(0))
        .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(codec))
        .buildHeader();
  }

  /** The digest a Commit of round r names for this block: its header at round r, committed-seal form. */
  private Hash digestAt(final BlockHeader parent, final int round) {
    return new BftBlockInterface(codec)
        .replaceRoundInBlock(new Block(parent, BlockBody.empty()), round, BftBlockHeaderFunctions.forCommittedSeal(codec))
        .getHash();
  }

  private List<FalconSeal> sealsOver(final BlockHeader parent, final int round, final int from, final int to) {
    final Bytes32 m = PqAnchor.commitMessageRound(CHAIN_ID, parent.getNumber(), round, parent.getHash().getBytes());
    final List<FalconSeal> out = new ArrayList<>();
    for (int i = from; i < to; i++) {
      final FalconSigner signer = new FalconSigner();
      signer.init(true, keys.get(i));
      out.add(new FalconSeal(i, Bytes.wrap(signer.generateSignature(m.toArray()))));
    }
    return out;
  }

  private BftExtraData base() {
    return new BftExtraData(
        Bytes32.ZERO, List.of(), Optional.empty(), 0, validators, List.of(), List.of(), BftExtraData.NO_CERTIFICATE_ROUND);
  }

  private static ProtocolContext contextWith(final Collection<Address> vs) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(vs);
    when(validatorProvider.getValidatorsAfterBlock(any())).thenReturn(vs);
    final BftContext bftContext = mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bftContext.getValidatorProvider()).thenReturn(validatorProvider);
    when(bftContext.as(any())).thenReturn(bftContext);
    return new ProtocolContext.Builder().withConsensusContext(bftContext).build();
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
