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
package org.hyperledger.besu.consensus.qbft.adaptor;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorV3;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorDigestRule;
import org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * AERE 1(b), step 3 (2026-10-01), the D-328 discipline: a header carrying a v3 certificate of round 3 goes through every
 * place that REBUILDS an extraData on the way to the chain (the round substitution, the sealing with commit seals on the
 * anchored path, the stage-5 sealing with the proposer's seal) and comes out with the SAME round, the same rows and the
 * same D3, still accepted by R1. One place that dropped the round (wrote NO_CERTIFICATE_ROUND) would turn the v3 into a
 * v2 under a D3 vanity and stop the chain at the first v3 anchor, exactly as the v2 certificate did on 28001 on
 * 2026-09-03; the three plantations of that kind must turn this probe red. Added after the adversarial review of step 3.
 */
public class AereV3ReconstructionTest {

  private static final long CHAIN = PqAnchorTestSupport.CHAIN_ID;
  private static final long H = PqAnchorTestSupport.H;
  private static final long HR = 1_100L;
  private static final int ROUND = 3;
  private static final QbftExtraDataCodec CODEC = new QbftExtraDataCodec();
  private static final List<SchemeSeal> ROWS =
      List.of(
          new SchemeSeal(SealSchemes.FALCON_512.wireId(), 0, PqAnchorTestSupport.signature(0, 0)),
          new SchemeSeal(SealSchemes.FALCON_512.wireId(), 2, PqAnchorTestSupport.signature(2, 0)));

  private final PqAnchorConfig cfg =
      new PqAnchorConfig(CHAIN, H, Map.of(H, 0), OptionalInt.empty(), false)
          .withAnchorV2Block(H)
          .withCommitRoundBlock(HR);
  private final BlockHeader parent = PqAnchorTestSupport.parentHeader(HR - 1L);
  private final Bytes32 d3 =
      PqAnchorV3.anchorDigestV3(CHAIN, HR - 1L, parent.getHash().getBytes(), new PqAnchorV3.Certificate(ROUND, ROWS));

  @AfterEach
  public void forget() {
    PqAnchorProducer.useConfigForTesting(null);
  }

  private Block proposal() {
    final Bytes extra =
        CODEC.encode(new BftExtraData(d3, List.of(), Optional.empty(), 0, PqAnchorTestSupport.VALIDATORS, List.of(), ROWS, ROUND));
    return new Block(PqAnchorTestSupport.header(HR, parent.getHash(), extra), BlockBody.empty());
  }

  private void sameCertificate(final BlockHeader h, final String where) {
    final BftExtraData d = CODEC.decodeRaw(h.getExtraData());
    assertThat(d.getCertificateRound()).as("AERE-R1B-RECONSTRUCTIE %s: the round", where).hasValue(ROUND);
    assertThat(d.getHybridSeals()).as("AERE-R1B-RECONSTRUCTIE %s: the rows", where).isEqualTo(ROWS);
    assertThat(d.getVanityData()).as("AERE-R1B-RECONSTRUCTIE %s: D3", where).isEqualTo(d3);
    assertThat(new PqAnchorDigestRule(cfg).validate(h, parent)).as("AERE-R1B-RECONSTRUCTIE %s: R1 still accepts it", where).isTrue();
  }

  @Test
  public void theProposalItselfCarriesTheV3() {
    sameCertificate(proposal().getHeader(), "proposal");
  }

  @Test
  public void theRoundSubstitutionKeepsTheRound() {
    final Block replaced =
        new BftBlockInterface(CODEC).replaceRoundInBlock(proposal(), 5, BftBlockHeaderFunctions.forCommittedSeal(CODEC));
    assertThat(CODEC.decodeRaw(replaced.getHeader().getExtraData()).getRound()).isEqualTo(5);
    sameCertificate(replaced.getHeader(), "BftBlockInterface.replaceRoundInBlock");
  }

  @Test
  public void theSealingOnTheAnchoredPathKeepsTheRound() {
    PqAnchorProducer.useConfigForTesting(cfg);
    final QbftBlock sealed =
        new QbftBlockCreatorAdaptor(null, CODEC).createSealedBlock(new QbftBlockAdaptor(proposal()), 5, List.of());
    sameCertificate(AdaptorUtil.toBesuBlockHeader(sealed.getHeader()), "QbftBlockCreatorAdaptor.createSealedBlock");
  }

  @Test
  public void theStageFiveSealingWithTheProposerSealKeepsTheRound() {
    PqAnchorProducer.useConfigForTesting(cfg);
    final FalconSeal ps = new FalconSeal(1, PqAnchorTestSupport.signature(1, 7));
    final QbftBlock sealed =
        new QbftBlockCreatorAdaptor(null, CODEC)
            .createSealedBlockWithProposerSeal(new QbftBlockAdaptor(proposal()), 5, ps);
    final BlockHeader h = AdaptorUtil.toBesuBlockHeader(sealed.getHeader());
    assertThat(CODEC.decodeRaw(h.getExtraData()).getPqProposerSeal()).hasValue(ps);
    sameCertificate(h, "QbftBlockCreatorAdaptor.createSealedBlockWithProposerSeal");
  }
}
