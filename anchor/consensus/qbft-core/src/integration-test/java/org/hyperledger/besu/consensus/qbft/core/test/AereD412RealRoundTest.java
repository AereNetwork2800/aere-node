/*
 * AERE D-412 / capul decis, pasul 1 (2026-09-30, dupa revizuire): colectorul pe drumul REAL al rundei.
 *
 * DE CE EXISTA. Probele pe unitate ale colectorului (AereDecisionEvidenceTest) folosesc un model de bloc si o fixtura; revizuirea
 * a aratat pe drept ca ele nu pot spune daca Target.atRound pe blocul STOCAT da digestul, sigiliul ECDSA si mesajul PQ pe care
 * le emite QbftRound prin adaptorul real. Aici nimic nu e modelat: TestContext porneste controlerul QBFT real al amontelui, cu
 * QbftBlockInterfaceAdaptor, QbftExtraDataCodec, fabrica de blocuri si lantul reale. Inaltimea 1 se decide la RUNDA 5 (propunere
 * de runda viitoare cu certificat de schimbare de runda, pregatiri, commit-uri); commit-ul nodului local il emite QbftRound
 * insusi (citit din ce au primit vecinii), iar blocul judecat e antetul IMPORTAT in lant (cu sigiliile ECDSA si runda 5).
 *
 * CE MASOARA:
 *  - digestul si sigiliul: Target.atRound(bloc stocat, 1, 5) da exact digestul fiecarui commit, iar sigiliul fiecaruia se
 *    recupereaza peste commitDigest-ul lui la autorul mesajului;
 *  - Q1: colectorul, hranit cu commit-urile (blocul cunoscut numai ca stocat), gaseste cvorumul la runda 5 pe blocul stocat si
 *    pe forma lui de propunere, cu amprenta de pe lant egala cu hash-ul din lant;
 *  - mesajul PQ: cu ancora armata, mesajul pe care l-ar semna emitatorul (PqAnchorProducer.commitSealMessage peste amprenta de
 *    runda 0 a PROPUNERII, ca QbftRound.pqSealMessageFor) e egal cu cel pe care colectorul il cere pe blocul STOCAT;
 *  - formele stocate AERE: acelasi antet cu certificat v1, cu certificat v2 hibrid, cu sigiliul propunatorului (elementul 6) si
 *    fara sigilii ECDSA (forma de la H_hdr): digestul, amprenta si Q1 raman aceleasi.
 *  - limita, masurata si fixata: amontele NU cere ca runda scrisa in blocul propus sa fie runda propunerii (FutureRoundTest
 *    propune la runda 5 un bloc cu runda 0); un asemenea bloc se decide sub H_fin, dar digestul commit-urilor lui e amprenta
 *    formei de runda 0, nu a formei de runda 5, iar Q1 nu il gaseste. De la H_fin commit-urile lui nu au autor (semnatarul
 *    sigiliului se recupereaza peste digestul mesajului, AereDecisionEvidenceTest.aBlockProposedWithAnotherRoundHasNoCommitAuthor),
 *    deci nu se poate decide deloc; colectorul lucreaza de la H_ev >= H_hdr >= H_fin.
 * CE NU MASOARA, spus: sigiliile Falcon/SLH-DSA ale commit-urilor (TestContext nu are chei PQ: FalconSealSupport nu semneaza
 * fara cheie), deci impunerea PQ nu ruleaza aici; asta o masoara, pe semnaturi REALE de pe 2800 si 28001,
 * AereD412RealHeadersTest (consensus/qbft). Formele stocate AERE de mai sus sunt construite din antetul real, nu capturate.
 */
package org.hyperledger.besu.consensus.qbft.core.test;

import static java.util.Collections.emptyList;
import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BftHelpers;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.common.bft.payload.SignedData;
import org.hyperledger.besu.consensus.qbft.QbftExtraDataCodec;
import org.hyperledger.besu.consensus.qbft.adaptor.AdaptorUtil;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockAdaptor;
import org.hyperledger.besu.consensus.qbft.adaptor.QbftBlockInterfaceAdaptor;
import org.hyperledger.besu.consensus.qbft.core.messagedata.CommitMessageData;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.payload.RoundChangePayload;
import org.hyperledger.besu.consensus.qbft.core.statemachine.AereDecisionEvidence;
import org.hyperledger.besu.consensus.qbft.core.support.RoundSpecificPeers;
import org.hyperledger.besu.consensus.qbft.core.support.TestContext;
import org.hyperledger.besu.consensus.qbft.core.support.TestContextBuilder;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlock;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockInterface;
import org.hyperledger.besu.consensus.qbft.core.validation.AereVoteCounts;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderBuilder;
import org.hyperledger.besu.ethereum.core.Util;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.MessageData;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

public class AereD412RealRoundTest {

  private static final int NETWORK_SIZE = 5;
  private static final int ROUND = 5;
  private static final long CHAIN = 28001L;

  private final Clock fixedClock = Clock.fixed(Instant.ofEpochSecond(100), ZoneId.systemDefault());
  private final TestContext context =
      new TestContextBuilder()
          .validatorCount(NETWORK_SIZE)
          .indexOfFirstLocallyProposedBlock(0)
          .clock(fixedClock)
          .buildAndStart();
  private final ConsensusRoundIdentifier futureRoundId = new ConsensusRoundIdentifier(1, ROUND);
  private final RoundSpecificPeers futurePeers = context.roundSpecificPeers(futureRoundId);
  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();
  private final QbftBlockInterface blockInterface =
      new QbftBlockInterfaceAdaptor(new BftBlockInterface(codec));

  @AfterEach
  public void forgetAnchorConfig() {
    PqAnchorProducer.useConfigForTesting(null);
  }

  /** Height 1 decided at round 5 by the real controller; the local commit as the peers received it, then the peers'. */
  private List<Commit> decideAtRoundFive(final QbftBlock proposal) {
    final int quorum = BftHelpers.calculateRequiredValidatorQuorum(NETWORK_SIZE);
    final List<SignedData<RoundChangePayload>> roundChanges =
        futurePeers.createSignedRoundChangePayload(futureRoundId);
    futurePeers.getProposer().injectProposalForFutureRound(futureRoundId, roundChanges, emptyList(), proposal);
    for (int i = 0; i < quorum - 1; i++) {
      futurePeers.getNonProposing(i).injectPrepare(futureRoundId, proposal.getHash());
    }
    final List<Commit> commits = new ArrayList<>();
    for (final MessageData m : futurePeers.getNonProposing(0).getReceivedMessages()) {
      if (m.getCode() == QbftV1.COMMIT) {
        commits.add(CommitMessageData.fromMessageData(m).decode());
      }
    }
    assertThat(commits).as("the local node's QbftRound emitted exactly one commit").hasSize(1);
    assertThat(commits.get(0).getAuthor()).isEqualTo(context.getLocalNodeParams().getAddress());
    for (int i = 0; i < quorum - 1; i++) {
      commits.add(futurePeers.getNonProposing(i).injectCommit(futureRoundId, proposal));
    }
    assertThat(context.getBlockchain().getChainHeadBlockNumber()).as("height 1 imported").isEqualTo(1);
    return commits;
  }

  /** A round-5 proposal as an honest proposer builds it: the round of the proposal written in the block. */
  private QbftBlock honestProposal() {
    return context.createBlockForProposalFromChainHead(60, futurePeers.getProposer().getNodeAddress(), ROUND);
  }

  private BlockHeader storedHeader() {
    return AdaptorUtil.toBesuBlockHeader(context.getBlockchain().getChainHeadHeader());
  }

  private static QbftBlock asBlock(final BlockHeader header) {
    return new QbftBlockAdaptor(new Block(header, new BlockBody(emptyList(), emptyList())));
  }

  private AereDecisionEvidence collector() {
    final Collection<Address> validators =
        context.getValidatorProvider().getValidatorsAfterBlock(context.getBlockHeader(0));
    final Hash genesis = context.getBlockHeader(0).getHash();
    final AereDecisionEvidence.ValidatorSets sets =
        new AereDecisionEvidence.ValidatorSets() {
          @Override
          public Optional<Collection<Address>> afterBlock(final Hash onchainHash) {
            return onchainHash.equals(genesis) ? Optional.of(validators) : Optional.empty();
          }

          @Override
          public Collection<Address> admission(final long height) {
            return validators;
          }
        };
    return new AereDecisionEvidence(blockInterface, sets, null, () -> 0L, b -> 0L, 0L, 256);
  }

  /** The stored header with its extra data rewritten, hashed as an on-chain header. */
  private QbftBlock storedWith(final BlockHeader stored, final BftExtraData extraData) {
    return asBlock(
        BlockHeaderBuilder.fromHeader(stored)
            .extraData(codec.encode(extraData))
            .blockHeaderFunctions(BftBlockHeaderFunctions.forOnchainBlock(codec))
            .buildBlockHeader());
  }

  @Test
  public void theCollectorFindsTheRoundFiveQuorumOnTheStoredBlock() {
    final QbftBlock proposal = honestProposal();
    final List<Commit> commits = decideAtRoundFive(proposal);
    final BlockHeader storedHeader = storedHeader();
    final BftExtraData storedExtra = codec.decodeRaw(storedHeader.getExtraData());
    assertThat(storedExtra.getRound()).as("the stored block carries the decision round").isEqualTo(ROUND);
    assertThat(storedExtra.getSeals()).hasSize(commits.size());
    final QbftBlock stored = asBlock(storedHeader);

    final AereVoteCounts.Target target = AereVoteCounts.Target.atRound(blockInterface, stored, 1, ROUND);
    for (final Commit c : commits) {
      assertThat(target.digest()).as("digest_5(stored) is the digest of %s's commit", c.getAuthor()).isEqualTo(c.getDigest());
      assertThat(Util.signatureToAddress(c.getCommitSeal(), target.commitDigest()))
          .as("the commit seal recovers over the collector's commit digest")
          .isEqualTo(c.getAuthor());
    }
    assertThat(AereVoteCounts.Target.atRound(blockInterface, stored, 1, 0).digest())
        .as("control: at another round the digest differs")
        .isNotEqualTo(commits.get(0).getDigest());

    final AereDecisionEvidence ev = collector();
    for (final Commit c : commits) {
      assertThat(ev.observeCommit(c)).isTrue();
    }
    assertThat(ev.countedAuthors(1)).as("no block heard: nothing counted yet").isEmpty();
    final AereDecisionEvidence.Proof proof = ev.quorumFor(stored).orElseThrow();
    assertThat(proof.round()).isEqualTo(ROUND);
    assertThat(proof.onchainHash()).as("the on-chain hash the collector derives is the chain's").isEqualTo(storedHeader.getHash());
    assertThat(proof.authors()).contains(context.getLocalNodeParams().getAddress()).hasSize(commits.size());
    assertThat(ev.quorumFor(proposal)).as("the proposal form of the same block").isPresent();
  }

  @Test
  public void theAnchorFormOfTheStoredBlockIsTheEmittersMessage() {
    final QbftBlock proposal = honestProposal();
    final List<Commit> commits = decideAtRoundFive(proposal);
    final QbftBlock stored = asBlock(storedHeader());
    PqAnchorProducer.useConfigForTesting(new PqAnchorConfig(CHAIN, 1L, Map.of(1L, 0), OptionalInt.empty(), false));
    // the emitter's expression (QbftRound.pqSealMessageFor with pqOnchainHashOf and commitHashFor), on the PROPOSAL
    final Hash commitHash = blockInterface.replaceRoundForCommitBlock(proposal, ROUND).getHash();
    final Hash emitted =
        Hash.wrap(
            PqAnchorProducer.commitSealMessage(
                1L, () -> blockInterface.replaceRoundForCommitBlock(proposal, 0).getHash().getBytes(), commitHash, ROUND)
                .orElseThrow());
    final AereVoteCounts.Target onStored = AereVoteCounts.Target.atRound(blockInterface, stored, 1, ROUND);
    assertThat(onStored.pqSealMessage()).as("the collector asks, on the stored block, for the message the emitter signs").hasValue(emitted);
    assertThat(emitted)
        .as("and it is the anchor form over the chain's own hash of the block")
        .isEqualTo(Hash.wrap(PqAnchor.commitMessage(CHAIN, 1L, stored.getHeader().getHash().getBytes())));
    assertThat(emitted).isNotEqualTo(commits.get(0).getDigest());
    assertThat(AereVoteCounts.Target.of(blockInterface, proposal, futureRoundId).pqSealMessage())
        .as("and the verifier's (MessageValidator) target on the proposal")
        .hasValue(emitted);
  }

  @Test
  public void theAereStoredFormsKeepTheDigestAndTheQuorum() {
    final QbftBlock proposal = honestProposal();
    final List<Commit> commits = decideAtRoundFive(proposal);
    final BlockHeader storedHeader = storedHeader();
    final BftExtraData e = codec.decodeRaw(storedHeader.getExtraData());
    final Bytes sig = Bytes.repeat((byte) 0x29, 660);
    final List<FalconSeal> certificateV1 = List.of(new FalconSeal(0, sig), new FalconSeal(1, sig), new FalconSeal(3, sig));
    final List<SchemeSeal> certificateV2 = new ArrayList<>();
    for (final int i : new int[] {0, 1, 3}) {
      certificateV2.add(new SchemeSeal(SealSchemes.FALCON_512.wireId(), i, sig));
      certificateV2.add(new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), i, Bytes.repeat((byte) 7, 7856)));
    }
    certificateV2.sort(
        Comparator.comparingInt(SchemeSeal::getValidatorIndex).thenComparingInt(s -> s.getSchemeWireId() & 0xff));
    final Optional<FalconSeal> proposerSeal = Optional.of(new FalconSeal(2, sig));
    final Map<String, BftExtraData> forms =
        Map.of(
            "certificat v1",
            new BftExtraData(e.getVanityData(), e.getSeals(), e.getVote(), e.getRound(), e.getValidators(), certificateV1, java.util.List.of(), BftExtraData.NO_CERTIFICATE_ROUND),
            "certificat v2 hibrid",
            new BftExtraData(
                e.getVanityData(), e.getSeals(), e.getVote(), e.getRound(), e.getValidators(), List.of(), certificateV2, BftExtraData.NO_CERTIFICATE_ROUND),
            "elementul 6",
            new BftExtraData(
                e.getVanityData(), e.getSeals(), e.getVote(), e.getRound(), e.getValidators(), List.of(), List.of(), BftExtraData.NO_CERTIFICATE_ROUND, proposerSeal),
            "forma H_hdr: fara sigilii ECDSA, certificat v2 si elementul 6",
            new BftExtraData(
                e.getVanityData(), List.of(), e.getVote(), e.getRound(), e.getValidators(), List.of(), certificateV2, BftExtraData.NO_CERTIFICATE_ROUND, proposerSeal));
    for (final Map.Entry<String, BftExtraData> f : forms.entrySet()) {
      final QbftBlock form = storedWith(storedHeader, f.getValue());
      assertThat(
              codec
                  .decodeRaw(AdaptorUtil.toBesuBlockHeader(form.getHeader()).getExtraData())
                  .getPqProposerSeal()
                  .isPresent())
          .as("%s: the element 6 is where the form puts it", f.getKey())
          .isEqualTo(f.getValue().getPqProposerSeal().isPresent());
      assertThat(form.getHeader().getHash()).as("%s: the on-chain hash is unchanged", f.getKey()).isEqualTo(storedHeader.getHash());
      assertThat(AereVoteCounts.Target.atRound(blockInterface, form, 1, ROUND).digest())
          .as("%s: digest_5 is still the commits' digest", f.getKey())
          .isEqualTo(commits.get(0).getDigest());
      final AereDecisionEvidence ev = collector();
      commits.forEach(ev::observeCommit);
      assertThat(ev.quorumFor(form)).as("%s: Q1 on this stored form", f.getKey()).isPresent();
    }
  }

  @Test
  public void aBlockProposedWithAnotherRoundIsNotSeenByQ1BelowHFin() {
    // the upstream test shape: the block of the round-5 proposal carries round 0; the real controller decides it anyway
    final QbftBlock proposal =
        context.createBlockForProposalFromChainHead(60, futurePeers.getProposer().getNodeAddress());
    final List<Commit> commits = decideAtRoundFive(proposal);
    final QbftBlock stored = asBlock(storedHeader());
    assertThat(codec.decodeRaw(storedHeader().getExtraData()).getRound()).isEqualTo(ROUND);
    final AereVoteCounts.Target target = AereVoteCounts.Target.atRound(blockInterface, stored, 1, ROUND);
    assertThat(target.digest())
        .as("the commits carry the hash of the round-0 form, not digest_5(stored)")
        .isNotEqualTo(commits.get(0).getDigest());
    assertThat(AereVoteCounts.Target.atRound(blockInterface, stored, 1, 0).digest()).isEqualTo(commits.get(0).getDigest());
    assertThat(Util.signatureToAddress(commits.get(0).getCommitSeal(), target.commitDigest()))
        .as("the commit seals still sign the round-5 form of the stored block")
        .isEqualTo(commits.get(0).getAuthor());
    final AereDecisionEvidence ev = collector();
    commits.forEach(ev::observeCommit);
    assertThat(ev.quorumFor(stored)).as("the known limit: Q1 does not see this decision below H_fin").isEmpty();
  }
}
