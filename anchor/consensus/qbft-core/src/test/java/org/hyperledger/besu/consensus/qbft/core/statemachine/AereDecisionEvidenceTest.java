/* AERE D-412 / capul decis, pasul 1: proba P2 a colectorului de dovezi (AereDecisionEvidence).
 *
 * O proba pe proprietate, si fiecare are plantarea ei (cap-decis-besu/planteaza-pasul1.py):
 *  - q1FoundUnderTheDigestOfItsRound: Q1 la runda 1 se gaseste sub digest_1 (runda inclusa), nu sub
 *    amprenta de pe lant; commit-urile fara bloc cunoscut nu ocupa niciun loc numarat pana nu sunt
 *    verificate. Plantarea "numai onchain" -> 0 din Q.
 *  - indexClaimsTakeNoSlot: X (o cheie) trimite INAINTEA cinstitilor commit-uri care revendica
 *    indexurile PQ ale altora (cu sigiliile lor adevarate copiate) si isi umple propriul loc: nu ia
 *    niciun loc, nu scoate niciun vot cinstit, isi tine cel mult MAX_PER_AUTHOR intrari. Plantarea
 *    "refuzul ignorat" -> ROSU.
 *  - floodIsBoundedAndNeverTouchesTheSealCache: 100.000 de commit-uri: plafonul tine, iar
 *    PqSealCache (entryCount, highestSeen) si dosarul lui de persistenta raman neatinse. Plantarea
 *    "rutare prin record" -> ROSU.
 *  - eachMessageIsVerifiedOnce: un commit refuzat, re-difuzat de cinci ori, se verifica o data; a doua
 *    judecata face 0 verificari. Plantarea "fara memo" -> ROSU.
 *  - childSetIsTheSetAfterTheBlock: Q2 numara in set(c) = setul DUPA b, nu in setul scris in b.
 *    Plantarea "getValidatorsForBlock(b)" -> ROSU.
 *  - childNeedsFPlusOne: Q2 cu f commit-uri NU, cu f+1 DA (si pe drumul copilului stocat). Plantarea
 *    "pragul Q2 = f" -> ROSU.
 *  - (anchorEvidenceIsOffBelowFPlusOne a fost RETRASA 2026-10-01, teza Q3, D-470: Q3 nu se mai judeca in colector;
 *    raspunsul unic e AereCertifiedDecision, masurat de AereCertifiedDecisionTest, cu plantarile lui.)
 *  - ancestryIsOnTheParentPath: Q4 numai pe drumul parentHash. Plantarea "numai inaltimea" -> ROSU.
 *  - retainsTheProofForTheEcho / windowIsDecidedPlusW: retinerea pentru ecou si fereastra (D, D+W].
 * Adaugate 2026-09-30, dupa revizuire, fiecare cu plantarea ei:
 *  - aCopiedCommitSealCannotShadowTheHonestVote: in regimul REAL de la H_fin, X copiaza sigiliul de
 *    commit al lui A si trimite INAINTE o copie cu alta runda si copii cu sigiliu Falcon gunoi; blocul
 *    e cunoscut doar ca stocat; votul lui A se numara. Plantarile "umbrire pe (n, autor, digest)" si
 *    "clasa plicului ignorata" -> ROSU.
 *  - aRegistryRefusalIsRetriedInTheNextGeneration: registrul PENDING refuza, apoi se activeaza; acelasi
 *    mesaj, retrimis, se numara. Plantarea "memo pe refuz" -> ROSU.
 *  - verificationsPerAuthorAreBounded: X propune un bloc si trimite commit-uri pe el la rundele 0..99:
 *    verificarile si inlocuirile de runda raman plafonate. Plantarea "plafon scos" -> ROSU.
 *  - proposalBytesAreBounded: X inunda cu propuneri de 1 MiB; octetii lui si totalul raman plafonate,
 *    iar propunerea unui cinstit inca intra si da Q2. Plantarea "plafon de octeti scos" -> ROSU.
 *  - anIndexClaimIsNoSlotWithoutEnforcement: fara impunere, X revendica indexurile 0 si 1: nicio
 *    dovada Q1 din X plus un singur cinstit. Plantarea "locul dupa index" -> ROSU.
 *  - q1NeedsOneRound: 2 voturi la runda 0 plus 1 la runda 1 nu fac Q1. Plantarea "uniune peste
 *    runde" -> ROSU.
 *  - q1CountsInTheSetAfterTheParent: set(b) e setul de dupa PARINTE. Plantarea "setul de dupa b"
 *    -> ROSU.
 *  - q1UnderTheAnchorForm: cu ancora armata, sigiliul PQ numarat e cel peste forma de ancora; unul
 *    peste digestul simplu nu se numara.
 * Adaugate 2026-09-30, a doua revizuire:
 *  - refusedVariantsDoNotFreeTheirPlace: cota de variante se numara pe ce s-a ADMIS vreodata, nu pe
 *    ce inca asteapta; 100 de plicuri noi ale aceluiasi commit refuzat de mesaj (dupa o verificare
 *    Falcon) costa MAX_VARIANTS predicate pe clasa, iar dupa ce ambele clase sunt pline nici macar
 *    recuperarile ECDSA ale clasei plicului nu se mai fac. Plantarile "varianta eliberata la refuz"
 *    si "clasificare inainte de cota" -> ROSU;
 *  - indexClaimsTakeNoSlot cere acum si numarul exact: MAX_VARIANTS refuzuri, restul aruncat;
 *  - fereastra (D, D+W] si retinerea/curatarea au plantarile lor (fereastra-fara-capat,
 *    fereastra-fara-podea, retinere-oprita, retinere-fara-curatare, curatare-fara-d);
 *  - aBlockProposedWithAnotherRoundHasNoCommitAuthor: partea ei din colector e filtrul de admitere (un commit FARA autor se
 *    arunca); plantarea "admitere-ignorata" -> ROSU. Partea "nu are autor" e a lui AerePqFinality, nu a pasului 1. */
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockHeader;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.consensus.qbft.core.validation.PqCommitEnforcement;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.stream.Stream;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

public class AereDecisionEvidenceTest {

  private static final long D = 1_000_000L;
  private static final long N = D + 1;
  private static final int W = AereDecisionEvidence.DEFAULT_WINDOW;
  private static final Hash P = Hash.hash(Bytes.of(9));

  @AfterEach
  public void disarm() {
    AereD412Fixture.uninstallAll();
  }

  /** Sets by on-chain hash, a default for any other hash, and an admission list. */
  private static AereDecisionEvidence.ValidatorSets sets(
      final Map<Hash, Collection<Address>> after,
      final Collection<Address> byDefault,
      final Collection<Address> admission) {
    return new AereDecisionEvidence.ValidatorSets() {
      @Override
      public Optional<Collection<Address>> afterBlock(final Hash onchainHash) {
        return Optional.ofNullable(after.getOrDefault(onchainHash, byDefault));
      }

      @Override
      public Collection<Address> admission(final long height) {
        return admission;
      }
    };
  }

  private static AereDecisionEvidence collector(
      final AereD412Fixture fx,
      final AereDecisionEvidence.ValidatorSets sets,
      final PqCommitEnforcement enforcement) {
    return new AereDecisionEvidence(
        fx.blockInterface, sets, enforcement, fx::generation, fx::sizeOf, D, W);
  }

  @Test
  public void q1FoundUnderTheDigestOfItsRound() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.armed());
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    final TBlock sibling = new TBlock(N, P, Bytes.of(0x5b), 0);
    for (final int i : new int[] {0, 1, 2}) {
      assertThat(ev.observeCommit(fx.honest(i, b, 1))).isTrue();
    }
    assertThat(ev.countedAuthors(N)).as("no block known yet: nothing counted before it is verified").isEmpty();
    assertThat(ev.quorumFor(sibling)).as("a sibling is not decided by votes on b").isEmpty();
    final Optional<AereDecisionEvidence.Proof> proof = ev.quorumFor(b);
    assertThat(proof)
        .as("Q1 at round 1 under digest_1 (verified authors %d, Q=3)", ev.countedAuthors(N).size())
        .isPresent();
    assertThat(proof.get().kind()).isEqualTo(AereDecisionEvidence.Proof.Kind.QUORUM_OF_ROUND);
    assertThat(proof.get().round()).isEqualTo(1);
    assertThat(proof.get().onchainHash()).isEqualTo(b.onchain());
    assertThat(proof.get().authors()).containsExactlyInAnyOrderElementsOf(fx.addresses(0, 1, 2));
  }

  @Test
  public void indexClaimsTakeNoSlot() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.armed());
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    ev.observeProposedBlock(fx.address(0), b, Optional.empty());
    // X = node 3, FIRST: its own commits carrying the genuine seals of indexes 0, 1, 2
    for (final int i : new int[] {0, 1, 2}) {
      assertThat(ev.observeCommit(fx.commit(3, b, 0, i, i)))
          .as("X claiming index %d must not take a slot", i)
          .isFalse();
    }
    // 2026-09-30 (second review): the three claims share one (round, digest) of X's own class; a refusal does not give the
    // place back, so the first MAX_VARIANTS are judged and refused and the rest is dropped before any verification
    assertThat(ev.refused()).isEqualTo(AereDecisionEvidence.MAX_VARIANTS);
    assertThat(ev.dropped()).isEqualTo(3 - AereDecisionEvidence.MAX_VARIANTS);
    assertThat(ev.countedAuthors(N)).isEmpty();
    // X fills its own slot with other digests
    final SECPSignature seal = fx.nodes.getNode(3).getNodeKey().sign(Bytes32.ZERO);
    for (int k = 0; k < 40; k++) {
      ev.observeCommit(fx.flood(3, N, k % 10, Hash.hash(Bytes.ofUnsignedInt(k)), seal));
    }
    assertThat(ev.entriesOf(fx.address(3))).isLessThanOrEqualTo(AereDecisionEvidence.MAX_PER_AUTHOR);
    // the honest votes arrive after, and all of them count
    for (final int i : new int[] {0, 1, 2}) {
      assertThat(ev.observeCommit(fx.honest(i, b, 0))).as("honest %d counts", i).isTrue();
    }
    final Optional<AereDecisionEvidence.Proof> proof = ev.quorumFor(b);
    assertThat(proof).as("the honest quorum survives X's claims").isPresent();
    assertThat(proof.get().authors()).containsExactlyInAnyOrderElementsOf(fx.addresses(0, 1, 2));
  }

  @Test
  public void floodIsBoundedAndNeverTouchesTheSealCache(@TempDir final Path dir) throws Exception {
    final AereD412Fixture fx = new AereD412Fixture(5, false);
    final List<Address> admitted = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), admitted, admitted), null);
    final PqSealCache cache = PqSealCache.instance();
    cache.enablePersistence(dir, 2800L);
    try {
      final int entriesBefore = cache.entryCount();
      final long highestBefore = highestSeen(cache);
      final long filesBefore = filesIn(dir);
      final SECPSignature seal = fx.nodes.getNode(3).getNodeKey().sign(Bytes32.ZERO);
      final int flood = 100_000;
      for (int i = 0; i < flood; i++) {
        final long height = D - 20 + (i % (W + 60));
        ev.observeCommit(fx.flood(3, height, i / (W + 60), Hash.hash(Bytes.ofUnsignedInt(i)), seal));
      }
      final SECPSignature outsiderSeal = fx.nodes.getNode(4).getNodeKey().sign(Bytes32.ZERO);
      for (int i = 0; i < 1_000; i++) {
        ev.observeCommit(fx.flood(4, N + (i % W), 0, Hash.hash(Bytes.ofUnsignedInt(i)), outsiderSeal));
      }
      assertThat(ev.entriesOf(fx.address(3)))
          .as("one author, W heights, MAX_PER_AUTHOR each")
          .isLessThanOrEqualTo(W * AereDecisionEvidence.MAX_PER_AUTHOR);
      assertThat(ev.entries()).isLessThanOrEqualTo(W * AereDecisionEvidence.MAX_PER_AUTHOR);
      assertThat(ev.entriesOf(fx.address(4))).as("an author outside the admission set").isZero();
      final Set<Long> heights = ev.heights();
      assertThat(heights).isNotEmpty();
      assertThat(heights).allMatch(h -> h > D && h <= D + W);
      assertThat(cache.entryCount()).as("PqSealCache.entryCount untouched").isEqualTo(entriesBefore);
      assertThat(highestSeen(cache)).as("PqSealCache.highestSeen untouched").isEqualTo(highestBefore);
      assertThat(filesIn(dir)).as("no seal file written").isEqualTo(filesBefore);
    } finally {
      cache.disablePersistence();
    }
  }

  @Test
  public void eachMessageIsVerifiedOnce() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.armed());
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    ev.observeProposedBlock(fx.address(1), b, Optional.empty());
    // X's seal claims its own index 3 but is signed by key 0: the PQ verification refuses it
    final Commit bad = fx.commit(3, b, 0, 3, 0);
    for (int copy = 0; copy < 5; copy++) {
      ev.observeCommit(bad);
    }
    assertThat(ev.verifications()).as("a refused message re-gossiped 5 times").isEqualTo(1);
    assertThat(fx.pqVerifyCalls()).isEqualTo(1);
    for (final int i : new int[] {0, 1, 2}) {
      ev.observeCommit(fx.honest(i, b, 0));
    }
    assertThat(ev.verifications()).isEqualTo(4);
    assertThat(ev.quorumFor(b)).isPresent();
    assertThat(ev.quorumFor(b)).isPresent();
    ev.observeCommit(fx.honest(0, b, 0));
    assertThat(ev.verifications()).as("a second judgement makes 0 verifications").isEqualTo(4);
    assertThat(fx.pqVerifyCalls()).isEqualTo(4);
  }

  @Test
  public void childSetIsTheSetAfterTheBlock() {
    final AereD412Fixture fx = new AereD412Fixture(5, true);
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    final Map<Hash, Collection<Address>> after = new HashMap<>();
    after.put(P, fx.addresses(0, 1, 2, 3));
    after.put(b.onchain(), fx.addresses(0, 1, 2, 3, 4));
    final AereDecisionEvidence ev =
        collector(fx, sets(after, List.of(), fx.addresses(0, 1, 2, 3, 4)), fx.armed());
    final TBlock c = new TBlock(N + 1, b.onchain(), Bytes.of(0x0c), 0);
    ev.observeCommit(fx.honest(4, c, 0));
    ev.observeCommit(fx.honest(0, c, 0));
    final Optional<AereDecisionEvidence.Proof> proof = ev.childProofFor(b, List.of(c));
    assertThat(proof).as("node 4 was voted in by b: it counts on the child").isPresent();
    assertThat(proof.get().authors()).containsExactlyInAnyOrderElementsOf(fx.addresses(0, 4));
    assertThat(proof.get().childOnchainHash()).contains(c.onchain());
  }

  @Test
  public void childNeedsFPlusOne() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    final TBlock c = new TBlock(N + 1, b.onchain(), Bytes.of(0x0c), 0);
    // child heard as a proposal
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.armed());
    ev.observeProposedBlock(fx.address(1), c, Optional.empty());
    ev.observeCommit(fx.honest(0, c, 0));
    assertThat(ev.childProofFor(b, List.of())).as("f=1 commit on the child: not a proof").isEmpty();
    ev.observeCommit(fx.honest(2, c, 1));
    final Optional<AereDecisionEvidence.Proof> proof = ev.childProofFor(b, List.of());
    assertThat(proof).as("f+1=2 commits, any round").isPresent();
    assertThat(proof.get().kind()).isEqualTo(AereDecisionEvidence.Proof.Kind.CHILD_F_PLUS_ONE);
    // child stored, commits heard before it was known
    final AereDecisionEvidence ev2 = collector(fx, sets(Map.of(), all, all), fx.armed());
    ev2.observeCommit(fx.honest(1, c, 0));
    assertThat(ev2.childProofFor(b, List.of(c))).isEmpty();
    ev2.observeCommit(fx.honest(3, c, 0));
    assertThat(ev2.childProofFor(b, List.of(c))).isPresent();
    // a child of ANOTHER parent proves nothing about b
    final TBlock stranger = new TBlock(N + 1, P, Bytes.of(0x0d), 0);
    final AereDecisionEvidence ev3 = collector(fx, sets(Map.of(), all, all), fx.armed());
    ev3.observeCommit(fx.honest(0, stranger, 0));
    ev3.observeCommit(fx.honest(1, stranger, 0));
    assertThat(ev3.childProofFor(b, List.of(stranger))).isEmpty();
  }

  @Test
  public void ancestryIsOnTheParentPath() {
    final TBlock a = new TBlock(N, P, Bytes.of(1), 0);
    final TBlock siblingOfA = new TBlock(N, P, Bytes.of(9), 0);
    final TBlock bb = new TBlock(N + 1, a.onchain(), Bytes.of(2), 0);
    final TBlock c = new TBlock(N + 2, bb.onchain(), Bytes.of(3), 0);
    final Map<Hash, QbftBlockHeader> byHash = new HashMap<>();
    for (final TBlock t : List.of(a, siblingOfA, bb, c)) {
      byHash.put(t.onchain(), t.getHeader());
    }
    assertThat(AereDecisionEvidence.decidedByAncestry(c.getHeader(), a.getHeader(), h -> Optional.ofNullable(byHash.get(h)), 16))
        .isTrue();
    assertThat(AereDecisionEvidence.decidedByAncestry(c.getHeader(), c.getHeader(), h -> Optional.ofNullable(byHash.get(h)), 16))
        .isTrue();
    assertThat(AereDecisionEvidence.decidedByAncestry(c.getHeader(), siblingOfA.getHeader(), h -> Optional.ofNullable(byHash.get(h)), 16))
        .as("a sibling at the same height is not an ancestor")
        .isFalse();
    assertThat(AereDecisionEvidence.decidedByAncestry(c.getHeader(), a.getHeader(), h -> Optional.ofNullable(byHash.get(h)), 1))
        .as("beyond the walk limit")
        .isFalse();
  }

  @Test
  public void retainsTheProofForTheEcho() {
    final AereD412Fixture fx = new AereD412Fixture(4, false);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), null);
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    for (final int i : new int[] {0, 1, 2}) {
      ev.observeCommit(fx.commit(i, b, 0, -1, -1));
    }
    final AereDecisionEvidence.Proof proof = ev.quorumFor(b).orElseThrow();
    ev.markDecided(proof);
    assertThat(ev.decidedHeight()).isEqualTo(N);
    assertThat(ev.retainedProof(N)).isPresent();
    assertThat(ev.retainedProof(N).get().commits()).hasSize(3);
    assertThat(ev.retainedBytes()).isPositive().isLessThanOrEqualTo(AereDecisionEvidence.MAX_RETAINED_BYTES);
    assertThat(ev.observeCommit(fx.commit(3, b, 0, -1, -1))).as("seq <= D is not collected").isFalse();
    assertThat(ev.heights()).isEmpty();
    ev.markDecidedHeight(N + W);
    assertThat(ev.retainedProof(N)).as("D-W is still kept").isPresent();
    ev.markDecidedHeight(N + W + 1);
    assertThat(ev.retainedProof(N)).as("below D-W the proof is dropped").isEmpty();
    assertThat(ev.retainedBytes()).isZero();
  }

  @Test
  public void windowIsDecidedPlusW() {
    final AereD412Fixture fx = new AereD412Fixture(4, false);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), null);
    final SECPSignature seal = fx.nodes.getNode(0).getNodeKey().sign(Bytes32.ZERO);
    assertThat(ev.observeCommit(fx.flood(0, D, 0, Hash.hash(Bytes.of(1)), seal))).isFalse();
    assertThat(ev.observeCommit(fx.flood(0, D + W + 1, 0, Hash.hash(Bytes.of(2)), seal))).isFalse();
    assertThat(ev.observeCommit(fx.flood(0, D + W, 0, Hash.hash(Bytes.of(3)), seal))).isTrue();
    assertThat(ev.observeCommit(fx.flood(0, D + 1, 0, Hash.hash(Bytes.of(4)), seal))).isTrue();
  }

  @Test
  public void aCopiedCommitSealCannotShadowTheHonestVote() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.armed());
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    final Commit honestA = fx.honest(0, b, 1);
    // X = node 3 copies A's commit seal: once with another round and A's genuine Falcon seal, and
    // MAX_VARIANTS times at A's round with a garbage Falcon seal claiming A's index; X signs the envelopes
    final List<Commit> copies = new ArrayList<>();
    copies.add(fx.copyOf(honestA, 3, 2, honestA.getFalconSeal()));
    for (int k = 0; k < AereDecisionEvidence.MAX_VARIANTS; k++) {
      copies.add(
          fx.copyOf(honestA, 3, 1, Optional.of(new FalconSeal(0, Bytes.repeat((byte) (k + 1), 600)))));
    }
    for (final Commit c : copies) {
      assertThat(c.getAuthor())
          .as("from H_fin a copy of A's commit seal is authored by A (the regime under test)")
          .isEqualTo(fx.address(0));
      ev.observeCommit(c);
    }
    // the block is known only as STORED: every vote waits, and the honest ones arrive after the copies
    assertThat(ev.observeCommit(honestA)).as("A's own vote is kept after X's copies").isTrue();
    assertThat(ev.observeCommit(fx.honest(1, b, 1))).isTrue();
    assertThat(ev.observeCommit(fx.honest(2, b, 1))).isTrue();
    final Optional<AereDecisionEvidence.Proof> proof = ev.quorumFor(b);
    assertThat(proof).as("Q1 with A's vote, whatever X sent first").isPresent();
    assertThat(proof.get().round()).isEqualTo(1);
    assertThat(proof.get().authors()).containsExactlyInAnyOrderElementsOf(fx.addresses(0, 1, 2));
    final Commit countedForA =
        proof.get().commits().stream().filter(c -> c.getAuthor().equals(fx.address(0))).findFirst().orElseThrow();
    assertThat(countedForA.encode()).as("the vote counted for A is A's own message").isEqualTo(honestA.encode());
  }

  @Test
  public void aRegistryRefusalIsRetriedInTheNextGeneration() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.armed());
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    ev.observeProposedBlock(fx.address(3), b, Optional.empty());
    // the late-anchor registry is still PENDING (D-358): every commit is refused for the registry's state
    fx.setRegistryPending(true);
    final Commit a = fx.honest(0, b, 0);
    assertThat(ev.observeCommit(a)).as("a registry refusal keeps the message").isTrue();
    assertThat(ev.observeCommit(fx.honest(1, b, 0))).isTrue();
    assertThat(ev.observeCommit(fx.honest(2, b, 0))).isTrue();
    assertThat(ev.countedAuthors(N)).as("nothing counts while the registry is PENDING").isEmpty();
    assertThat(ev.quorumFor(b)).isEmpty();
    assertThat(ev.verifications()).isEqualTo(3);
    ev.observeCommit(a);
    assertThat(ev.verifications()).as("the same message, the same registry state: no new verification").isEqualTo(3);
    // the registry activates; the very same message arrives again (re-gossip, or the echo)
    fx.setRegistryPending(false);
    assertThat(ev.observeCommit(a)).isTrue();
    assertThat(ev.countedAuthors(N)).as("A's vote counts once the registry is active").containsExactly(fx.address(0));
    final Optional<AereDecisionEvidence.Proof> proof = ev.quorumFor(b);
    assertThat(proof).as("the waiting votes of B and C are judged again in the new generation").isPresent();
    assertThat(proof.get().authors()).containsExactlyInAnyOrderElementsOf(fx.addresses(0, 1, 2));
    assertThat(ev.verifications()).isEqualTo(6);
  }

  @Test
  public void verificationsPerAuthorAreBounded() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.armed());
    final TBlock bx = new TBlock(N, P, Bytes.of(0x3b), 0);
    assertThat(ev.observeProposedBlock(fx.address(3), bx, Optional.empty())).isTrue();
    // X = node 3 commits on its own heard block at rounds 0, 1, 2, ... 99: every message is new and valid
    // (built first: the fixture's emitter path uses the same counted block interface)
    final int rounds = 100;
    final List<Commit> flood = new ArrayList<>();
    for (int r = 0; r < rounds; r++) {
      flood.add(fx.honest(3, bx, r));
    }
    final long replacementsBefore = fx.blockInterface.replacements();
    for (final Commit c : flood) {
      ev.observeCommit(c);
    }
    assertThat(ev.verifications())
        .as("one key, one height: at most MAX_PER_AUTHOR rounds are ever verified")
        .isLessThanOrEqualTo(AereDecisionEvidence.MAX_PER_AUTHOR);
    assertThat(fx.pqVerifyCalls()).isLessThanOrEqualTo(AereDecisionEvidence.MAX_PER_AUTHOR);
    assertThat(fx.blockInterface.replacements() - replacementsBefore)
        .as("round replacements (recoding) bounded too")
        .isLessThanOrEqualTo(4L * AereDecisionEvidence.MAX_PER_AUTHOR);
    assertThat(ev.entriesOf(fx.address(3))).isLessThanOrEqualTo(AereDecisionEvidence.MAX_PER_AUTHOR);
    assertThat(ev.dropped()).isGreaterThanOrEqualTo(rounds - AereDecisionEvidence.MAX_PER_AUTHOR);
    // another author is untouched by X's budget
    assertThat(ev.observeCommit(fx.honest(0, bx, 7))).isTrue();
    assertThat(ev.countedAuthors(N)).contains(fx.address(0));
  }

  @Test
  public void refusedVariantsDoNotFreeTheirPlace() {
    // 2026-09-30, second review of step 1: the variant cap counted only the messages still WAITING, and a refusal of the
    // MESSAGE removes it from waiting, so one key could buy a predicate run (and a Falcon verification) per fresh envelope on
    // ONE (round, digest). Here the enforcement demands SLH-DSA at every height (as at an anchor parent): X's own commit with a
    // VALID Falcon seal and an SLH-DSA seal of another index is refused by the message ("one commit, one signer") only AFTER
    // its Falcon seal was verified, the most expensive refusal a key can order.
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.hybridArmed());
    final TBlock bx = new TBlock(N, P, Bytes.of(0x3b), 0);
    assertThat(ev.observeProposedBlock(fx.address(3), bx, Optional.empty())).isTrue();
    final int copies = 100;
    final int max = AereDecisionEvidence.MAX_VARIANTS;
    // SELF: X = node 3, its own envelope and commit seal, a valid Falcon seal of its own index, each message new by its extra seal
    for (int k = 0; k < copies; k++) {
      assertThat(ev.observeCommit(fx.commit(3, bx, 0, 3, 3, List.of(slhOfIndex(2, k)))))
          .as("SELF variant %d is refused, never counted", k)
          .isFalse();
    }
    assertThat(ev.refused()).as("SELF: refused by the message").isEqualTo(max);
    assertThat(ev.verifications()).as("SELF: one (round, digest), %d fresh envelopes", copies).isEqualTo(max);
    assertThat(fx.pqVerifyCalls()).as("SELF: Falcon verifications bought by X").isEqualTo(max);
    assertThat(ev.classifications())
        .as("SELF: the other class still had room, so every message paid the two envelope recoveries")
        .isEqualTo(copies);
    // FOREIGN: X's envelope over A's commit seal, same (round, digest): refused by the message at the ECDSA check
    final Commit ofA = fx.honest(0, bx, 0);
    for (int k = 0; k < copies; k++) {
      assertThat(ev.observeCommit(fx.copyOf(ofA, 3, 0, Optional.of(new FalconSeal(3, garbage(64, k))))))
          .as("FOREIGN variant %d is refused, never counted", k)
          .isFalse();
    }
    assertThat(ev.verifications()).as("FOREIGN: its own class, its own MAX_VARIANTS").isEqualTo(2L * max);
    assertThat(fx.pqVerifyCalls()).as("the FOREIGN copies never reach a Falcon verification").isEqualTo(max);
    assertThat(ev.classifications()).as("FOREIGN: recovered only while its class had room").isEqualTo(copies + max);
    // both classes are full for this (round, digest): nothing more is verified, and nothing more is even classified
    for (int k = 0; k < copies; k++) {
      ev.observeCommit(fx.commit(3, bx, 0, 3, 3, List.of(slhOfIndex(2, copies + k))));
      ev.observeCommit(fx.copyOf(ofA, 3, 0, Optional.of(new FalconSeal(3, garbage(64, copies + k)))));
    }
    assertThat(ev.classifications())
        .as("no class has room: dropped before the two ECDSA recoveries")
        .isEqualTo(copies + max);
    assertThat(ev.verifications()).isEqualTo(2L * max);
    assertThat(fx.pqVerifyCalls()).isEqualTo(max);
    assertThat(ev.entriesOf(fx.address(3))).as("nothing of X is held: every admitted variant was refused").isZero();
    // X's budget is X's: A's own message on the same block still reaches the predicate (and is refused only for its own
    // missing SLH-DSA seal, which this enforcement demands of everybody)
    ev.observeCommit(ofA);
    assertThat(ev.verifications()).as("A's message is judged").isEqualTo(2L * max + 1);
    assertThat(fx.pqVerifyCalls()).as("A's Falcon seal is verified").isEqualTo(max + 1L);
  }

  private static SchemeSeal slhOfIndex(final int index, final int k) {
    return new SchemeSeal(SealSchemes.SLH_DSA_128S.wireId(), index, garbage(7856, k));
  }

  private static Bytes garbage(final int size, final int k) {
    return Bytes.concatenate(Bytes.repeat((byte) 0x5a, size - 4), Bytes.ofUnsignedInt(k));
  }

  @Test
  public void proposalBytesAreBounded() {
    final AereD412Fixture fx = new AereD412Fixture(4, false);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), null);
    final long big = 1L << 20;
    int keptX = 0;
    for (int h = 0; h < W; h++) {
      for (int k = 0; k < AereDecisionEvidence.MAX_PROPOSALS_PER_AUTHOR; k++) {
        final TBlock blk = new TBlock(N + h, P, Bytes.ofUnsignedInt(h * 8L + k), 0, big);
        if (ev.observeProposedBlock(fx.address(3), blk, Optional.empty())) {
          keptX++;
        }
      }
    }
    assertThat(ev.proposalBytesOf(fx.address(3)))
        .as("one author's proposed blocks, in bytes")
        .isLessThanOrEqualTo(AereDecisionEvidence.MAX_PROPOSAL_BYTES_PER_AUTHOR);
    assertThat(ev.proposalBytes()).isLessThanOrEqualTo(AereDecisionEvidence.MAX_PROPOSAL_BYTES);
    assertThat(keptX)
        .as("X keeps what its byte budget holds and no more")
        .isEqualTo((int) (AereDecisionEvidence.MAX_PROPOSAL_BYTES_PER_AUTHOR / fx.sizeOf(new TBlock(N, P, Bytes.EMPTY, 0, big))));
    // an honest proposal of a child of b is still held, and Q2 goes through it
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    final TBlock c = new TBlock(N + 1, b.onchain(), Bytes.of(0x0c), 0);
    assertThat(ev.observeProposedBlock(fx.address(1), c, Optional.empty())).isTrue();
    ev.observeCommit(fx.commit(0, c, 0, -1, -1));
    ev.observeCommit(fx.commit(2, c, 0, -1, -1));
    assertThat(ev.childProofFor(b, List.of())).isPresent();
    // everything at or below the decided head is released
    ev.markDecidedHeight(N + W);
    assertThat(ev.proposalBytes()).isZero();
    assertThat(ev.proposalBytesOf(fx.address(3))).isZero();
  }

  @Test
  public void anIndexClaimIsNoSlotWithoutEnforcement() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), null);
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    ev.observeProposedBlock(fx.address(1), b, Optional.empty());
    // X = node 3: a valid ECDSA vote, whose Falcon seal claims index 0, then another claiming index 1
    assertThat(ev.observeCommit(fx.commit(3, b, 0, 0, 0))).isTrue();
    ev.observeCommit(fx.commit(3, b, 0, 1, 1));
    ev.observeCommit(fx.honest(2, b, 0));
    assertThat(ev.entriesOf(fx.address(3))).isLessThanOrEqualTo(AereDecisionEvidence.MAX_PER_AUTHOR);
    assertThat(ev.countedAuthors(N))
        .as("the slots are the recovered authors, not the claimed indexes")
        .containsExactlyInAnyOrderElementsOf(fx.addresses(3, 2));
    assertThat(ev.quorumFor(b)).as("X plus one honest is not a quorum, whatever indexes X claims").isEmpty();
    ev.observeCommit(fx.honest(1, b, 0));
    final AereDecisionEvidence.Proof proof = ev.quorumFor(b).orElseThrow();
    assertThat(proof.authors()).hasSize(proof.commits().size());
    assertThat(proof.authors()).containsExactlyInAnyOrderElementsOf(fx.addresses(3, 2, 1));
  }

  @Test
  public void q1NeedsOneRound() {
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.armed());
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    ev.observeCommit(fx.honest(0, b, 0));
    ev.observeCommit(fx.honest(1, b, 0));
    ev.observeCommit(fx.honest(2, b, 1));
    assertThat(ev.quorumFor(b)).as("2 votes at round 0 and 1 at round 1 are not a quorum of one round").isEmpty();
    assertThat(ev.countedAuthors(N)).as("all three were verified and counted").hasSize(3);
    ev.observeCommit(fx.honest(3, b, 0));
    final AereDecisionEvidence.Proof proof = ev.quorumFor(b).orElseThrow();
    assertThat(proof.round()).isZero();
    assertThat(proof.authors()).containsExactlyInAnyOrderElementsOf(fx.addresses(0, 1, 3));
  }

  @Test
  public void q1CountsInTheSetAfterTheParent() {
    final AereD412Fixture fx = new AereD412Fixture(5, true);
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    final Map<Hash, Collection<Address>> after = new HashMap<>();
    after.put(P, fx.addresses(0, 1, 2, 3));
    after.put(b.onchain(), fx.addresses(0, 1, 2, 4));
    final AereDecisionEvidence ev =
        collector(fx, sets(after, List.of(), fx.addresses(0, 1, 2, 3, 4)), fx.armed());
    ev.observeCommit(fx.honest(4, b, 0));
    ev.observeCommit(fx.honest(0, b, 0));
    ev.observeCommit(fx.honest(1, b, 0));
    assertThat(ev.quorumFor(b)).as("node 4 joins AFTER b: its vote is not one of set(b)").isEmpty();
    ev.observeCommit(fx.honest(3, b, 0));
    final AereDecisionEvidence.Proof proof = ev.quorumFor(b).orElseThrow();
    assertThat(proof.authors()).as("node 3 leaves after b and still decides b").containsExactlyInAnyOrderElementsOf(fx.addresses(0, 1, 3));
  }

  @Test
  public void q1UnderTheAnchorForm() {
    PqAnchorProducer.useConfigForTesting(
        new PqAnchorConfig(AereD412Fixture.CHAIN, D - 10, Map.of(D - 10, 0), OptionalInt.empty(), false));
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.armed());
    final TBlock b = new TBlock(N, P, Bytes.of(0x0b), 0);
    final Commit c0 = fx.honest(0, b, 2);
    final Bytes32 anchorForm = PqAnchor.commitMessage(AereD412Fixture.CHAIN, N, b.onchain().getBytes());
    assertThat(anchorForm).as("the anchor form is not the committed-seal digest").isNotEqualTo(Bytes32.wrap(c0.getDigest().getBytes()));
    assertThat(fx.registry.verifyAtOwnHead(N, 0, anchorForm, c0.getFalconSeal().orElseThrow().getSignature()))
        .as("the emitter path signs the anchor form over the round-0 hash")
        .isTrue();
    // node 1's seal over the plain committed-seal digest (the form below the anchor) must not count here
    final TBlock p2 = b.atRound(2);
    final Commit stale =
        fx.nodes
            .getMessageFactory(1)
            .createCommit(
                new ConsensusRoundIdentifier(N, 2),
                p2.getHash(),
                fx.nodes.getNode(1).getNodeKey().sign(Bytes32.wrap(p2.getHash().getBytes())),
                Optional.of(fx.falconSeal(1, 1, Bytes32.wrap(p2.getHash().getBytes()))));
    ev.observeCommit(c0);
    ev.observeCommit(stale);
    ev.observeCommit(fx.honest(2, b, 2));
    assertThat(ev.quorumFor(b)).as("a seal over the pre-anchor form does not count under the anchor").isEmpty();
    assertThat(ev.countedAuthors(N)).containsExactlyInAnyOrderElementsOf(fx.addresses(0, 2));
    ev.observeCommit(fx.honest(1, b, 2));
    final AereDecisionEvidence.Proof proof = ev.quorumFor(b).orElseThrow();
    assertThat(proof.round()).isEqualTo(2);
    assertThat(proof.authors()).containsExactlyInAnyOrderElementsOf(fx.addresses(0, 1, 2));
  }

  @Test
  public void aBlockProposedWithAnotherRoundHasNoCommitAuthor() {
    // the shape AereD412RealRoundTest shows Q1 cannot see below H_fin: the round-5 proposal carries a block written with round 0,
    // so the commit's digest is the round-0 form while its seal signs the round-5 form (QbftRound.commitHashFor)
    final AereD412Fixture fx = new AereD412Fixture(4, true);
    fx.installFinality();
    final TBlock proposedAtRoundZero = new TBlock(N, P, Bytes.of(0x0b), 0);
    final Hash commitHash = fx.blockInterface.replaceRoundForCommitBlock(proposedAtRoundZero, 5).getHash();
    final Commit c =
        fx.nodes
            .getMessageFactory(0)
            .createCommit(
                new ConsensusRoundIdentifier(N, 5),
                proposedAtRoundZero.getHash(),
                fx.nodes.getNode(0).getNodeKey().sign(Bytes32.wrap(commitHash.getBytes())),
                Optional.of(fx.falconSeal(0, 0, Bytes32.wrap(commitHash.getBytes()))));
    assertThat(c.getAuthor())
        .as("from H_fin the commit seal is recovered over the message digest: such a commit has no author")
        .isEqualTo(org.hyperledger.besu.consensus.common.bft.AerePqFinality.NO_AUTHOR);
    final List<Address> all = fx.addresses(0, 1, 2, 3);
    final AereDecisionEvidence ev = collector(fx, sets(Map.of(), all, all), fx.armed());
    assertThat(ev.observeCommit(c)).isFalse();
    assertThat(ev.observeCommit(fx.honest(0, proposedAtRoundZero, 5)))
        .as("control: the honest shape (the proposal's round in the block) has its author")
        .isTrue();
  }

  private static long highestSeen(final PqSealCache cache) throws ReflectiveOperationException {
    final Field f = PqSealCache.class.getDeclaredField("highestSeen");
    f.setAccessible(true);
    return f.getLong(cache);
  }

  private static long filesIn(final Path dir) throws IOException {
    try (Stream<Path> s = Files.walk(dir)) {
      return s.filter(Files::isRegularFile).count();
    }
  }
}
