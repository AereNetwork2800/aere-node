/* AERE D-412 / capul decis, pasul 1: proba predicatului UNIC de numarare a unui Commit.
 *
 * Ce dovedeste fiecare caz:
 *  - commitValidatorAndPredicateAgreeOnEveryCase: pe o matrice de sapte cazuri (autor in afara
 *    setului, alta runda, alt digest, sigiliu ECDSA al altuia, fara sigiliu PQ, sigiliu PQ al altui
 *    index, vot bun) CommitValidator si AereVoteCounts dau ACELASI verdict, iar refuzurile vin in
 *    ordinea si cu textele de dinainte;
 *  - pqRefusalComesFromTheSharedPredicate: refuzul PQ il da predicatul insusi, prin
 *    PqCommitEnforcement. Plantarea "PQ oprit in predicat" il face ROSU, si ODATA cu el doua probe
 *    VECHI ale lui CommitValidator (CommitValidatorPqEnforcementTest): asta arata ca CommitValidator
 *    trece prin predicatul unic, nu printr-o copie;
 *  - messageValidatorTargetIsTheEmittersExpression (2026-09-30, a doua revizuire; fosta
 *    messageValidatorTargetIsTargetOf, CIRCULARA: compara iesirea lui Target.of cu Target.of): tinta
 *    pe care o primeste validatorul de productie (MessageValidator.SubsequentMessageValidator ->
 *    CommitValidator) e egala cu expresiile EMITATORULUI scrise aici (QbftRound), la rundele 0 si 2,
 *    fara ancora si cu ancora armata, iar commit-ul emitatorului trece prin validatorul de productie.
 *    Ca productia trece prin Target.of (nu printr-o copie) o arata plantarile din Target.of
 *    (tinta-lenesa-cu-runda, sigiliu-fara-runda), care o inrosesc impreuna cu
 *    MessageValidatorAnchorFormPlumbingTest (veche);
 *  - atRoundIsParametrizedOnTheRound: aceeasi tinta pentru acelasi bloc la doua runde are digesturi
 *    diferite, iar mesajul PQ sub ancora e digestul de sigiliu al rundei;
 *  - theEmitterPathAndTheTargetAgree (2026-09-30): commit-urile fixturii se fac acum pe drumul
 *    emitatorului (QbftRound), nu prin Target; aici se cere ca Target.atRound pe blocul in forma de
 *    runda 0 sa dea exact digestul, sigiliul ECDSA si mesajul PQ ale emitatorului, la rundele 0, 1, 3,
 *    fara ancora si cu ancora armata (forma de ancora peste amprenta de runda 0). In model; pe blocuri si
 *    mesaje reale o masoara AereD412RealHeadersTest si AereD412RealRoundTest. */
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.validation.AereD412Fixture.TBlock;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

public class AereVoteCountsTest {

  private static final long HEIGHT = 7_000L;

  private final AereD412Fixture fx = new AereD412Fixture(4, true);
  private final TBlock block =
      new TBlock(HEIGHT, Hash.hash(Bytes.of(1)), Bytes.of(0x0a), 0);
  private final TBlock other =
      new TBlock(HEIGHT, Hash.hash(Bytes.of(1)), Bytes.of(0x0b), 0);

  @AfterEach
  public void forgetAnchorConfig() {
    PqAnchorProducer.useConfigForTesting(null);
  }

  private AereVoteCounts.Target target(final int round) {
    return AereVoteCounts.Target.atRound(fx.blockInterface, block, HEIGHT, round);
  }

  private CommitValidator validatorFor(
      final Collection<Address> set, final AereVoteCounts.Target t, final PqCommitEnforcement e) {
    return new CommitValidator(set, t, e);
  }

  @Test
  public void commitValidatorAndPredicateAgreeOnEveryCase() {
    final List<Address> setOfThree = fx.addresses(0, 1, 2);
    final AereVoteCounts.Target t1 = target(1);
    final PqCommitEnforcement e = fx.armed();
    final List<Commit> cases = new ArrayList<>();
    final List<String> expectedPrefix = new ArrayList<>();
    cases.add(fx.honest(3, block, 1));
    expectedPrefix.add("did not originate from a recognized validator.");
    cases.add(fx.honest(0, block, 2));
    expectedPrefix.add("did not target expected round");
    cases.add(fx.honest(0, other, 1));
    expectedPrefix.add("did not contain expected digest");
    // node 1's message carrying node 0's committed seal: rebuilt with node 0's seal
    final Commit sealOfNode0 = fx.honest(0, block, 1);
    cases.add(
        fx.nodes
            .getMessageFactory(1)
            .createCommit(t1.round(), t1.digest(), sealOfNode0.getCommitSeal(), sealOfNode0.getFalconSeal()));
    expectedPrefix.add("Seal was not created by the message transmitter");
    cases.add(fx.commit(1, block, 1, -1, -1));
    expectedPrefix.add("AERE FULL-PQ: commit at height");
    cases.add(fx.commit(1, block, 1, 0, 0));
    expectedPrefix.add("AERE FULL-PQ: seal index 0 is bound to");
    cases.add(fx.honest(2, block, 1));
    expectedPrefix.add("");

    for (int i = 0; i < cases.size(); i++) {
      final Commit c = cases.get(i);
      final Optional<String> r =
          AereVoteCounts.refusal(c.getSignedPayload(), setOfThree, t1, e);
      final boolean validated = validatorFor(setOfThree, t1, e).validate(c);
      assertThat(validated).as("case %d: CommitValidator and the predicate agree", i).isEqualTo(r.isEmpty());
      if (expectedPrefix.get(i).isEmpty()) {
        assertThat(r).as("case %d counts", i).isEmpty();
      } else {
        assertThat(r).as("case %d refused", i).isPresent();
        assertThat(r.get()).as("case %d refusal text", i).startsWith(expectedPrefix.get(i));
      }
    }
  }

  @Test
  public void pqRefusalComesFromTheSharedPredicate() {
    final AereVoteCounts.Target t0 = target(0);
    final Optional<String> r =
        AereVoteCounts.refusal(
            fx.commit(1, block, 0, -1, -1).getSignedPayload(), fx.addresses(0, 1, 2, 3), t0, fx.armed());
    assertThat(r).as("a commit without a PQ seal, enforcement armed, must not count").isPresent();
    assertThat(r.get()).contains("carries NO post-quantum seal");
    final Optional<String> stolen =
        AereVoteCounts.refusal(
            fx.commit(3, block, 0, 1, 1).getSignedPayload(), fx.addresses(0, 1, 2, 3), t0, fx.armed());
    assertThat(stolen).as("node 3 carrying index 1's genuine seal must not count").isPresent();
    assertThat(stolen.get()).contains("a seal cannot vouch for someone else's vote");
  }

  @Test
  public void messageValidatorTargetIsTheEmittersExpression() {
    // 2026-09-30, second review: the old form compared SubsequentMessageValidator (which calls Target.of) with Target.of, so it
    // stayed green with a wrong Target.of and with a copy of it inside MessageValidator. Here the reference is the EMITTER's own
    // expressions (QbftRound: createCommit(round, block.getHash(), ...), commitHashFor, pqSealMessageFor with pqOnchainHashOf),
    // written out below, never taken from AereVoteCounts. That Target.of is the ROUTE of the production validator is shown by
    // the plants in Target.of (tinta-lenesa-cu-runda, sigiliu-fara-runda) turning this proof, and the older
    // MessageValidatorAnchorFormPlumbingTest, red.
    for (final boolean anchor : new boolean[] {false, true}) {
      PqAnchorProducer.useConfigForTesting(
          anchor
              ? new PqAnchorConfig(
                  AereD412Fixture.CHAIN, HEIGHT - 5, Map.of(HEIGHT - 5, 0), OptionalInt.empty(), false)
              : PqAnchorConfig.never(AereD412Fixture.CHAIN));
      for (final int round : new int[] {0, 2}) {
        final ConsensusRoundIdentifier rid = new ConsensusRoundIdentifier(HEIGHT, round);
        final TBlock proposal = block.atRound(round);
        final Hash emittedDigest = proposal.getHash();
        final Hash emittedCommitHash = fx.blockInterface.replaceRoundForCommitBlock(proposal, round).getHash();
        final Hash emittedPq =
            Hash.wrap(
                PqAnchorProducer.commitSealMessage(
                    HEIGHT,
                    () -> fx.blockInterface.replaceRoundForCommitBlock(proposal, 0).getHash().getBytes(),
                    emittedCommitHash,
                    round).orElseThrow());
        final MessageValidator.SubsequentMessageValidator smv =
            new MessageValidator.SubsequentMessageValidator(
                fx.addresses(0, 1, 2, 3), rid, proposal, fx.blockInterface);
        final AereVoteCounts.Target handed = smv.commitValidatorForTesting().targetForTesting();
        assertThat(handed.round()).as("anchor %s round %s: round", anchor, round).isEqualTo(rid);
        assertThat(handed.digest()).as("anchor %s round %s: digest", anchor, round).isEqualTo(emittedDigest);
        assertThat(handed.commitDigest())
            .as("anchor %s round %s: commit digest", anchor, round)
            .isEqualTo(emittedCommitHash);
        assertThat(handed.pqSealMessage())
            .as("anchor %s round %s: PQ seal message", anchor, round)
            .hasValue(emittedPq);
        assertThat(smv.validate(fx.honest(1, block, round)))
            .as("anchor %s round %s: the emitter's commit passes the production validator", anchor, round)
            .isTrue();
        // and the collector's parametrization, on the block in its stored (round-0) form, asks for the same
        final AereVoteCounts.Target viaAtRound = target(round);
        assertThat(viaAtRound.digest()).isEqualTo(emittedDigest);
        assertThat(viaAtRound.commitDigest()).isEqualTo(emittedCommitHash);
        assertThat(viaAtRound.pqSealMessage()).hasValue(emittedPq);
        if (anchor) {
          assertThat(emittedPq).as("control: under the anchor the PQ message is not the commit digest").isNotEqualTo(emittedCommitHash);
        }
      }
      PqAnchorProducer.useConfigForTesting(null);
    }
  }

  @Test
  public void atRoundIsParametrizedOnTheRound() {
    final AereVoteCounts.Target t0 = target(0);
    final AereVoteCounts.Target t1 = target(1);
    assertThat(t0.digest()).isEqualTo(block.onchain());
    assertThat(t1.digest()).isNotEqualTo(t0.digest());
    assertThat(t1.commitDigest()).isEqualTo(t1.digest());
    assertThat(t1.round().getRoundNumber()).isEqualTo(1);
    assertThat(t1.round().getSequenceNumber()).isEqualTo(HEIGHT);
  }

  @Test
  public void theEmitterPathAndTheTargetAgree() {
    for (final boolean anchor : new boolean[] {false, true}) {
      PqAnchorProducer.useConfigForTesting(
          anchor
              ? new PqAnchorConfig(
                  AereD412Fixture.CHAIN, HEIGHT - 5, Map.of(HEIGHT - 5, 0), OptionalInt.empty(), false)
              : PqAnchorConfig.never(AereD412Fixture.CHAIN));
      for (final int r : new int[] {0, 1, 3}) {
        final Commit c = fx.honest(1, block, r);
        final AereVoteCounts.Target t = target(r);
        assertThat(c.getDigest()).as("anchor %s round %s: digest", anchor, r).isEqualTo(t.digest());
        assertThat(
                AereVoteCounts.refusal(c.getSignedPayload(), fx.addresses(0, 1, 2, 3), t, fx.armed()))
            .as("anchor %s round %s: the emitter's commit counts against Target.atRound", anchor, r)
            .isEmpty();
        if (anchor) {
          assertThat(t.pqSealMessage())
              .hasValue(Hash.wrap(PqAnchor.commitMessage(AereD412Fixture.CHAIN, HEIGHT, block.onchain().getBytes())));
          assertThat(t.pqSealMessage()).isNotEqualTo(Optional.of(t.commitDigest()));
        } else {
          assertThat(t.pqSealMessage()).hasValue(t.commitDigest());
        }
      }
      PqAnchorProducer.useConfigForTesting(null);
    }
  }
}
