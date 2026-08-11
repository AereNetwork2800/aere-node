/*
 * Copyright contributors to Besu / Aere Network.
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
package org.hyperledger.besu.consensus.common.bft.blockcreation;

import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.FalconSealSupport;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqAnchorNotReadyException;
import org.hyperledger.besu.consensus.common.bft.PqSealCache;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE ANCHOR V2, THE PRODUCER SIDE: the proposer of block N chooses the certificate over
 * block N-1 out of what IT heard, writes it into element 6 of N's extraData, and writes the anchor
 * digest D of that certificate into all 32 bytes of N's vanityData.
 *
 * <p>WHY THE OBJECT MOVED. Option V summarised the certificate sitting in the PARENT's header.
 * Measured on the live chain, that object is not unique: over 200 consecutive headers read
 * simultaneously from two nodes with identical block hashes, seal ORDER differed on 68 and the seal
 * SET differed on 11, because RoundState keeps commits in a LinkedHashMap keyed on author and each
 * node writes what IT heard. V2 summarises an object ONE node writes, which reaches everybody as
 * the same bytes inside the same proposal. This class is that one node's choice.
 *
 * <p>THE ONE PLACE THE CERTIFICATE IS CHOSEN. Which heard seals are eligible, which of them
 * actually verify, whether there are enough of them, and what D is, are all decided here. Keeping
 * it in one method is not tidiness, it is the correctness argument: the decision "can I propose"
 * and the bytes that go into the header are computed by the SAME code on the SAME inputs, so a
 * proposal can never be emitted that this node's own arithmetic already rejected. A verdict
 * computed by a different path than the run is the exact defect class this project keeps having to
 * fix.
 *
 * <p>WHAT IS SELECTED, in order, and each step is the mirror of a validator-side rule:
 *
 * <ol>
 *   <li>every seal heard for the parent, sorted by validator index (rule: strictly increasing);
 *   <li>dropped unless the index maps, through the address-bound Falcon registry, to an address in
 *       the validator set FOR THE PARENT (rule: eligible signer);
 *   <li>dropped unless the Falcon signature verifies over M(parent) (rule: k verifications);
 *   <li>refused entirely if fewer than K(N) survive (rule: k &gt;= K).
 * </ol>
 *
 * <p>SO THE PROPOSER NEVER EMITS A SEAL IT HAS NOT ITSELF VERIFIED. The cost is k Falcon
 * verifications per proposal, measured median 0.068 ms and p95 0.249 ms each, so five of them are
 * about 1.3 ms against a measured 517 ms block interval.
 *
 * <p>THE PROPOSER NEVER COMPARES ANYTHING WITH WHAT ITS PEERS HEARD, and nothing downstream does
 * either. That asymmetry is the whole reason V2 works where option V could not: a node that heard
 * seven seals accepts a five-seal certificate written by a node that heard five, because Falcon
 * verification is public.
 */
public final class PqAnchorProducer {

  private static final Logger LOG = LoggerFactory.getLogger(PqAnchorProducer.class);

  private static final AtomicBoolean LOGGED_ACTIVATION_THRESHOLD = new AtomicBoolean(false);

  private static volatile PqAnchorConfig config;

  private PqAnchorProducer() {}

  /**
   * The activation configuration this process produces blocks under.
   *
   * <p>Read once from system configuration and memoised. It is deliberately a process-wide value
   * rather than an injected one: the two producer entry points that need it (the QBFT block creator
   * factory and the sealing path in {@code QbftRound}) sit in different modules with no shared
   * construction site, and inventing one would mean threading a new argument through the QBFT round
   * factory for no gain. The honest cost is that this cannot be varied per instance inside one JVM,
   * which only matters for tests; {@link #useConfigForTesting(PqAnchorConfig)} covers that.
   *
   * @return the anchor configuration
   */
  public static PqAnchorConfig config() {
    PqAnchorConfig local = config;
    if (local == null) {
      synchronized (PqAnchorProducer.class) {
        local = config;
        if (local == null) {
          local = PqAnchorConfig.fromSystemConfiguration();
          warnIfActivationHeightCanRefuse(local);
          config = local;
        }
      }
    }
    return local;
  }

  /**
   * Override the memoised configuration. For tests, and for a controller builder that wants to feed
   * a genesis-derived configuration in before the first block is produced.
   *
   * @param replacement the configuration to use, or null to force a re-read
   */
  public static void useConfigForTesting(final PqAnchorConfig replacement) {
    synchronized (PqAnchorProducer.class) {
      config = replacement;
      LOGGED_ACTIVATION_THRESHOLD.set(false);
    }
  }

  /**
   * Whether a Falcon seal produced FOR this block must be signed over the V2 message M rather than
   * over the legacy ECDSA committed-seal hash.
   *
   * <p>ONE BLOCK EARLIER than {@link PqAnchorConfig#activeAt(long)}, and that offset is the whole
   * bootstrap of the scheme: the certificate carried by block H is made of seals over block H-1, so
   * H-1 must already be sealed in the new form. Every node flips at the same height because the
   * height is a pure function of the same configured H.
   *
   * @param blockNumber the number of the block being sealed
   * @return true iff the seal must be over M
   */
  public static boolean sealMessageIsAnchorForm(final long blockNumber) {
    final PqAnchorConfig cfg = config();
    // DELIBERATELY LEFT UNTOUCHED BY THE INTERVAL, 2026-08-07. With an interval in force,
    // seals made at heights that feed no anchor reach no certificate at all, so they are WASTE.
    // The temptation is to stop signing them. It is not done here, and the reason is that this
    // method decides the FORM of the seal: if the form depended on the interval, two nodes
    // reading the interval differently would sign different forms and would no longer recognise
    // each other. The form stays a function of H alone, which is the one value the fleet
    // coordinates anyway.
    //
    // The waste remains, and it is BANDWIDTH, not DISK: the seals still travel on the Commit
    // messages of every block, they simply no longer reach any header. The disk, which was the
    // problem, drops by a factor of <interval>. Cutting the pointless signing is done separately,
    // at the attachment gate, where it cannot change the form.
    return cfg.everActive() && blockNumber + 1L >= cfg.anchorBlock();
  }

  /**
   * Return the extra data the proposer should encode for a block on top of this parent.
   *
   * <p>Below the activation height the input is returned UNCHANGED, so pre-fork behaviour is
   * identical byte for byte and the 11.8 million existing blocks stay untouched. The gate is on the
   * block NUMBER, never on content.
   *
   * @param base the extra data the unmodified Besu path would have produced
   * @param parentHeader the parent header, whose number and ON-CHAIN hash bind the certificate
   * @param protocolContext the protocol context, used only to read the validator set for the parent
   * @return either {@code base} itself, or a copy carrying the certificate and the anchor digest
   * @throws PqAnchorNotReadyException when the staged threshold cannot be met, meaning this node
   *     must not propose at all this round
   */
  public static BftExtraData apply(
      final BftExtraData base,
      final BlockHeader parentHeader,
      final ProtocolContext protocolContext) {

    final PqAnchorConfig cfg = config();
    final long blockNumber = parentHeader.getNumber() + 1L;
    // THE SAME QUESTION BOTH RULES ASK, through the same method: anchorAppliesAt.
    // The producer and the validator have to agree on which heights carry a certificate. If the
    // producer wrote one where the rule does not ask for it, that would only be waste; if it
    // skipped one where the rule DOES ask for it, every block it proposes would be rejected. So
    // the same question is asked, not one that merely resembles it.
    if (!cfg.anchorAppliesAt(blockNumber)) {
      return base;
    }

    final long parentNumber = parentHeader.getNumber();
    final Bytes32 message =
        PqAnchor.commitMessage(cfg.chainId(), parentNumber, parentHeader.getHash().getBytes());

    final List<FalconSeal> heard =
        PqSealCache.instance().sealsFor(parentNumber, parentHeader.getHash());

    final PqSignerRegistry registry = PqSignerRegistry.falconSealSupport();
    final Set<Address> eligible = validatorsForParent(parentHeader, protocolContext);

    final List<FalconSeal> certificate = new ArrayList<>();
    final Set<Address> seen = new LinkedHashSet<>();
    // Integer.MAX_VALUE means "no cap", i.e. exactly what every node did before 2026-08-07.
    final int sealCap = cfg.maxSealsCarried().orElse(Integer.MAX_VALUE);
    int rejectedIneligible = 0;
    int rejectedInvalid = 0;
    // HEIGHT-RESOLVED LOOKUP (2026-08-06): the proposer resolves keys AT THE PARENT'S HEIGHT, the
    // same height R2 will use when it re-checks this certificate. Before this the producer asked a
    // height-less registry while R2 asked a height-resolved one, so at a rotation height the two
    // could disagree about which key set applies - the proposer would assemble a certificate the
    // fleet then refuses, and the round would fail for a reason no log named. Building and
    // validating now read the same question.
    for (final FalconSeal seal : PqAnchor.sortedByIndex(heard)) {
      // OWN-HEAD DOOR (b-v2): parentHeader is this node's own head - this method is
      // reached only from the proposer, building the block on top of it. Refusing here for a
      // missing schedule is what stopped block production in PqForkValidatorSetChangeTest.
      final Address signer =
          registry.addressForIndexAtOwnHead(parentNumber, seal.getValidatorIndex());
      if (signer == null || !eligible.contains(signer) || !seen.add(signer)) {
        rejectedIneligible++;
        continue;
      }
      if (!registry.verifyAtOwnHead(
          parentNumber, seal.getValidatorIndex(), message, seal.getSignature())) {
        rejectedInvalid++;
        continue;
      }
      certificate.add(seal);
      // THE COST CAP. K is a FLOOR, not a ceiling: without this break the proposer writes every
      // eligible seal it happened to hear, so a K=3 chain at N=7 carries four, five, six or seven.
      // Measured 2026-08-07 on a live seven-node run with the threshold at 4: 42 blocks carried 4
      // seals, 36 carried 5, 5 carried 6. At 666 bytes a seal that is roughly 1.7 times the header
      // bytes the same chain would write capped at K, and the extra buys NOTHING: what a verifier
      // demands is the threshold, not how many seals a proposer volunteers above it.
      //
      // The break is safe precisely because it is placed AFTER the eligibility and signature checks:
      // every seal counted here has already been verified, so stopping at the cap can never leave
      // the certificate short by including a bad one. And the cap can never be set below the highest
      // scheduled K, because PqAnchorConfig.withMaxSealsCarried refuses that at startup.
      //
      // Unset means no cap, which is exactly the behaviour of every node built before today.
      if (certificate.size() >= sealCap) {
        break;
      }
    }

    final int required = cfg.minSealsAt(blockNumber);
    if (certificate.size() < required) {
      throw new PqAnchorNotReadyException(
          parentNumber,
          certificate.size(),
          required,
          "Heard "
              + heard.size()
              + " seal(s) for parent hash "
              + parentHeader.getHash()
              + "; "
              + rejectedIneligible
              + " were not eligible signers (registry address-bound="
              + FalconSealSupport.instance().addressBound()
              + ", validators for the parent="
              + eligible.size()
              + ") and "
              + rejectedInvalid
              + " did not verify over M(parent). Schedule="
              + cfg.minSealsSchedule()
              + ". A node that has just restarted holds no seals until it takes part in one commit,"
              + " which costs at most one proposer turn.");
    }

    // The list is already ascending by index and de-duplicated by signer address; assert the format
    // invariant here rather than trusting the loop, because this is the exact property the digest
    // rule and the seals rule both depend on.
    if (!PqAnchor.hasStrictlyIncreasingIndices(certificate)) {
      throw new IllegalStateException(
          "AERE PQ-ANCHOR: assembled a certificate whose indices are not strictly increasing; "
              + "refusing to write it. This is a bug in the producer, not a configuration fault.");
    }

    final Bytes32 digest =
        PqAnchor.anchorDigest(
            cfg.chainId(), parentNumber, parentHeader.getHash().getBytes(), certificate);

    LOG.debug(
        "AERE PQ-ANCHOR: block {} carries a {}-seal certificate over parent {} (K={}), vanity D={}",
        blockNumber,
        certificate.size(),
        parentNumber,
        required,
        digest);

    return new BftExtraData(
        digest,
        base.getSeals(),
        base.getVote(),
        base.getRound(),
        base.getValidators(),
        certificate);
  }

  /**
   * The validator set FOR the parent block: the nodes that were entitled to seal it.
   *
   * <p>Taken for the PARENT, not for the block being built, because those are the nodes whose seals
   * a certificate over the parent may contain. On a validator-set change the two sets differ, and
   * using the wrong one would either admit a seal the validator side rejects or drop one it
   * accepts.
   */
  private static Set<Address> validatorsForParent(
      final BlockHeader parentHeader, final ProtocolContext protocolContext) {
    final Collection<Address> validators =
        protocolContext
            .getConsensusContext(BftContext.class)
            .getValidatorProvider()
            .getValidatorsForBlock(parentHeader);
    return new LinkedHashSet<>(validators);
  }

  /**
   * The first stage must not be able to block anything. K at the activation height itself has to be
   * 0, because block H's parent predates the fork and may carry no Falcon seals at all: measured,
   * the chain has ZERO today, 0 of 46 and 0 of 40 sampled headers, with the RLP element absent
   * entirely. A schedule that puts a positive threshold at H would make the proposer of H refuse,
   * and every proposer after it, which is a halt at the activation height. This does not throw, it
   * shouts: refusing to start on a threshold an operator may have chosen deliberately is not this
   * class's decision to make.
   */
  private static void warnIfActivationHeightCanRefuse(final PqAnchorConfig cfg) {
    if (!cfg.everActive() || !LOGGED_ACTIVATION_THRESHOLD.compareAndSet(false, true)) {
      return;
    }
    final int atActivation = cfg.minSealsAt(cfg.anchorBlock());
    if (atActivation > 0) {
      LOG.error(
          "AERE PQ-ANCHOR: the staged threshold at the ACTIVATION height {} is {}, not 0. Block H's "
              + "parent predates the fork and may carry no Falcon seals at all, so every proposer "
              + "at H would refuse and the chain would stop at exactly the height you armed it. "
              + "Open the schedule with {}:0 and raise K only at a later step.",
          cfg.anchorBlock(),
          atActivation,
          cfg.anchorBlock());
    } else {
      LOG.info(
          "AERE PQ-ANCHOR: producer armed. H={}, K(H)=0 as required, schedule={}.",
          cfg.anchorBlock(),
          cfg.minSealsSchedule());
    }
  }
}
