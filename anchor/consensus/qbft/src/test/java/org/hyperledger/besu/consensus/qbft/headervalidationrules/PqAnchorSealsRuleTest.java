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
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.CHAIN_ID;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.H;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.VALIDATORS;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.extraData;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.header;
import static org.hyperledger.besu.consensus.qbft.headervalidationrules.PqAnchorTestSupport.parentHeader;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import org.hyperledger.besu.consensus.common.bft.BftContext;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.PqAnchor;
import org.hyperledger.besu.consensus.common.bft.PqAnchorConfig;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.validator.ValidatorProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.mainnet.BlockHeaderValidator;
import org.hyperledger.besu.ethereum.mainnet.HeaderValidationMode;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.OptionalInt;
import java.util.TreeMap;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;

/**
 * R2, the anchor seals rule.
 *
 * <p>The registry is injected rather than taken from the Falcon singleton, so these tests exercise
 * the RULE: threshold, ordering, eligibility against the parent's validator set, message binding and
 * per-seal verification. Whether BouncyCastle's Falcon implementation verifies correctly is
 * FalconSealSupport's own surface, and is deliberately not re-tested here.
 *
 * <p>The most important test in this file is {@link
 * #acceptsAValidCertificateOverASubsetThisNodeNeverHeard()}. It is the one that proves the rule does
 * not do the thing that killed the previous design.
 */
public class PqAnchorSealsRuleTest {

  private static final long K_AT = H + 100L;

  private final PqAnchorConfig armed =
      new PqAnchorConfig(CHAIN_ID, H, Map.of(H, 0, K_AT, 5), OptionalInt.empty(), false);
  private final FakeRegistry registry = new FakeRegistry();
  private final PqAnchorSealsRule rule = new PqAnchorSealsRule(armed, registry);

  // ---------------------------------------------------------------------------------------------
  // Inert below H.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void belowHTheRuleIsInert() {
    final BlockHeader parent = parentHeader(H - 2L);
    final BlockHeader nonsense =
        header(
            H - 1L,
            parent.getHash(),
            extraData(Bytes32.random(), List.of(new FalconSeal(99, Bytes.of(1, 2, 3)))));
    assertThat(rule.validate(nonsense, parent, contextWith(VALIDATORS))).isTrue();
  }

  @Test
  public void anUnconfiguredAnchorIsInertAtEveryHeight() {
    final PqAnchorSealsRule inert =
        new PqAnchorSealsRule(PqAnchorConfig.never(CHAIN_ID), registry);
    final BlockHeader parent = parentHeader(K_AT + 4L);
    final BlockHeader nonsense =
        header(
            K_AT + 5L,
            parent.getHash(),
            extraData(Bytes32.random(), List.of(new FalconSeal(99, Bytes.of(1, 2, 3)))));
    assertThat(inert.validate(nonsense, parent, contextWith(VALIDATORS))).isTrue();
  }

  // ---------------------------------------------------------------------------------------------
  // Honest certificates.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void acceptsAQuorumCertificateOverTheParent() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of(0, 1, 2, 3, 4));
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isTrue();
  }

  @Test
  public void acceptsAValidCertificateOverASubsetThisNodeNeverHeard() {
    // A5, the attack that killed Option V, and the reason V2 exists. Measured on 200 consecutive
    // live headers read from two of our own nodes with identical block hashes: the seal SET differed
    // on 11 of them. A rule that compared the carried certificate with the local view would reject
    // roughly one header in eighteen with no attacker present. This rule never consults a local
    // view, so every well formed subset of eligible signers is accepted on its own merits.
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final ProtocolContext context = contextWith(VALIDATORS);
    for (final List<Integer> subset :
        List.of(
            List.of(0, 1, 2, 3, 4),
            List.of(0, 1, 2, 3, 5),
            List.of(2, 3, 4, 5, 6),
            List.of(0, 2, 4, 5, 6))) {
      final BlockHeader block = blockWithSigners(K_AT + 10L, parent, subset);
      assertThat(rule.validate(block, parent, context))
          .withFailMessage("subset %s should be accepted on its own merits", subset)
          .isTrue();
    }
  }

  @Test
  public void acceptsMoreThanTheThreshold() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of(0, 1, 2, 3, 4, 5, 6));
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isTrue();
  }

  @Test
  public void acceptsAnEmptyCertificateWhileTheThresholdIsZero() {
    final BlockHeader parent = parentHeader(H - 1L);
    final BlockHeader block = blockWithSigners(H, parent, List.of());
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isTrue();
  }

  // ---------------------------------------------------------------------------------------------
  // The four checks.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void rejectsACertificateBelowTheThresholdInForce() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of(0, 1, 2, 3));
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isFalse();
  }

  @Test
  public void rejectsAnEmptyCertificateOnceTheThresholdIsAboveZero() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of());
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isFalse();
  }

  @Test
  public void rejectsIndicesThatAreNotStrictlyIncreasing() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final List<FalconSeal> reordered =
        new ArrayList<>(sealsFor(parent, List.of(0, 1, 2, 3, 4)));
    Collections.reverse(reordered);
    final BlockHeader block =
        header(K_AT + 10L, parent.getHash(), extraData(Bytes32.random(), reordered));
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isFalse();
  }

  @Test
  public void rejectsAnIndexTheRegistryDoesNotBindToAnAddress() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final List<FalconSeal> seals = new ArrayList<>(sealsFor(parent, List.of(0, 1, 2, 3)));
    final Bytes32 message = PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    seals.add(new FalconSeal(42, FakeRegistry.sign(42, message)));
    final BlockHeader block =
        header(K_AT + 10L, parent.getHash(), extraData(Bytes32.random(), seals));
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isFalse();
  }

  @Test
  public void rejectsASignerThatWasNotAValidatorOfTheParent() {
    // Removal safety: a validator dropped before the parent no longer counts, even though its key is
    // still in the registry.
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of(0, 1, 2, 3, 6));
    final List<Address> shrunk = VALIDATORS.subList(0, 6);
    assertThat(rule.validate(block, parent, contextWith(shrunk))).isFalse();
    // and the same certificate over the full parent set is fine, so the refusal is about
    // eligibility and nothing else.
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isTrue();
  }

  @Test
  public void rejectsASignatureThatDoesNotVerify() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final List<FalconSeal> seals = new ArrayList<>(sealsFor(parent, List.of(0, 1, 2, 3)));
    seals.add(new FalconSeal(4, Bytes.repeat((byte) 0x5a, 655)));
    final BlockHeader block =
        header(K_AT + 10L, parent.getHash(), extraData(Bytes32.random(), seals));
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isFalse();
  }

  @Test
  public void rejectsSealsReplayedFromAnotherHeight() {
    // A6, first half: M binds the chain id, the block number and the block hash, so a certificate
    // that is genuine over a different parent is not material here.
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader otherParent = parentHeader(K_AT + 8L);
    final List<FalconSeal> foreign = sealsFor(otherParent, List.of(0, 1, 2, 3, 4));
    final BlockHeader block =
        header(K_AT + 10L, parent.getHash(), extraData(Bytes32.random(), foreign));
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isFalse();
  }

  @Test
  public void rejectsSealsReplayedFromAnotherChain() {
    // A6, second half: the 442807 proving chain runs the same binaries and can run the same keys.
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final Bytes32 foreignMessage =
        PqAnchor.commitMessage(442807L, parent.getNumber(), parent.getHash().getBytes());
    final List<FalconSeal> foreign = new ArrayList<>();
    for (final int index : List.of(0, 1, 2, 3, 4)) {
      foreign.add(new FalconSeal(index, FakeRegistry.sign(index, foreignMessage)));
    }
    final BlockHeader block =
        header(K_AT + 10L, parent.getHash(), extraData(Bytes32.random(), foreign));
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isFalse();
  }

  @Test
  public void rejectsTwoIndicesThatResolveToOneValidator() {
    // Strictly increasing indices stop a repeated INDEX. A malformed registry could still map two
    // distinct indices onto one address, which would let one validator be counted twice.
    final BlockHeader parent = parentHeader(K_AT + 9L);
    registry.bind(7, VALIDATORS.get(0));
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of(0, 1, 2, 3, 7));
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isFalse();
  }

  // ---------------------------------------------------------------------------------------------
  // D2, the adversarial review of 2026-08-02, reproduced against R2 itself.
  //
  // The dossier's T2, in its own words: "a header that passes both rules today is REJECTED the
  // moment index 0's Falcon key is rotated. Nothing else changes: same header, same parent, same
  // validator set." T3: "if the index is rebound to ANOTHER validator who is still in the current
  // set, the rule sees nothing."
  //
  // These two tests could not have been written before 2026-08-06. PqSignerRegistry carried a
  // height-less pair plus a default that forwarded the height-aware form to it, so every test
  // double in the tree - including the D2 harness's own RuleProbe - silently threw the height away
  // and answered from ONE key set. A fake with one key set cannot express a rotation, so it cannot
  // fail on one. The compiler now refuses that fake.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void d2t2AHeaderBelowARotationIsStillVerifiedUnderTheKEYSETITWASSEALEDUNDER() {
    // The T2 measurement, stated as a property rather than a scenario: an honest certificate over
    // parent P must still verify after the chain rotates index 0's key at a LATER height. The seals
    // are produced under generation 0, which is what was in force at P.
    final long rotationHeight = K_AT + 5_000L;
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of(0, 1, 2, 3, 4));
    final ProtocolContext context = contextWith(VALIDATORS);

    assertThat(rule.validate(block, parent, context))
        .describedAs("baseline: the certificate is honest before any rotation")
        .isTrue();

    registry.rotateKeyFrom(rotationHeight, 0, 1);

    assertThat(rule.validate(block, parent, context))
        .describedAs(
            "D2/T2: the SAME header, the SAME parent and the SAME validator set, after a key "
                + "rotation at a height ABOVE it. R2 must resolve keys at the parent's height. If "
                + "this is false the chain is unjoinable for every node that syncs after a rotation")
        .isTrue();
  }

  @Test
  public void d2t2ASealFromTheOLDKeyIsRefusedABOVETheRotation() {
    // The other side of the same coin, and the reason the test above is not satisfied by a rule
    // that ignores rotations entirely. Above the rotation height the old key must NOT verify -
    // otherwise "rotation" would mean nothing and a revoked key would keep signing forever.
    final long rotationHeight = K_AT + 5_000L;
    registry.rotateKeyFrom(rotationHeight, 0, 1);

    final BlockHeader parent = parentHeader(rotationHeight + 9L);
    final Bytes32 message =
        PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<FalconSeal> seals = new ArrayList<>();
    // index 0 signs with the RETIRED generation; the other four are honest.
    seals.add(new FalconSeal(0, FakeRegistry.sign(0, 0, message)));
    for (final int index : List.of(1, 2, 3, 4)) {
      seals.add(new FalconSeal(index, FakeRegistry.sign(index, message)));
    }
    final BlockHeader block =
        header(rotationHeight + 10L, parent.getHash(), extraData(Bytes32.random(), seals));

    assertThat(rule.validate(block, parent, contextWith(VALIDATORS)))
        .describedAs("a seal from the key the chain retired must not count above the rotation")
        .isFalse();
  }

  @Test
  public void d2t3ARebindingOfAnIndexToAnotherCURRENTValidatorIsNotSeenByR2() {
    // T3, and this test is here to keep an OPEN finding open rather than to prove a repair.
    //
    // Measured, not argued: PqAnchorSealsRule credits a seal to whatever address the registry hands
    // back for its index, checks that address against the parent's validator set, and never asks
    // which KEY signed. So rebinding index 0 to validator 5 - who is in the set - is invisible: the
    // seal was produced by index 0's key and is credited to validator 5.
    //
    // The height-indexed registry NARROWS this: a rebinding changes the registry's canonical hash
    // (PqRegistryHash.java:274-277 puts the address in the pre-image), so it cannot happen without
    // a new scheduled epoch that every node must be given. It does not CLOSE it: whoever writes
    // that epoch can write the rebinding into it and the whole fleet will accept it. Closing it
    // needs eligibility DERIVED from the Falcon key rather than bound to it by configuration.
    final long rebindHeight = K_AT + 5_000L;
    final BlockHeader parent = parentHeader(rebindHeight + 9L);
    // Validator 5 does not sign; index 0's key does. After the rebinding the seal is credited to 5.
    registry.rebindFrom(rebindHeight, 0, VALIDATORS.get(5));

    final Bytes32 message =
        PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<FalconSeal> seals = new ArrayList<>();
    for (final int index : List.of(0, 1, 2, 3, 4)) {
      seals.add(new FalconSeal(index, FakeRegistry.sign(index, message)));
    }
    final BlockHeader block =
        header(rebindHeight + 10L, parent.getHash(), extraData(Bytes32.random(), seals));

    assertThat(rule.validate(block, parent, contextWith(VALIDATORS)))
        .describedAs(
            "D2/T3 IS STILL OPEN: R2 accepts a certificate in which index 0's key is credited to "
                + "validator 5. When this assertion has to be flipped to isFalse(), T3 has been "
                + "closed and this comment is the record of when it was not")
        .isTrue();
  }

  // ---------------------------------------------------------------------------------------------
  // Fail-closed on everything else.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void rejectsWhenTheParentIsMissingOrIsNotTheNamedParent() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of(0, 1, 2, 3, 4));
    final ProtocolContext context = contextWith(VALIDATORS);
    assertThat(rule.validate(block, null, context)).isFalse();
    assertThat(rule.validate(block, parentHeader(K_AT + 8L), context)).isFalse();
  }

  @Test
  public void rejectsWhenTheParentValidatorSetCannotBeResolved() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of(0, 1, 2, 3, 4));
    assertThat(rule.validate(block, parent, contextWith(Collections.emptyList()))).isFalse();
    assertThat(rule.validate(block, parent, contextWith(null))).isFalse();
  }

  @Test
  public void rejectsUndecodableExtraData() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader broken =
        header(K_AT + 10L, parent.getHash(), Bytes.fromHexString("0xdeadbeef"));
    assertThat(rule.validate(broken, parent, contextWith(VALIDATORS))).isFalse();
  }

  // ---------------------------------------------------------------------------------------------
  // Where it runs.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void includeInLightValidationIsFalseAndTheRuleIsSkippedThere() {
    assertThat(rule.includeInLightValidation()).isFalse();
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader tooFew = blockWithSigners(K_AT + 10L, parent, List.of(0, 1));
    final ProtocolContext context = contextWith(VALIDATORS);
    final BlockHeaderValidator validator =
        new BlockHeaderValidator.Builder().addRule(rule).build();
    // Skipped in every light mode: this is the expensive half, and R1 already carries the binding
    // into light validation.
    assertThat(validator.validateHeader(tooFew, parent, context, HeaderValidationMode.LIGHT))
        .isTrue();
    assertThat(
            validator.validateHeader(
                tooFew, parent, context, HeaderValidationMode.LIGHT_SKIP_DETACHED))
        .isTrue();
    // And decisive in full validation.
    assertThat(validator.validateHeader(tooFew, parent, context, HeaderValidationMode.FULL))
        .isFalse();
  }

  // ---------------------------------------------------------------------------------------------
  // Helpers.
  // ---------------------------------------------------------------------------------------------

  private List<FalconSeal> sealsFor(final BlockHeader parent, final List<Integer> indices) {
    final Bytes32 message = PqAnchor.commitMessage(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes());
    final List<FalconSeal> seals = new ArrayList<>();
    for (final int index : indices) {
      seals.add(new FalconSeal(index, FakeRegistry.sign(index, message)));
    }
    return PqAnchor.sortedByIndex(seals);
  }

  /**
   * A header carrying an honest certificate from the given signers. vanityData is set to the correct
   * anchor digest so that a header built here would also satisfy R1; R2 does not read it.
   */
  private BlockHeader blockWithSigners(
      final long number, final BlockHeader parent, final List<Integer> indices) {
    final List<FalconSeal> seals = sealsFor(parent, indices);
    final Bytes32 digest =
        PqAnchor.anchorDigest(CHAIN_ID, parent.getNumber(), parent.getHash().getBytes(), seals);
    return header(number, parent.getHash(), extraData(digest, seals));
  }

  private ProtocolContext contextWith(final Collection<Address> parentValidators) {
    final ValidatorProvider validatorProvider =
        mock(ValidatorProvider.class, withSettings().strictness(Strictness.LENIENT));
    when(validatorProvider.getValidatorsForBlock(any())).thenReturn(parentValidators);
    final BftContext bftContext =
        mock(BftContext.class, withSettings().strictness(Strictness.LENIENT));
    when(bftContext.getValidatorProvider()).thenReturn(validatorProvider);
    when(bftContext.as(any())).thenReturn(bftContext);
    return new ProtocolContext.Builder().withConsensusContext(bftContext).build();
  }

  /**
   * A registry with the same shape as the Falcon one: index to address, plus a verifier. The fake
   * signature is a deterministic function of the index AND the message, so replaying a genuine seal
   * at another height or on another chain fails exactly as a real Falcon verification would.
   */
  private static final class FakeRegistry implements PqSignerRegistry {

    /** Epoch start height to the index-to-address binding in force from there. */
    private final NavigableMap<Long, Map<Integer, Address>> epochs = new TreeMap<>();

    /**
     * Epoch start height to the KEY GENERATION in force from there. The fake signature is a
     * function of the generation, so "rotate index 0's key" and "rebind index 0 to another
     * validator" are two DIFFERENT edits here, exactly as they are on the wire. T2 is the first,
     * T3 the second.
     */
    private final NavigableMap<Long, Integer> generations = new TreeMap<>();

    private FakeRegistry() {
      final Map<Integer, Address> genesisEpoch = new HashMap<>();
      for (int i = 0; i < VALIDATORS.size(); i++) {
        genesisEpoch.put(i, VALIDATORS.get(i));
      }
      epochs.put(0L, genesisEpoch);
      generations.put(0L, 0);
    }

    void bind(final int index, final Address address) {
      epochs.get(epochs.firstKey()).put(index, address);
    }

    /**
     * D2/T2. From {@code from}, index {@code index} answers to a NEW key generation. Everything
     * else - the address binding, the validator set, the parent - is untouched, which is the whole
     * point of the T2 measurement: a header that verified yesterday must still verify today.
     */
    void rotateKeyFrom(final long from, final int index, final int generation) {
      final Map<Integer, Address> carried = new HashMap<>(epochs.floorEntry(from).getValue());
      epochs.put(from, carried);
      generations.put(from, generation);
      rotatedIndex = index;
    }

    /**
     * D2/T3. From {@code from}, index {@code index} answers to a DIFFERENT validator address, keys
     * untouched. The seal is then credited to a validator that did not sign it.
     */
    void rebindFrom(final long from, final int index, final Address address) {
      final Map<Integer, Address> carried = new HashMap<>(epochs.floorEntry(from).getValue());
      carried.put(index, address);
      epochs.put(from, carried);
      generations.put(from, generations.floorEntry(from).getValue());
    }

    private int rotatedIndex = -1;

    static Bytes sign(final int index, final Bytes message) {
      return sign(index, 0, message);
    }

    static Bytes sign(final int index, final int generation, final Bytes message) {
      final byte[] out = new byte[655];
      out[0] = (byte) index;
      for (int i = 0; i < message.size() && i < 32; i++) {
        out[1 + i] = message.get(i);
      }
      for (int i = 33; i < out.length; i++) {
        out[i] = (byte) ((i * (index + 3) + 7 + generation * 31) & 0xFF);
      }
      return Bytes.wrap(out);
    }

    private int generationAt(final long blockNumber, final int validatorIndex) {
      final Integer g = generations.floorEntry(blockNumber).getValue();
      // Only the rotated index changes generation; every other index keeps generation 0.
      return (rotatedIndex < 0 || validatorIndex == rotatedIndex) ? g : 0;
    }

    // D2 HARDENING (a), 2026-08-06: the height-less pair is gone from PqSignerRegistry, so this
    // double can no longer inherit a default that throws the height away. That default is why the
    // original D2 harness (RuleProbe.java:115-131) returned the same verdict on repaired and
    // unrepaired code; a fake that cannot express a rotation cannot prove one is handled.
    @Override
    public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
      return addressForIndexAtHistoric(blockNumber, validatorIndex);
    }

    @Override
    public boolean verifyAtOwnHead(
        final long blockNumber,
        final int validatorIndex,
        final Bytes message,
        final Bytes signature) {
      return verifyAtHistoric(blockNumber, validatorIndex, message, signature);
    }

    @Override
    public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
      return epochs.floorEntry(blockNumber).getValue().get(validatorIndex);
    }

    @Override
    public boolean verifyAtHistoric(
        final long blockNumber,
        final int validatorIndex,
        final Bytes message,
        final Bytes signature) {
      return signature != null
          && signature.equals(sign(validatorIndex, generationAt(blockNumber, validatorIndex), message));
    }

    @Override
    public String toString() {
      return "FakeRegistry";
    }
  }

  // ---------------------------------------------------------------------------------------------
  // D2 HARDENING (b-v2), 2026-08-06. WHICH DOOR R2 GOES THROUGH, measured by behaviour, not by
  // name.
  //
  // The shape chosen here admits its own weakness: the compiler forces you to CHOOSE between
  // addressForIndexAtHistoric and addressForIndexAtOwnHead, but it does not force you to choose
  // CORRECTLY. Both have the same type and both are total, so a future patch that moves this call
  // onto the OWN-HEAD door reopens D2 without anything going red, because the OWN-HEAD door is
  // precisely the one that always answers.
  //
  // The two assertions below are the lock. The registry they run against answers DIFFERENTLY on
  // the two doors, which no real registry does; that is exactly why it can say which door was
  // opened. The pair also carries its positive control built in: if R2 called NEITHER door, the
  // first assertion would pass and the second would fail.
  // ---------------------------------------------------------------------------------------------

  @Test
  public void r2GoesThroughTheHISTORYDoorAndThroughNothingElse() {
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of(0, 1, 2, 3, 4));
    final ProtocolContext context = contextWith(VALIDATORS);

    assertThat(rule.validate(block, parent, context))
        .describedAs("baseline: the same header is accepted by the ordinary registry")
        .isTrue();

    final PqAnchorSealsRule peUsaIstorie =
        new PqAnchorSealsRule(armed, new OneDoorRegistry(registry, false));
    assertThat(peUsaIstorie.validate(block, parent, context))
        .describedAs(
            "the HISTORY door refuses everything and the OWN-HEAD door answers everything. R2 must "
                + "REJECT. If this is true, R2 is reading the own-head door, which means it would "
                + "answer a header it received from the registry in force at this node's head - "
                + "and that is D2 verbatim")
        .isFalse();

    final PqAnchorSealsRule peUsaCap =
        new PqAnchorSealsRule(armed, new OneDoorRegistry(registry, true));
    assertThat(peUsaCap.validate(block, parent, context))
        .describedAs(
            "and the mirror image: the HISTORY door answers, the OWN-HEAD door refuses, and R2 "
                + "ACCEPTS. Without this second half the first could pass on a rule that calls "
                + "neither door at all")
        .isTrue();
  }

  /**
   * A registry that answers on exactly ONE of the two doors and refuses on the other. No real
   * registry behaves like this; that is the point - it is an instrument for asking which door a
   * caller opened, and it is the only kind of double that can catch a call site moved to the wrong
   * one.
   */
  private static final class OneDoorRegistry implements PqSignerRegistry {
    private final PqSignerRegistry delegate;
    private final boolean historyAnswers;

    private OneDoorRegistry(final PqSignerRegistry delegate, final boolean historyAnswers) {
      this.delegate = delegate;
      this.historyAnswers = historyAnswers;
    }

    @Override
    public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
      return historyAnswers ? delegate.addressForIndexAtHistoric(blockNumber, validatorIndex) : null;
    }

    @Override
    public boolean verifyAtHistoric(
        final long blockNumber,
        final int validatorIndex,
        final Bytes message,
        final Bytes signature) {
      return historyAnswers
          && delegate.verifyAtHistoric(blockNumber, validatorIndex, message, signature);
    }

    @Override
    public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
      return historyAnswers ? null : delegate.addressForIndexAtOwnHead(blockNumber, validatorIndex);
    }

    @Override
    public boolean verifyAtOwnHead(
        final long blockNumber,
        final int validatorIndex,
        final Bytes message,
        final Bytes signature) {
      return !historyAnswers
          && delegate.verifyAtOwnHead(blockNumber, validatorIndex, message, signature);
    }

    @Override
    public String toString() {
      return "OneDoorRegistry{historyAnswers=" + historyAnswers + "}";
    }
  }

  @Test
  public void rejectsAnInvalidSignatureInEVERYPositionOfTheCertificate() {
    // Added 2026-08-02 after a planted defect proved this was missing.
    //
    // The three signature tests above are all satisfied by a rule that skips the verification of
    // ONE chosen position: rejectsASignatureThatDoesNotVerify puts its bad seal LAST, and the two
    // replay tests make EVERY seal bad, so any one of them still fails on some other seal. A rule
    // mutated to skip exactly the first seal's verification left all 187 tests of consensus:qbft
    // green. An off-by-one in this loop, a stray continue, or a short-circuit on the first element
    // is exactly that shape of bug, and it would have shipped.
    //
    // This test walks the bad signature through every position, so no per-position skip survives.
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final List<Integer> signers = List.of(0, 1, 2, 3, 4);
    for (int position = 0; position < signers.size(); position++) {
      final List<FalconSeal> seals = new ArrayList<>(sealsFor(parent, signers));
      final FalconSeal good = seals.get(position);
      seals.set(
          position, new FalconSeal(good.getValidatorIndex(), Bytes.repeat((byte) 0x5a, 655)));
      final BlockHeader block =
          header(K_AT + 10L, parent.getHash(), extraData(Bytes32.random(), seals));
      assertThat(rule.validate(block, parent, contextWith(VALIDATORS)))
          .describedAs("certificate with the only invalid signature at position %d", position)
          .isFalse();
    }
  }

  @Test
  public void acceptsTheSameCertificateWhenEveryPositionIsHonest() {
    // The negative control for the test above: without it, a rule that rejected EVERYTHING would
    // pass the per-position walk and prove nothing at all.
    final BlockHeader parent = parentHeader(K_AT + 9L);
    final BlockHeader block = blockWithSigners(K_AT + 10L, parent, List.of(0, 1, 2, 3, 4));
    assertThat(rule.validate(block, parent, contextWith(VALIDATORS))).isTrue();
  }
}
