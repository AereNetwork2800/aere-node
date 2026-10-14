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
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.BlockAddedEvent;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.plugin.data.AddedBlockContext.EventType;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * AERE D-412 Rule B1: finalized/safe follow the last certified anchor's parent, monotonically, and a
 * forged between-anchor block can never be reported final. Anchors every 32 from 96 (K=3); the
 * certificate predicate is a set of heights that "carry" one, so a planted defect in the rule (an
 * anchor without certificate moving the tag, a lower height moving it back, a non-anchor moving it)
 * turns exactly one of these red.
 */
class AerePqFinalityTagsTest {

  private static final long ANCHOR_BLOCK = 96L;
  private static final int INTERVAL = 32;

  private PqAnchorConfig config;
  private MutableBlockchain blockchain;
  private final Map<Long, BlockHeader> byNumber = new HashMap<>();
  private final Map<Hash, BlockHeader> byHash = new HashMap<>();
  private final Set<Long> certified = new HashSet<>();

  @BeforeEach
  void setUp() {
    config =
        new PqAnchorConfig(2800L, ANCHOR_BLOCK, Map.of(ANCHOR_BLOCK, 3), OptionalInt.empty(), false)
            .withAnchorInterval(OptionalInt.of(INTERVAL));
    blockchain = mock(MutableBlockchain.class);
    // a linear chain 0..200 with deterministic hashes; header(n).parentHash == hash(header(n-1))
    Hash prev = Hash.ZERO;
    for (long n = 0; n <= 200; n++) {
      final BlockHeader h = new BlockHeaderTestFixture().number(n).parentHash(prev).buildHeader();
      byNumber.put(n, h);
      byHash.put(h.getHash(), h);
      prev = h.getHash();
    }
    when(blockchain.getBlockHeader(anyLong())).thenAnswer(i -> Optional.ofNullable(byNumber.get(i.getArgument(0, Long.class))));
    when(blockchain.getBlockHeader(any(Hash.class))).thenAnswer(i -> Optional.ofNullable(byHash.get(i.getArgument(0, Hash.class))));
  }

  private AerePqFinalityTags tagsWithHead(final long head) {
    when(blockchain.getChainHeadHeader()).thenReturn(byNumber.get(head));
    return AerePqFinalityTags.install(config, blockchain, h -> certified.contains(h.getNumber()));
  }

  private BlockAddedEvent headAdvanced(final long n) {
    final BlockAddedEvent e = mock(BlockAddedEvent.class);
    when(e.isNewCanonicalHead()).thenReturn(true);
    when(e.getHeader()).thenReturn(byNumber.get(n));
    when(e.getEventType()).thenReturn(EventType.HEAD_ADVANCED);
    return e;
  }

  private BlockAddedEvent reorgTo(final long n, final long commonAncestor) {
    final BlockAddedEvent e = mock(BlockAddedEvent.class);
    when(e.isNewCanonicalHead()).thenReturn(true);
    when(e.getHeader()).thenReturn(byNumber.get(n));
    when(e.getEventType()).thenReturn(EventType.CHAIN_REORG);
    when(e.getCommonAncestorHash()).thenReturn(byNumber.get(commonAncestor).getHash());
    return e;
  }

  @Test
  void theConfigurationUnderTestHasAnchorsEveryThirtyTwoFromNinetySix() {
    assertThat(config.anchorAppliesAt(96)).isTrue();
    assertThat(config.anchorAppliesAt(128)).isTrue();
    assertThat(config.anchorAppliesAt(129)).isFalse();
    assertThat(config.anchorAppliesAt(95)).isFalse();
  }

  @Test
  void startupScanFinalizesTheParentOfTheLastCertifiedAnchorBelowTheHead() {
    certified.add(96L);
    certified.add(128L);
    final AerePqFinalityTags tags = tagsWithHead(140);
    verify(blockchain, times(1)).setFinalized(byNumber.get(127L).getHash());
    verify(blockchain, times(1)).setSafeBlock(byNumber.get(127L).getHash());
    assertThat(tags.finalizedNumber()).isEqualTo(127L);
  }

  @Test
  void startupWithNoCertifiedAnchorInTwoIntervalsSetsNothing() {
    final AerePqFinalityTags tags = tagsWithHead(140); // 96 and 128 are anchor heights, none certified
    verify(blockchain, never()).setFinalized(any());
    assertThat(tags.finalizedNumber()).isEqualTo(-1L);
  }

  @Test
  void aCertifiedAnchorAtTheHeadFinalizesItsParent() {
    certified.add(96L);
    final AerePqFinalityTags tags = tagsWithHead(100); // finalized 95
    certified.add(128L);
    tags.onBlockAdded(headAdvanced(128));
    verify(blockchain).setFinalized(byNumber.get(127L).getHash());
    verify(blockchain).setSafeBlock(byNumber.get(127L).getHash());
    assertThat(tags.finalizedNumber()).isEqualTo(127L);
  }

  @Test
  void aBetweenAnchorHeadNeverMovesTheTags_thisIsWhatKeepsAForgedTailOutOfFinalized() {
    certified.add(96L);
    final AerePqFinalityTags tags = tagsWithHead(100);
    for (long n = 101; n < 128; n++) {
      certified.add(n); // even if a between-anchor header somehow "carried" a certificate
      tags.onBlockAdded(headAdvanced(n));
    }
    verify(blockchain, times(1)).setFinalized(any()); // only the startup one (95)
    assertThat(tags.finalizedNumber()).isEqualTo(95L);
  }

  @Test
  void anAnchorHeightWithoutACertificateDoesNotMoveTheTags() {
    certified.add(96L);
    final AerePqFinalityTags tags = tagsWithHead(100);
    tags.onBlockAdded(headAdvanced(128)); // 128 not certified
    verify(blockchain, times(1)).setFinalized(any());
    assertThat(tags.finalizedNumber()).isEqualTo(95L);
  }

  @Test
  void theTagsAreMonotonic_aLowerCertifiedAnchorNeverMovesThemBack() {
    certified.add(96L);
    certified.add(128L);
    final AerePqFinalityTags tags = tagsWithHead(140); // finalized 127
    tags.onBlockAdded(headAdvanced(96)); // certified, but lower
    verify(blockchain, times(1)).setFinalized(any());
    assertThat(tags.finalizedNumber()).isEqualTo(127L);
  }

  @Test
  void aReorgBelowTheFinalizedBlockIsNotFollowedBackwards() {
    certified.add(96L);
    certified.add(128L);
    final AerePqFinalityTags tags = tagsWithHead(140); // finalized 127
    tags.onBlockAdded(reorgTo(130, 100)); // common ancestor 100 < 127: logged, not moved
    verify(blockchain, times(1)).setFinalized(any());
    assertThat(tags.finalizedNumber()).isEqualTo(127L);
  }

  @Test
  void aNonCanonicalEventIsIgnored() {
    certified.add(96L);
    certified.add(128L);
    final AerePqFinalityTags tags = tagsWithHead(100); // finalized 95
    final BlockAddedEvent fork = mock(BlockAddedEvent.class);
    when(fork.isNewCanonicalHead()).thenReturn(false);
    when(fork.getHeader()).thenReturn(byNumber.get(128L));
    tags.onBlockAdded(fork);
    assertThat(tags.finalizedNumber()).isEqualTo(95L);
  }

  @Test
  void headersAreLinkedByParentHashInTheFixture() {
    assertThat(byNumber.get(128L).getParentHash()).isEqualTo(byNumber.get(127L).getHash());
    assertThat(byNumber.get(127L).getHash().size()).isEqualTo(32);
  }

  // --- the certificate predicate: the controller feeds carriesCertificate(decode(header)) into install(),
  //     so it decides which anchors move the tags. On a stage-5 chain the certificate is the v2 (hybrid) list
  //     and getFalconSeals() is empty; a predicate that read only the v1 list never fired (rep28098 rehearsal,
  //     2026-09-26). These three cases are the control that both fields are read.

  private static BftExtraData extraWith(final List<FalconSeal> v1, final List<SchemeSeal> v2) {
    return new BftExtraData(
        Bytes.EMPTY, Collections.emptyList(), Optional.empty(), 0, Collections.emptyList(), v1, v2, BftExtraData.NO_CERTIFICATE_ROUND);
  }

  @Test
  void carriesCertificate_trueForAV1FalconList() {
    assertThat(
            AerePqFinalityTags.carriesCertificate(
                extraWith(List.of(new FalconSeal(0, Bytes.of(1, 2, 3))), Collections.emptyList())))
        .isTrue();
  }

  @Test
  void carriesCertificate_trueForAV2HybridCertificate_thisIsTheStage5AnchorThatWasBeingMissed() {
    assertThat(
            AerePqFinalityTags.carriesCertificate(
                extraWith(
                    Collections.emptyList(),
                    List.of(new SchemeSeal((byte) 1, 0, Bytes.of(1, 2, 3))))))
        .isTrue();
  }

  @Test
  void carriesCertificate_falseWhenNeitherListIsPresent() {
    assertThat(
            AerePqFinalityTags.carriesCertificate(
                extraWith(Collections.emptyList(), Collections.emptyList())))
        .isFalse();
  }
}
