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
import static org.hyperledger.besu.consensus.common.bft.AereDecidedChainFixture.append;
import static org.hyperledger.besu.consensus.common.bft.AereDecidedChainFixture.chain;

import org.hyperledger.besu.consensus.common.bft.AereDecidedHead.Decided;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead.Outcome;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead.Persisted;
import org.hyperledger.besu.consensus.common.bft.AereDecidedHead.Proof;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE D-412 rule D, step 2: the decided head itself, on a REAL DefaultBlockchain. D only goes up;
 * it is written durably before anyone is told it moved, and a write that fails moves nothing; a
 * restart (Q6) takes back the highest decided block on the chain, never takes D from a file that names
 * an unknown block, the wrong height or fails its checksum (the unknown block stays a floor, from
 * 2026-10-01), and completes an advance that was written but not applied, taking the durable D FIRST and a
 * candidate off its line as a CONFLICT (teza Q3, D-470, 2026-10-01); below the proof height
 * (H_ev - 1, from 2026-10-01; H_ev before) the canonical head is decided and nothing is written (Q5);
 * an ancestor of D is decided and a sibling is not (Q4).
 */
class AereDecidedHeadTest {

  private final List<String> alarms = new ArrayList<>();

  private AereDecidedHead headOn(
      final MutableBlockchain chain, final long activation, final Path file) {
    return new AereDecidedHead(
        chain, activation, file, AereDecidedHead.DEFAULT_MAX_WALK, alarms::add);
  }

  @Test
  void theDecidedHeadOnlyGoesUp(@TempDir final Path tmp) {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block bStar = fx.child(line.get(4), 1L);
    final MutableBlockchain chain = chain(genesis);
    append(chain, line.subList(1, 5));
    append(chain, bStar);
    final AereDecidedHead head = headOn(chain, 1L, tmp.resolve(AereDecidedHead.FILE_NAME));
    final Decided top = new Decided(5L, bStar.getHash());

    assertThat(head.advance(bStar.getHash(), Proof.Q1)).isEqualTo(Outcome.ADVANCED);
    assertThat(head.advance(line.get(4).getHash(), Proof.Q4)).isEqualTo(Outcome.UNCHANGED);
    assertThat(head.decided()).as("D after proving its parent decided").isEqualTo(top);
    assertThat(head.advance(line.get(2).getHash(), Proof.Q3)).isEqualTo(Outcome.UNCHANGED);
    assertThat(head.decided()).as("D after proving an older ancestor decided").isEqualTo(top);
    assertThat(head.advance(bStar.getHash(), Proof.Q1)).isEqualTo(Outcome.UNCHANGED);
    assertThat(head.decided()).isEqualTo(top);
    assertThat(head.conflicts()).isZero();
    assertThat(alarms).isEmpty();
  }

  @Test
  void theDecidedHeadIsWrittenDurablyBeforeAnyoneIsToldItMoved(@TempDir final Path tmp)
      throws IOException {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block bStar = fx.child(line.get(4), 1L);
    final MutableBlockchain chain = chain(genesis);
    append(chain, line.subList(1, 5));
    append(chain, bStar);
    final Path file = tmp.resolve(AereDecidedHead.FILE_NAME);
    final AereDecidedHead head = headOn(chain, 1L, file);
    final Decided top = new Decided(5L, bStar.getHash());
    final List<Optional<Decided>> fileWhenTold = new ArrayList<>();
    head.onAdvanced(d -> fileWhenTold.add(AereDecidedHead.read(file).map(Persisted::decided)));

    assertThat(head.advance(bStar.getHash(), Proof.Q1)).isEqualTo(Outcome.ADVANCED);

    assertThat(fileWhenTold).as("the listener was told once").hasSize(1);
    assertThat(fileWhenTold.get(0)).as("the file when the listener was told").contains(top);
    final Optional<Persisted> onDisk = AereDecidedHead.read(file);
    assertThat(onDisk.map(Persisted::decided)).contains(top);
    assertThat(onDisk.map(Persisted::proof)).contains(Proof.Q1);
    assertThat(Files.readAllBytes(file)).isEqualTo(AereDecidedHead.encode(top, Proof.Q1));
    assertThat(new String(Files.readAllBytes(file), StandardCharsets.US_ASCII))
        .startsWith(AereDecidedHead.MAGIC + "\n");
    assertThat(Files.exists(tmp.resolve(AereDecidedHead.FILE_NAME + ".tmp")))
        .as("no temporary file left behind")
        .isFalse();
  }

  @Test
  void aWriteThatFailsLeavesTheDecidedHeadAndTheChainWhereTheyWere(@TempDir final Path tmp)
      throws IOException {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block bPrime = fx.child(line.get(4), 5L);
    final Block bStar = fx.child(line.get(4), 1L);
    final MutableBlockchain chain = chain(genesis);
    append(chain, line.subList(1, 5));
    append(chain, bPrime, bStar);
    assertThat(chain.getChainHeadHash()).as("fixture: B' is the head, B* a fork").isEqualTo(bPrime.getHash());
    // the file's directory is a regular file: every durable write fails
    final Path notADirectory = tmp.resolve("not-a-directory");
    Files.write(notADirectory, new byte[] {'x'});
    final AereDecidedHead head =
        headOn(chain, 1L, notADirectory.resolve(AereDecidedHead.FILE_NAME));
    final Decided before = head.decided();

    assertThat(head.advance(bStar.getHash(), Proof.Q1)).isEqualTo(Outcome.NOT_DURABLE);
    assertThat(head.decided()).as("D after a failed write").isEqualTo(before);
    assertThat(chain.getChainHeadHash()).as("the chain after a failed write").isEqualTo(bPrime.getHash());
    assertThat(head.notDurableCount()).isEqualTo(1L);
    assertThat(alarms).hasSize(1);
    assertThat(alarms.get(0)).startsWith("CRIT " + AereDecidedHead.CODE_NOT_DURABLE);
  }

  @Test
  void aRestartTakesBackTheHighestDecidedBlockThatIsOnTheChain(@TempDir final Path tmp) {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block bStar = fx.child(line.get(4), 1L);
    final Block d6 = fx.child(bStar, 1L);
    final MutableBlockchain chain = chain(genesis);
    append(chain, line.subList(1, 5));
    append(chain, bStar);
    final Path file = tmp.resolve(AereDecidedHead.FILE_NAME);
    assertThat(headOn(chain, 1L, file).advance(bStar.getHash(), Proof.Q1)).isEqualTo(Outcome.ADVANCED);
    append(chain, d6);
    final Decided fromFile = new Decided(5L, bStar.getHash());

    final AereDecidedHead restarted = headOn(chain, 1L, file);
    assertThat(restarted.decided())
        .as("before the restore only Q5 applies")
        .isEqualTo(new Decided(0L, genesis.getHash()));
    assertThat(restarted.restore(List.of())).as("D restored from the file").isEqualTo(fromFile);

    assertThat(headOn(chain, 1L, file).restore(List.of(d6.getHash())))
        .as("evidence above the file wins")
        .isEqualTo(new Decided(6L, d6.getHash()));

    chain.setFinalized(line.get(3).getHash());
    assertThat(headOn(chain, 1L, file).restore(List.of()))
        .as("a finalized tag below the file does not lower D")
        .isEqualTo(fromFile);
    assertThat(alarms).isEmpty();
  }

  @Test
  void aRestartIgnoresAFileThatNamesAnUnknownBlockOrFailsItsChecksumOrItsHeight(
      @TempDir final Path tmp) throws IOException {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block bStar = fx.child(line.get(4), 10L);
    final Block bPrime = fx.child(line.get(4), 1L);
    final Block cPrime = fx.child(bPrime, 1L);
    final MutableBlockchain chain = chain(genesis);
    append(chain, line.subList(1, 5));
    append(chain, bStar, bPrime, cPrime);
    assertThat(chain.getChainHeadHash()).as("fixture: B' -> C' is a fork").isEqualTo(bStar.getHash());
    final Path file = tmp.resolve(AereDecidedHead.FILE_NAME);
    final Decided onlyQ5 = new Decided(0L, genesis.getHash());

    AereDecidedHead.writeDurably(file, new Decided(5L, Hash.hash(Bytes.of(1, 2, 3))), Proof.Q1);
    assertThat(headOn(chain, 1L, file).restore(List.of())).as("an unknown block").isEqualTo(onlyQ5);

    AereDecidedHead.writeDurably(file, new Decided(7L, bStar.getHash()), Proof.Q1);
    assertThat(headOn(chain, 1L, file).restore(List.of())).as("the wrong height").isEqualTo(onlyQ5);

    // a well-formed file naming the fork block C', with one digit of its checksum changed: taken at
    // face value it would rewind the chain onto a block nobody decided
    final byte[] bad = AereDecidedHead.encode(new Decided(6L, cPrime.getHash()), Proof.Q1);
    final int last = bad.length - 2;
    bad[last] = (byte) (bad[last] == '0' ? '1' : '0');
    Files.write(file, bad);
    assertThat(headOn(chain, 1L, file).restore(List.of())).as("a wrong checksum").isEqualTo(onlyQ5);
    assertThat(chain.getChainHeadHash()).as("the chain after the restores").isEqualTo(bStar.getHash());
    // 2026-10-01 (second review of step 3): D is never taken from such a file, but a well-formed file
    // naming a block the chain does not hold is this node's own durable decision whose block was lost,
    // so it stays a FLOOR, announced once on the alarm path; the wrong height and the wrong checksum
    // are not records of a decision and raise nothing
    assertThat(alarms).as("one alarm: the floor of the unknown block").hasSize(1);
    assertThat(alarms.get(0)).startsWith("CRIT " + AereDecidedHead.CODE_FLOOR);
  }

  @Test
  void aRestartCompletesAnAdvanceThatWasWrittenButNotAppliedToTheChain(@TempDir final Path tmp)
      throws IOException {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block bPrime = fx.child(line.get(4), 5L);
    final Block cPrime = fx.child(bPrime, 5L);
    final Block bStar = fx.child(line.get(4), 1L);
    final MutableBlockchain chain = chain(genesis);
    append(chain, line.subList(1, 5));
    append(chain, bPrime, cPrime, bStar);
    assertThat(chain.getChainHeadHash()).as("fixture: the head is C'").isEqualTo(cPrime.getHash());
    final Path file = tmp.resolve(AereDecidedHead.FILE_NAME);
    // the node wrote D = B* and stopped before the chain was rewound onto it
    AereDecidedHead.writeDurably(file, new Decided(5L, bStar.getHash()), Proof.Q1);

    final AereDecidedHead head = headOn(chain, 1L, file);
    assertThat(head.restore(List.of())).isEqualTo(new Decided(5L, bStar.getHash()));
    assertThat(chain.getChainHeadHash()).as("the head after the restore").isEqualTo(bStar.getHash());
    assertThat(chain.getBlockHashByNumber(6L)).isEmpty();
    assertThat(head.conflicts()).isZero();
    assertThat(alarms).isEmpty();
  }

  /**
   * Teza Q3 (D-470, 2026-10-01): at a restart the durable D comes FIRST. The node wrote D = B* and
   * stopped before the chain was rewound onto it, while a heavier fork B' <- C' stayed canonical and a
   * finalized tag sits on C'. Until 2026-10-01 the candidates came first: C' (6) was taken, the durable
   * B* (5) could not complete under it, raised a CONFLICT, and D became C', a block off the line this
   * node had durably decided. Now B* is completed (the chain rewound onto it), C' is the CONFLICT, and D
   * stays B*.
   */
  @Test
  void aRestartCompletesTheDurableHeadBeforeACandidateOffItsLine(@TempDir final Path tmp)
      throws IOException {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block bPrime = fx.child(line.get(4), 5L);
    final Block cPrime = fx.child(bPrime, 5L);
    final Block bStar = fx.child(line.get(4), 1L);
    final MutableBlockchain chain = chain(genesis);
    append(chain, line.subList(1, 5));
    append(chain, bPrime, cPrime, bStar);
    assertThat(chain.getChainHeadHash()).as("fixture: the head is C'").isEqualTo(cPrime.getHash());
    final Path file = tmp.resolve(AereDecidedHead.FILE_NAME);
    AereDecidedHead.writeDurably(file, new Decided(5L, bStar.getHash()), Proof.Q1);
    chain.setFinalized(cPrime.getHash());

    final AereDecidedHead head = headOn(chain, 1L, file);
    assertThat(head.restore(List.of()))
        .as("the durable B* comes first; the tag on C', off its line, does not move D")
        .isEqualTo(new Decided(5L, bStar.getHash()));
    assertThat(chain.getChainHeadHash()).as("the chain was rewound onto B*").isEqualTo(bStar.getHash());
    assertThat(head.conflicts()).as("the candidate off the durable line is a conflict").isEqualTo(1L);
    assertThat(alarms).hasSize(1);
    assertThat(alarms.get(0)).startsWith("CRIT " + AereDecidedHead.CODE_CONFLICT);
  }

  /**
   * Teza Q3 (D-470, 2026-10-01), the same order when the durable block is lost: the file names a block
   * at 5 the chain does not hold (the floor), and a finalized tag sits on the canonical block 6, whose
   * ancestor at 5 is another block. Until 2026-10-01 the tag was taken (D = 6) and the floor dropped
   * silently, since it was below D. Now the tag is a CONFLICT, D stays below the floor, and the node
   * neither proposes nor votes up to 5 until the recorded block is stored again.
   */
  @Test
  void aRestartKeepsTheDurableFloorAgainstACandidateOffItsLine(@TempDir final Path tmp)
      throws IOException {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 6);
    final MutableBlockchain chain = chain(genesis);
    append(chain, line.subList(1, 7));
    final Path file = tmp.resolve(AereDecidedHead.FILE_NAME);
    final Decided lost = new Decided(5L, Hash.hash(Bytes.of(5, 5, 5)));
    AereDecidedHead.writeDurably(file, lost, Proof.Q1);
    chain.setFinalized(line.get(6).getHash());

    final AereDecidedHead head = headOn(chain, 1L, file);
    final Decided restored = head.restore(List.of());
    assertThat(restored.number())
        .as("the tag on 6 does not carry the recorded block at 5: D stays below the floor")
        .isLessThan(5L);
    assertThat(head.floor()).as("the recorded block stays the floor").contains(lost);
    assertThat(head.belowFloor()).as("and the node neither proposes nor votes up to it").isTrue();
    assertThat(head.conflicts()).as("the tag off the durable line is a conflict").isEqualTo(1L);
    assertThat(alarms).hasSize(2);
    assertThat(alarms.get(0)).startsWith("CRIT " + AereDecidedHead.CODE_CONFLICT);
    assertThat(alarms.get(1)).startsWith("CRIT " + AereDecidedHead.CODE_FLOOR);
  }

  @Test
  void belowTheActivationHeightTheCanonicalHeadIsDecidedAndNothingIsWritten(
      @TempDir final Path tmp) {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 15);
    final MutableBlockchain chain = chain(genesis);
    append(chain, line.subList(1, 6));
    final Path file = tmp.resolve(AereDecidedHead.FILE_NAME);
    final AereDecidedHead head = headOn(chain, 10L, file);

    assertThat(head.decided()).isEqualTo(new Decided(5L, line.get(5).getHash()));
    assertThat(head.advance(line.get(3).getHash(), Proof.Q1)).isEqualTo(Outcome.NOT_ACTIVE);
    assertThat(Files.exists(file)).as("nothing written below the activation height").isFalse();

    append(chain, line.subList(6, 16));
    // 2026-10-01 (second review of step 3): the parent of H_ev must be PROVED, so Q5 stops at
    // H_ev - 2 and the block at H_ev - 1 needs a proof like every block above it
    assertThat(head.decided())
        .as("Q5 stops at H_ev - 2, below the proof height")
        .isEqualTo(new Decided(8L, line.get(8).getHash()));
    assertThat(head.provable(9L)).as("H_ev - 1 needs a proof").isTrue();
    assertThat(head.provable(8L)).as("H_ev - 2 does not").isFalse();
    assertThat(head.advance(line.get(12).getHash(), Proof.Q1)).isEqualTo(Outcome.ADVANCED);
    assertThat(head.decided()).isEqualTo(new Decided(12L, line.get(12).getHash()));
    assertThat(alarms).isEmpty();
  }

  @Test
  void anAncestorOfTheDecidedHeadIsDecidedAndASiblingIsNot(@TempDir final Path tmp) {
    final AereDecidedChainFixture fx = new AereDecidedChainFixture();
    final Block genesis = fx.genesis();
    final List<Block> line = fx.line(genesis, 4);
    final Block bStar = fx.child(line.get(4), 10L);
    final Block bPrime = fx.child(line.get(4), 1L);
    final Block cStar = fx.child(bStar, 1L);
    final MutableBlockchain chain = chain(genesis);
    append(chain, line.subList(1, 5));
    append(chain, bStar, bPrime, cStar);
    final AereDecidedHead head = headOn(chain, 1L, tmp.resolve(AereDecidedHead.FILE_NAME));
    assertThat(head.advance(bStar.getHash(), Proof.Q1)).isEqualTo(Outcome.ADVANCED);

    assertThat(head.isDecided(line.get(2).getHeader())).isTrue();
    assertThat(head.isDecided(bStar.getHeader())).isTrue();
    assertThat(head.isDecided(bPrime.getHeader())).as("a sibling of D").isFalse();
    assertThat(head.isDecided(cStar.getHeader())).as("a child of D is not yet decided").isFalse();
    assertThat(head.compatible(cStar.getHeader())).isTrue();
    assertThat(head.compatible(line.get(2).getHeader())).isTrue();
    assertThat(head.compatible(bPrime.getHeader())).isFalse();
    assertThat(alarms).isEmpty();
  }
}
