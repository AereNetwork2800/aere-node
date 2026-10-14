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

import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.chain.MutableBlockchain;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockBody;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Difficulty;
import org.hyperledger.besu.ethereum.core.InMemoryKeyValueStorageProvider;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;

/**
 * AERE D-412 rule D, step 2: blocks with a chosen parent and a chosen difficulty, appended to a REAL
 * {@code DefaultBlockchain} (in-memory storage, the chain's own total-difficulty rule). Every block
 * carries a distinct tag in its extra data, so two siblings with the same parent and difficulty are
 * still two blocks (two actors, two contents, two positions).
 */
final class AereDecidedChainFixture {

  private long tag;

  /**
   * A genesis block of difficulty 1.
   *
   * @return the genesis block
   */
  Block genesis() {
    return block(0L, Hash.ZERO, 1L);
  }

  /**
   * A child of {@code parent}.
   *
   * @param parent the parent
   * @param difficulty the child's difficulty
   * @return the child
   */
  Block child(final Block parent, final long difficulty) {
    return block(parent.getHeader().getNumber() + 1L, parent.getHash(), difficulty);
  }

  /**
   * A line of {@code count} blocks of difficulty 1 above {@code genesis}.
   *
   * @param genesis the genesis block
   * @param count how many blocks above it
   * @return the genesis block followed by the line; index i is height i
   */
  List<Block> line(final Block genesis, final int count) {
    final List<Block> out = new ArrayList<>();
    out.add(genesis);
    for (int i = 0; i < count; i++) {
      out.add(child(out.get(out.size() - 1), 1L));
    }
    return out;
  }

  /**
   * A real in-memory DefaultBlockchain.
   *
   * @param genesis the genesis block
   * @return the chain
   */
  static MutableBlockchain chain(final Block genesis) {
    return InMemoryKeyValueStorageProvider.createInMemoryBlockchain(genesis);
  }

  /**
   * Append blocks in order.
   *
   * @param chain the chain
   * @param blocks the blocks
   */
  static void append(final MutableBlockchain chain, final Block... blocks) {
    for (final Block b : blocks) {
      chain.appendBlock(b, Collections.emptyList());
    }
  }

  /**
   * Append blocks in order.
   *
   * @param chain the chain
   * @param blocks the blocks
   */
  static void append(final MutableBlockchain chain, final List<Block> blocks) {
    for (final Block b : blocks) {
      chain.appendBlock(b, Collections.emptyList());
    }
  }

  private Block block(final long number, final Hash parent, final long difficulty) {
    tag++;
    return new Block(
        new BlockHeaderTestFixture()
            .number(number)
            .parentHash(parent)
            .difficulty(Difficulty.of(difficulty))
            .extraData(Bytes.ofUnsignedLong(tag))
            .timestamp(number)
            .buildHeader(),
        BlockBody.empty());
  }
}
