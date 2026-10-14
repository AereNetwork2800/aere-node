/*
 * Copyright ConsenSys AG.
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
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0003-aere-pq-anchor.patch.
 */
package org.hyperledger.besu.consensus.common.bft;

import org.hyperledger.besu.consensus.common.BlockInterface;
import org.hyperledger.besu.consensus.common.validator.ValidatorVote;
import org.hyperledger.besu.consensus.common.validator.VoteType;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Block;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderBuilder;
import org.hyperledger.besu.ethereum.core.BlockHeaderFunctions;
import org.hyperledger.besu.ethereum.core.Util;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

/** The Bft block interface. */
public class BftBlockInterface implements BlockInterface {

  private final BftExtraDataCodec bftExtraDataCodec;

  /**
   * Instantiates a new Bft block interface.
   *
   * @param bftExtraDataCodec the bft extra data codec
   */
  public BftBlockInterface(final BftExtraDataCodec bftExtraDataCodec) {
    this.bftExtraDataCodec = bftExtraDataCodec;
  }

  @Override
  public Address getProposerOfBlock(final BlockHeader header) {
    return header.getCoinbase();
  }

  @Override
  public Address getProposerOfBlock(final org.hyperledger.besu.plugin.data.BlockHeader header) {
    return Address.fromHexString(header.getCoinbase().getBytes().toHexString());
  }

  @Override
  public Optional<ValidatorVote> extractVoteFromHeader(final BlockHeader header) {
    final BftExtraData bftExtraData = bftExtraDataCodec.decode(header);

    if (bftExtraData.getVote().isPresent()) {
      final Vote headerVote = bftExtraData.getVote().get();
      final ValidatorVote vote =
          new ValidatorVote(
              headerVote.isAuth() ? VoteType.ADD : VoteType.DROP,
              getProposerOfBlock(header),
              headerVote.getRecipient());
      return Optional.of(vote);
    }
    return Optional.empty();
  }

  @Override
  public Collection<Address> validatorsInBlock(final BlockHeader header) {
    final BftExtraData bftExtraData = bftExtraDataCodec.decode(header);
    return bftExtraData.getValidators();
  }

  /**
   * Replace round in block.
   *
   * <p>AERE ANCHOR V2, MEASURED DEFECT, FIXED HERE. This method used the five argument {@link
   * BftExtraData} constructor, which defaults the Falcon seal collection to EMPTY, so every round
   * replacement silently DELETED element 6. That is harmless while element 6 only carries a
   * log-only attestation, and fatal under V2: the round change path
   * ({@code QbftRound.startRoundWith} to {@code replaceRoundAndProposerForProposalBlock}) re-uses a
   * prepared block, and it would have re-proposed it with vanityData still carrying the digest D of
   * a certificate that had just been stripped out. The digest rule would then reject every single
   * re-proposed block, on a chain where rounds above zero do occur (measured 1 in 307).
   *
   * <p>Carrying the seals across is safe for every existing user of this method, because the Falcon
   * list is excluded from BOTH hash pre-images: neither the committed-seal hash nor the on-chain
   * block hash changes. IBFT, which shares this class, always has an empty list here.
   *
   * @param block the block
   * @param round the round
   * @param blockHeaderFunctions the block header functions
   * @return the block
   */
  public Block replaceRoundInBlock(
      final Block block, final int round, final BlockHeaderFunctions blockHeaderFunctions) {
    final BftExtraData prevExtraData = bftExtraDataCodec.decode(block.getHeader());
    final BftExtraData substituteExtraData =
        new BftExtraData(
            prevExtraData.getVanityData(),
            prevExtraData.getSeals(),
            prevExtraData.getVote(),
            round,
            prevExtraData.getValidators(),
            prevExtraData.getFalconSeals(),
            // AERE ANCHOR V2 (2026-09-03, D-328): the scheme-tagged certificate rides along too. Without
            // this line every v2 header lost its certificate at the round substitution and the fleet
            // refused its own first v2 anchor (testnet 28001, block 168032, 3 hours stalled).
            prevExtraData.getHybridSeals(),
            // AERE 1(b) (2026-10-01): and the round of a v3 certificate, for the same reason: D3 binds it,
            // so a substitution that dropped it would leave a header whose vanity no longer matches
            prevExtraData.getCertificateRound().orElse(BftExtraData.NO_CERTIFICATE_ROUND),
            // AERE AIP-22 stage 5: and the proposer's seal (element 6), for the same reason; it sits outside
            // both hash pre-images, so carrying it changes no hash
            prevExtraData.getPqProposerSeal());

    final BlockHeaderBuilder headerBuilder = BlockHeaderBuilder.fromHeader(block.getHeader());
    headerBuilder
        .extraData(bftExtraDataCodec.encode(substituteExtraData))
        .blockHeaderFunctions(blockHeaderFunctions);

    final BlockHeader newHeader = headerBuilder.buildBlockHeader();

    return new Block(newHeader, block.getBody());
  }

  /**
   * Gets extra data.
   *
   * @param header the header
   * @return the extra data
   */
  public BftExtraData getExtraData(final BlockHeader header) {
    return bftExtraDataCodec.decode(header);
  }

  /**
   * Gets committers.
   *
   * @param header the header
   * @return the committers
   */
  public List<Address> getCommitters(final BlockHeader header) {
    final BftExtraData bftExtraData = bftExtraDataCodec.decode(header);

    final Hash committerHash =
        Hash.hash(
            BftBlockHashing.serializeHeader(
                header,
                () -> bftExtraDataCodec.encodeWithoutCommitSeals(bftExtraData),
                bftExtraDataCodec));

    return bftExtraData.getSeals().stream()
        .map(p -> AerePqIdentity.author(Util.signatureToAddress(p, committerHash), header.getNumber()))
        .collect(Collectors.toList());
  }
}
