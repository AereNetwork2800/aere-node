/*
 * AERE AIP-22 stage 3: the identity switch, measured on real QBFT messages.
 *
 * Four upstream test nodes (QbftNodeList: a secp256k1 node key and a message factory each) get a
 * registry v3 row each (a Falcon-512 key with its possession proof, and the ecdsa link signed by the
 * node's own key). The validator set given to the upstream validators is the list of their IDS.
 *
 * What must hold, each with its negative:
 *   - armed, a Commit (and a Prepare) signed with the node's ECDSA key is accepted against the id set:
 *     the author is translated to the id, and the commit seal's creator is translated the same way;
 *   - DISARMED, the very same message is REFUSED against the id set (its author is an address): the
 *     translation, and nothing else, is what makes it pass;
 *   - armed but BELOW H_id, it is refused against ids and accepted against addresses;
 *   - a node with no row stays an address and is refused.
 */
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Commit;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.Prepare;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
public class AereIdentityMessageTest {

  private static final long CHAIN = 28001;
  private static final long H_ID = 10;
  private static final int N = 4;

  private final Hash expectedHash = Hash.fromHexStringLenient("0x1");
  private @Mock QbftBlockCodec qbftBlockCodec;
  private QbftNodeList nodes;
  private final List<Address> ids = new ArrayList<>();

  @BeforeEach
  public void registryForTheNodes() {
    nodes = QbftNodeList.createNodes(N, qbftBlockCodec);
    final long bind = 5;
    final List<PqRegistryV3.Row> rows = new ArrayList<>();
    for (int i = 0; i < N; i++) {
      final SealScheme f = SealSchemes.FALCON_512;
      final SealScheme.GeneratedPair p = f.generate(SecureRandomProvider.createSecureRandom());
      final byte[] std = new byte[897];
      std[0] = 0x09;
      System.arraycopy(p.publicRegistryForm(), 0, std, 1, 896);
      final byte[] id = PqRegistryV3.idOf(std);
      final Bytes32 popMsg = PqRegistryV3.popMessage(CHAIN, bind, N, i, id, f.wireId(), std);
      final byte[] pop = f.sign(p.privateKey(), popMsg.toArrayUnsafe()).orElseThrow();
      final TreeMap<Integer, PqRegistryV3.Key> keys = new TreeMap<>();
      keys.put(f.wireId() & 0xff, new PqRegistryV3.Key(f, std, pop));
      final PqRegistryV3.Row bare = new PqRegistryV3.Row(i, id, keys, null, Map.of(), null, null);
      final Bytes32 rh = PqRegistryV3.rowHash(CHAIN, bind, N, bare);
      final SECPSignature claim =
          nodes.getNode(i).getNodeKey().sign(PqRegistryV3.claimDigest(CHAIN, rh));
      rows.add(
          new PqRegistryV3.Row(
              i, id, keys, null, Map.of(),
              nodes.getNode(i).getAddress().getBytes().toArrayUnsafe(),
              claim.encodedBytes().toArrayUnsafe()));
      ids.add(Address.wrap(Bytes.wrap(id)));
    }
    final List<Bytes32> hashes = new ArrayList<>();
    for (final PqRegistryV3.Row r : rows) {
      hashes.add(PqRegistryV3.rowHash(CHAIN, bind, N, r));
    }
    final Bytes32 root = PqRegistryV3.merkleRoot(hashes);
    final PqRegistryV3.Registry reg =
        new PqRegistryV3.Registry(
            CHAIN, bind, N, rows, hashes, root, PqRegistryV3.registryHash(CHAIN, bind, N, root));
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(bind, reg);
    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs));
  }

  @AfterEach
  public void disarm() {
    AerePqIdentity.uninstall();
  }

  private Commit commit(final int node, final ConsensusRoundIdentifier round) {
    final SECPSignature seal =
        nodes.getNode(node).getNodeKey().sign(Bytes32.wrap(expectedHash.getBytes()));
    return nodes.getMessageFactory(node).createCommit(round, expectedHash, seal);
  }

  @Test
  public void armedACommitSignedByTheNodeKeyIsAcceptedAgainstTheIdSet() {
    final ConsensusRoundIdentifier round = new ConsensusRoundIdentifier(H_ID, 0);
    final CommitValidator v = new CommitValidator(ids, round, expectedHash, expectedHash);
    for (int i = 0; i < N; i++) {
      final Commit c = commit(i, round);
      assertThat(c.getAuthor()).isEqualTo(ids.get(i));
      assertThat(v.validate(c)).as("node " + i).isTrue();
    }
  }

  @Test
  public void disarmedTheSameCommitIsRefusedAgainstTheIdSet() {
    final ConsensusRoundIdentifier round = new ConsensusRoundIdentifier(H_ID, 0);
    AerePqIdentity.uninstall();
    final CommitValidator v = new CommitValidator(ids, round, expectedHash, expectedHash);
    final Commit c = commit(0, round);
    assertThat(c.getAuthor()).isEqualTo(nodes.getNode(0).getAddress());
    assertThat(v.validate(c)).isFalse();
  }

  @Test
  public void belowHidTheAuthorIsTheAddress() {
    final ConsensusRoundIdentifier round = new ConsensusRoundIdentifier(H_ID - 1, 0);
    final Commit c = commit(1, round);
    assertThat(c.getAuthor()).isEqualTo(nodes.getNode(1).getAddress());
    assertThat(new CommitValidator(ids, round, expectedHash, expectedHash).validate(c)).isFalse();
    assertThat(
            new CommitValidator(nodes.getNodeAddresses(), round, expectedHash, expectedHash)
                .validate(c))
        .isTrue();
  }

  @Test
  public void aNodeWithoutARowStaysAnAddressAndIsRefused() {
    final ConsensusRoundIdentifier round = new ConsensusRoundIdentifier(H_ID + 3, 0);
    final QbftNode stranger = QbftNode.create(qbftBlockCodec);
    final SECPSignature seal = stranger.getNodeKey().sign(Bytes32.wrap(expectedHash.getBytes()));
    final Commit c = stranger.getMessageFactory().createCommit(round, expectedHash, seal);
    assertThat(c.getAuthor()).isEqualTo(stranger.getAddress());
    assertThat(new CommitValidator(ids, round, expectedHash, expectedHash).validate(c)).isFalse();
  }

  @Test
  public void armedAPrepareIsAuthoredByTheId() {
    final ConsensusRoundIdentifier round = new ConsensusRoundIdentifier(H_ID + 1, 0);
    for (int i = 0; i < N; i++) {
      final Prepare p = nodes.getMessageFactory(i).createPrepare(round, expectedHash);
      assertThat(p.getAuthor()).isEqualTo(ids.get(i));
      assertThat(new PrepareValidator(ids, round, expectedHash).validate(p)).isTrue();
    }
    AerePqIdentity.uninstall();
    final Prepare p = nodes.getMessageFactory(2).createPrepare(round, expectedHash);
    assertThat(new PrepareValidator(ids, round, expectedHash).validate(p)).isFalse();
  }
}
