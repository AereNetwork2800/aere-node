/*
 * AERE AIP-22 stage 3: the identity switch on the IMPORT path - the committed seals of a real header.
 *
 * Four node keys seal a QBFT header (BftExtraDataFixture signs each committed seal over the
 * committed-seal hash of that very header, as a live committer does). The committers recovered from
 * it, through BOTH places upstream recovers them (BftBlockInterface.getCommitters for the header
 * rules, BftBlockHashing.recoverCommitterAddresses for the rest), must be the v3 ids from H_id, and
 * the classical addresses one block below H_id or with the switch disarmed. That is exactly what lets
 * BftCommitSealsValidationRule accept a header sealed by ids against a validator set of ids.
 */
package org.hyperledger.besu.consensus.qbft;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.BftBlockHashing;
import org.hyperledger.besu.consensus.common.bft.BftBlockHeaderFunctions;
import org.hyperledger.besu.consensus.common.bft.BftBlockInterface;
import org.hyperledger.besu.consensus.common.bft.BftExtraData;
import org.hyperledger.besu.consensus.common.bft.BftExtraDataCodec;
import org.hyperledger.besu.consensus.common.bft.BftExtraDataFixture;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.core.BlockHeaderTestFixture;
import org.hyperledger.besu.ethereum.core.Util;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.TreeSet;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class AereIdentityHeaderTest {

  private static final long CHAIN = 28001;
  private static final long H_ID = 20;
  private final QbftExtraDataCodec codec = new QbftExtraDataCodec();
  private final List<NodeKey> keys = new ArrayList<>();
  private final List<Address> addr = new ArrayList<>();
  private final List<Address> ids = new ArrayList<>();

  @BeforeEach
  public void registry() {
    final long bind = 10;
    final List<PqRegistryV3.Row> rows = new ArrayList<>();
    for (int i = 0; i < 4; i++) {
      final NodeKey k = NodeKeyUtils.generate();
      keys.add(k);
      addr.add(Util.publicKeyToAddress(k.getPublicKey()));
      final SealScheme f = SealSchemes.FALCON_512;
      final SealScheme.GeneratedPair p = f.generate(SecureRandomProvider.createSecureRandom());
      final byte[] std = new byte[897];
      std[0] = 0x09;
      System.arraycopy(p.publicRegistryForm(), 0, std, 1, 896);
      final byte[] id = PqRegistryV3.idOf(std);
      final byte[] pop =
          f.sign(
                  p.privateKey(),
                  PqRegistryV3.popMessage(CHAIN, bind, 4, i, id, f.wireId(), std).toArrayUnsafe())
              .orElseThrow();
      final TreeMap<Integer, PqRegistryV3.Key> km = new TreeMap<>();
      km.put(f.wireId() & 0xff, new PqRegistryV3.Key(f, std, pop));
      final Bytes32 rh =
          PqRegistryV3.rowHash(
              CHAIN, bind, 4, new PqRegistryV3.Row(i, id, km, null, Map.of(), null, null));
      final SECPSignature claim = k.sign(PqRegistryV3.claimDigest(CHAIN, rh));
      rows.add(
          new PqRegistryV3.Row(
              i, id, km, null, Map.of(), addr.get(i).getBytes().toArrayUnsafe(),
              claim.encodedBytes().toArrayUnsafe()));
      ids.add(Address.wrap(Bytes.wrap(id)));
    }
    final List<Bytes32> hashes = new ArrayList<>();
    for (final PqRegistryV3.Row r : rows) {
      hashes.add(PqRegistryV3.rowHash(CHAIN, bind, 4, r));
    }
    final Bytes32 root = PqRegistryV3.merkleRoot(hashes);
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(
        bind,
        new PqRegistryV3.Registry(
            CHAIN, bind, 4, rows, hashes, root, PqRegistryV3.registryHash(CHAIN, bind, 4, root)));
    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs));
  }

  @AfterEach
  public void disarm() {
    AerePqIdentity.uninstall();
  }

  /** A header at this height, listing these validators, sealed by all four keys. */
  private BlockHeader sealedHeader(final long number, final List<Address> validators) {
    final BlockHeaderTestFixture b = new BlockHeaderTestFixture();
    b.number(number);
    b.gasLimit(5000);
    b.timestamp(6 * number);
    b.coinbase(validators.get(0));
    b.blockHeaderFunctions(BftBlockHeaderFunctions.forCommittedSeal(codec));
    final BftExtraData ed =
        BftExtraDataFixture.createExtraData(
            b.buildHeader(),
            Bytes.wrap(new byte[BftExtraDataCodec.EXTRA_VANITY_LENGTH]),
            Optional.empty(),
            new ArrayList<>(new TreeSet<>(validators)),
            keys,
            0,
            codec);
    b.extraData(codec.encode(ed));
    return b.buildHeader();
  }

  @Test
  public void fromHidTheCommittersOfARealHeaderAreTheIds() {
    final BlockHeader h = sealedHeader(H_ID, ids);
    assertThat(new BftBlockInterface(codec).getCommitters(h)).containsExactlyElementsOf(ids);
    assertThat(new BftBlockHashing(codec).recoverCommitterAddresses(h, codec.decode(h)))
        .containsExactlyElementsOf(ids);
  }

  @Test
  public void belowHidAndDisarmedTheyAreTheAddresses() {
    final BlockHeader below = sealedHeader(H_ID - 1, addr);
    assertThat(new BftBlockInterface(codec).getCommitters(below)).containsExactlyElementsOf(addr);
    final BlockHeader at = sealedHeader(H_ID, ids);
    AerePqIdentity.uninstall();
    assertThat(new BftBlockInterface(codec).getCommitters(at)).containsExactlyElementsOf(addr);
    assertThat(new BftBlockHashing(codec).recoverCommitterAddresses(at, codec.decode(at)))
        .containsExactlyElementsOf(addr);
  }
}
