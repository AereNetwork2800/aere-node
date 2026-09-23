/* AIP-22 stage 3b: the hybrid (SLH-DSA) seal of a COMMIT is judged, from H_k, with the key of the v3 epoch in force, not with the
 * static v2 hybrid registry.
 *
 * Paid 2026-09-23 on testnet 28001: after the rotation at 3,097,600 the rotated row (index 2) signed its commits with its NEW
 * SLH-DSA key, as the v3 epoch says, and PqCommitEnforcement still read the OLD key from the v2 hybrid registry, so every one of its
 * commits at an anchor's parent was refused for six hours, invisibly while four other validators sufficed, until the chain stopped at
 * 3,135,679 when the Nethermind validator fell behind. The anchor producer and PqAnchorSealsRule were already on v3.
 *
 * Real cryptography (Falcon-512 and SLH-DSA-SHA2-128s generated on every run, TEST keys); a v3 epoch built from the canonical row
 * bytes; the v2 registry built from properties exactly as in production. The negative control plants, at run time, "keys never from
 * v3" in PqCommitEnforcement: the two cases from H_k must turn red. */
package org.hyperledger.besu.consensus.qbft.core.validation;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.FalconSeal;
import org.hyperledger.besu.consensus.common.bft.HybridSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.bft.PqSchemeSchedule;
import org.hyperledger.besu.consensus.common.bft.PqSignerRegistry;
import org.hyperledger.besu.consensus.common.bft.SchemeSeal;
import org.hyperledger.besu.consensus.common.bft.SealScheme;
import org.hyperledger.besu.consensus.common.bft.SealSchemes;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;

import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.TreeMap;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class PqHybridRotationV3Test {
  private static final long CHAIN = 28001L;
  private static final long H_ARMARE = 1_000L;
  private static final long H_HIBRID = 2_000L;
  private static final long H_K = 3_000L;
  private static final Hash DIGEST = Hash.hash(Bytes.of(7, 7));
  private static final SealScheme FALCON = SealSchemes.FALCON_512;
  private static final SealScheme SLH = SealSchemes.SLH_DSA_128S;

  private final SecureRandom random = SecureRandomProvider.createSecureRandom();
  private SealScheme.GeneratedPair falcon0;
  private SealScheme.GeneratedPair slhOld;
  private SealScheme.GeneratedPair slhNew;
  private Address addr0;
  private Address id0;
  private PqCommitEnforcement enforcement;

  @BeforeEach
  public void setup() {
    falcon0 = FALCON.generate(random);
    slhOld = SLH.generate(random);
    slhNew = SLH.generate(random);
    final NodeKey nk = NodeKeyUtils.generate();
    addr0 = org.hyperledger.besu.ethereum.core.Util.publicKeyToAddress(nk.getPublicKey());

    // the v2 hybrid registry: index 0 is addr0, with the OLD SLH-DSA key (what the static registry keeps after a v3 rotation)
    final Properties p = new Properties();
    p.setProperty("formatVersion", HybridSignerRegistry.FORMAT_VERSION);
    p.setProperty("chainId", String.valueOf(CHAIN));
    p.setProperty("count", "1");
    p.setProperty("0.addr", addr0.toHexString());
    p.setProperty("0.key." + FALCON.id(), Bytes.wrap(falcon0.publicRegistryForm()).toHexString());
    p.setProperty("0.key." + SLH.id(), Bytes.wrap(slhOld.publicRegistryForm()).toHexString());
    final HybridSignerRegistry v2 = HybridSignerRegistry.fromProperties(p, "proba");

    // the v3 epoch at H_k: row 0 keeps its Falcon key and carries the NEW SLH-DSA key (a rotation of the hybrid key)
    final byte[] std = new byte[897];
    std[0] = 0x09;
    System.arraycopy(falcon0.publicRegistryForm(), 0, std, 1, 896);
    final byte[] id = PqRegistryV3.idOf(std);
    id0 = Address.wrap(Bytes.wrap(id));
    final byte[] slhPub = slhNew.publicRegistryForm();
    final byte[] popF = FALCON.sign(falcon0.privateKey(),
        PqRegistryV3.popMessage(CHAIN, H_K, 1, 0, id, FALCON.wireId(), std).toArrayUnsafe()).orElseThrow();
    final byte[] popS = SLH.sign(slhNew.privateKey(),
        PqRegistryV3.popMessage(CHAIN, H_K, 1, 0, id, SLH.wireId(), slhPub).toArrayUnsafe()).orElseThrow();
    final TreeMap<Integer, PqRegistryV3.Key> keys = new TreeMap<>();
    keys.put(FALCON.wireId() & 0xff, new PqRegistryV3.Key(FALCON, std, popF));
    keys.put(SLH.wireId() & 0xff, new PqRegistryV3.Key(SLH, slhPub, popS));
    final PqRegistryV3.Row bare = new PqRegistryV3.Row(0, id, keys, null, Map.of(), null, null);
    final SECPSignature claim = nk.sign(PqRegistryV3.claimDigest(CHAIN, PqRegistryV3.rowHash(CHAIN, H_K, 1, bare)));
    final PqRegistryV3.Row row =
        new PqRegistryV3.Row(0, id, keys, null, Map.of(), addr0.getBytes().toArrayUnsafe(), claim.encodedBytes().toArrayUnsafe());
    final Bytes32 rh = PqRegistryV3.rowHash(CHAIN, H_K, 1, row);
    final Bytes32 root = PqRegistryV3.merkleRoot(List.of(rh));
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(H_K, new PqRegistryV3.Registry(CHAIN, H_K, 1, List.of(row), List.of(rh), root,
        PqRegistryV3.registryHash(CHAIN, H_K, 1, root)));
    AerePqIdentity.uninstall();
    AerePqIdentity.install(new AerePqIdentity.Config(H_K, epochs, H_K));

    // the Falcon part of the commit check: index 0 is addr0 below H_k and its id from H_k, the Falcon key unchanged
    final PqSignerRegistry falconReg =
        new PqSignerRegistry() {
          @Override
          public Address addressForIndexAtHistoric(final long h, final int i) {
            return addressForIndexAtOwnHead(h, i);
          }

          @Override
          public Address addressForIndexAtOwnHead(final long h, final int i) {
            return i != 0 ? null : (h >= H_K ? id0 : addr0);
          }

          @Override
          public boolean verifyAtHistoric(final long h, final int i, final Bytes m, final Bytes s) {
            return verifyAtOwnHead(h, i, m, s);
          }

          @Override
          public boolean verifyAtOwnHead(final long h, final int i, final Bytes m, final Bytes s) {
            return i == 0 && FALCON.verifyRaw(falcon0.publicRegistryForm(), m.toArray(), s.toArray());
          }
        };
    final PqSchemeSchedule orar =
        PqSchemeSchedule.parse(H_ARMARE + ":" + FALCON.id() + "," + H_HIBRID + ":" + FALCON.id() + "+" + SLH.id());
    enforcement = new PqCommitEnforcement(H_ARMARE, falconReg, orar, v2, h -> true);
  }

  @AfterEach
  public void disarm() {
    AerePqIdentity.uninstall();
  }

  private Optional<FalconSeal> falconSeal() {
    return Optional.of(new FalconSeal(0, Bytes.wrap(FALCON.sign(falcon0.privateKey(), DIGEST.getBytes().toArray()).orElseThrow())));
  }

  private List<SchemeSeal> slhSeal(final SealScheme.GeneratedPair key) {
    return List.of(new SchemeSeal(SLH.wireId(), 0, Bytes.wrap(SLH.sign(key.privateKey(), DIGEST.getBytes().toArray()).orElseThrow())));
  }

  @Test
  public void fromHkTheRotatedSlhKeyOfTheV3EpochCounts() {
    assertThat(enforcement.refusal(H_K + 5, id0, DIGEST, falconSeal(), slhSeal(slhNew))).isEmpty();
  }

  @Test
  public void fromHkTheOldSlhKeyOfTheStaticRegistryNoLongerCounts() {
    final Optional<String> r = enforcement.refusal(H_K + 5, id0, DIGEST, falconSeal(), slhSeal(slhOld));
    assertThat(r).isPresent();
    assertThat(r.get()).contains("does NOT verify").contains(SLH.id());
  }

  @Test
  public void belowHkTheStaticRegistryDecidesAsBefore() {
    assertThat(enforcement.refusal(H_K - 5, addr0, DIGEST, falconSeal(), slhSeal(slhOld))).isEmpty();
    assertThat(enforcement.refusal(H_K - 5, addr0, DIGEST, falconSeal(), slhSeal(slhNew))).isPresent();
  }

  @Test
  public void fromHkTheHybridSealCannotVouchForAnotherAuthor() {
    final Optional<String> r =
        enforcement.refusal(H_K + 5, Address.fromHexString("0x" + "cd".repeat(20)), DIGEST, falconSeal(), slhSeal(slhNew));
    assertThat(r).isPresent();
  }
}
