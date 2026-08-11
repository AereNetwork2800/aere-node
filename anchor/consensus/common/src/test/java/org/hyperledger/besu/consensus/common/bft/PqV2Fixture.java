/*
 * Copyright contributors to Besu.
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

import org.hyperledger.besu.crypto.KeyPair;
import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SecureRandomProvider;
import org.hyperledger.besu.crypto.SignatureAlgorithm;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.ethereum.core.Util;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.pqc.crypto.falcon.FalconKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator;
import org.bouncycastle.pqc.crypto.falcon.FalconParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPublicKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconSigner;

/**
 * AERE REGISTRY BINDING (2026-08-06). The shared probe fleet every arming fixture is now built
 * from, and the reason it had to exist.
 *
 * <p>WHAT IT REPLACED, and why the replacement is not cosmetic. Until 2026-08-06 seven separate
 * fixtures built their registries around addresses spelled {@code String.format("0x%040x", 0xA00 +
 * i)}. Those addresses are arithmetic, not keys: no secp256k1 private key produces them, so no
 * validator can ever sign a binding claim for one. The moment {@code AERE-PQC-REG-ARM-02} was wired
 * into {@code FalconSealSupport}, all seven fixtures described a fleet that CANNOT EXIST - armed,
 * and provably unable to produce the registry the arming path now requires. Measured on 2026-08-06:
 * 35 tests across 7 classes, every failure carrying AERE-PQC-REG-ARM-02.
 *
 * <p>So each row here starts from a REAL secp256k1 key pair and the address is DERIVED from it,
 * exactly as a validator's address is derived on the live fleet. That single change is what makes a
 * v2 row signable at all.
 *
 * <p>WHY A SHARED POOL AND NOT A HELPER PER TEST. Falcon-512 key generation dominates the runtime of
 * these fixtures, and every one of them wants the same thing: n validators, each with a Falcon pair,
 * an ECDSA pair, and proofs over whatever {@code (chainId, bindHeight, count)} that test declares.
 * Generating the pool once per JVM turns seven independent keygen loops into one. It also makes the
 * fixtures COMPARABLE: two tests asking for index 3 get the same validator, so a registry written by
 * one and read by another is the same fleet.
 *
 * <p>WHAT IS DELIBERATELY NOT SHARED: the proofs. {@link #popHex} and {@link #claimHex} take
 * {@code chainId}, {@code bindHeight} and {@code count} because all three are inside the signed
 * pre-image. A cached proof would be a proof for another registry, and the loader would - correctly
 * - refuse it. Caching the KEYS is safe; caching the SIGNATURES would defeat the test.
 *
 * <p>KEYS. Every key here is generated in memory at test time and never written outside a JUnit
 * temporary directory. Nothing in this file reads or produces fleet key material.
 */
public final class PqV2Fixture {

  /** Size of the probe pool. Larger than any fixture needs, so one pool serves all of them. */
  private static final int POOL = 16;

  private static List<Holder> pool;
  private static SignatureAlgorithm ecdsa;

  private PqV2Fixture() {}

  /** One validator's material: a Falcon pair plus the ECDSA consensus key that must vouch for it. */
  private record Holder(
      byte[] falconPublicKey, FalconPrivateKeyParameters falconPrivate, KeyPair ecdsa) {}

  private static synchronized List<Holder> pool() {
    if (pool == null) {
      ecdsa = SignatureAlgorithmFactory.getInstance();
      final SecureRandom rnd = SecureRandomProvider.publicSecureRandom();
      final FalconKeyPairGenerator gen = new FalconKeyPairGenerator();
      gen.init(new FalconKeyGenerationParameters(rnd, FalconParameters.falcon_512));
      final List<Holder> built = new ArrayList<>(POOL);
      for (int i = 0; i < POOL; i++) {
        final AsymmetricCipherKeyPair kp = gen.generateKeyPair();
        built.add(
            new Holder(
                ((FalconPublicKeyParameters) kp.getPublic()).getH(),
                (FalconPrivateKeyParameters) kp.getPrivate(),
                ecdsa.generateKeyPair()));
      }
      pool = built;
    }
    return pool;
  }

  /**
   * The validator address of row {@code i}, DERIVED from that row's secp256k1 public key.
   *
   * @param i the row index
   * @return the derived validator address
   */
  public static Address address(final int i) {
    return Util.publicKeyToAddress(pool().get(i).ecdsa().getPublicKey());
  }

  /**
   * The raw Falcon-512 public key of row {@code i}.
   *
   * @param i the row index
   * @return the raw public key bytes
   */
  public static byte[] publicKey(final int i) {
    return pool().get(i).falconPublicKey();
  }

  /**
   * The Falcon private key of row {@code i}, for fixtures that must also SIGN as that validator.
   *
   * @param i the row index
   * @return the Falcon private key parameters
   */
  public static FalconPrivateKeyParameters privateKey(final int i) {
    return pool().get(i).falconPrivate();
  }

  /**
   * The Falcon possession proof of row {@code i}, over the pre-image this registry declares.
   *
   * @param chainId the chain id the registry declares
   * @param bindHeight the activation height the registry declares
   * @param count the row count the registry declares
   * @param i the row index
   * @return the proof, 0x-prefixed hex
   */
  public static String popHex(
      final long chainId, final long bindHeight, final int count, final int i) {
    final Bytes32 digest =
        PqRegistryBinding.possessionDigest(
            chainId, bindHeight, count, i, address(i).getBytes().toArray(), publicKey(i));
    final FalconSigner signer = new FalconSigner();
    signer.init(true, privateKey(i));
    return Bytes.wrap(signer.generateSignature(digest.toArray())).toHexString();
  }

  /**
   * The ECDSA claim of row {@code i}, signed by that row's OWN consensus key.
   *
   * @param chainId the chain id the registry declares
   * @param bindHeight the activation height the registry declares
   * @param count the row count the registry declares
   * @param i the row index
   * @return the claim signature, 0x-prefixed hex
   */
  public static String claimHex(
      final long chainId, final long bindHeight, final int count, final int i) {
    final Bytes32 digest =
        PqRegistryBinding.claimDigest(
            chainId, bindHeight, count, i, address(i).getBytes().toArray(), publicKey(i));
    final List<Holder> holders = pool(); // also the point at which 'ecdsa' is initialised
    final SECPSignature s = ecdsa.sign(digest, holders.get(i).ecdsa());
    return Bytes.wrap(s.encodedBytes().toArrayUnsafe()).toHexString();
  }

  /**
   * The manifest-level header a v2 registry must carry, as JSON object fields with a trailing comma
   * omitted: {@code "count":n,"chainId":c,"bindHeight":h,"formatVersion":2}.
   *
   * @param count the row count
   * @param chainId the chain id
   * @param bindHeight the activation height
   * @return the header fields, ready to sit at the head of a manifest object
   */
  public static String manifestHeader(final int count, final long chainId, final long bindHeight) {
    return "\"count\":"
        + count
        + ",\"chainId\":"
        + chainId
        + ",\"bindHeight\":"
        + bindHeight
        + ",\"formatVersion\":"
        + PqRegistryBinding.FORMAT_VERSION;
  }

  /**
   * One v2 manifest row, as a JSON object field: {@code "i":{"addr":..,"pk":..,"pop":..,"claim":..}}.
   *
   * @param i the row index
   * @param count the row count the registry declares
   * @param chainId the chain id the registry declares
   * @param bindHeight the activation height the registry declares
   * @return the row, ready to append after a comma
   */
  public static String manifestEntry(
      final int i, final int count, final long chainId, final long bindHeight) {
    return "\""
        + i
        + "\":{\"addr\":\""
        + address(i).toHexString()
        + "\",\"pk\":\""
        + Bytes.wrap(publicKey(i)).toHexString()
        + "\",\"pop\":\""
        + popHex(chainId, bindHeight, count, i)
        + "\",\"claim\":\""
        + claimHex(chainId, bindHeight, count, i)
        + "\"}";
  }

  /**
   * The bytes the genesis anchor slot commits to for row {@code i}: {@code address || publicKey},
   * which is what {@code hashV0Legacy} accumulates. Unchanged by the v2 binding work - the proofs
   * are outside the legacy pre-image - and kept here so a fixture cannot drift from the row it just
   * wrote.
   *
   * @param i the row index
   * @return the anchored pre-image bytes for that row
   */
  public static byte[] anchorPreimageRow(final int i) {
    final byte[] a = address(i).getBytes().toArray();
    final byte[] k = publicKey(i);
    final byte[] out = new byte[a.length + k.length];
    System.arraycopy(a, 0, out, 0, a.length);
    System.arraycopy(k, 0, out, a.length, k.length);
    return out;
  }
}
