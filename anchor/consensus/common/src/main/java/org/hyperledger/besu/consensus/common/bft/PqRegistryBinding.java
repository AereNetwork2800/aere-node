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

import org.hyperledger.besu.crypto.SECPSignature;
import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.core.Util;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.pqc.crypto.falcon.FalconParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconPublicKeyParameters;
import org.bouncycastle.pqc.crypto.falcon.FalconSigner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE REGISTRY BINDING: bind each registry row's FALCON PUBLIC KEY to the VALIDATOR ADDRESS it
 * sits next to.
 *
 * <h2>The defect, measured on the real code path on 2026-08-06</h2>
 *
 * <p>{@link PqRegistryHash} makes the registry a chain-committed object: two nodes cannot hold
 * different files without one of them refusing to start. It says so itself, in its own class
 * javadoc: "It says nothing about whether any validator actually holds the private key matching its
 * registered public key." That sentence is the whole of the defect this class closes.
 *
 * <p>Concretely, the registry is a table from index i to the pair (ECDSA validator address,
 * Falcon public key). Seal verification uses the KEY at index i; signer eligibility is checked
 * against the parent block's VALIDATOR SET, i.e. against the ADDRESS at index i. Nothing whatsoever
 * connects the two halves of a row, so whoever writes the registry file may place any key under any
 * address. Four consequences were measured with probes on the real verification path, all with the
 * startup gate reporting MATCH and the header ACCEPTED:
 *
 * <ul>
 *   <li>T3: rebinding one row's address credits a seal made by validator 0's key to validator 1.
 *   <li>T4: putting ONE public key at TWO indices lets a SINGLE key holder produce two seals that
 *       are credited to two different addresses, so the threshold K is satisfied by one signer. The
 *       threshold itself becomes fiction, not merely the attribution.
 *   <li>T6A: SWAPPING two rows' public keys - no duplicate key, no duplicate address - is accepted.
 *   <li>T6B: SWAPPING two rows' addresses - again no duplicate of anything - is accepted, and every
 *       seal is then attributed to the wrong validator.
 * </ul>
 *
 * <p>T6A and T6B are why this class exists and why a uniqueness check alone was not enough. Measured
 * on 2026-08-06: both permuted registries carry 4 distinct public keys and 4 distinct addresses, so
 * every uniqueness test passes, and the forged header is still ACCEPTED. Uniqueness restores the
 * THRESHOLD (K verifying seals at K distinct indices are then necessarily K distinct keys); it can
 * never restore ATTRIBUTION. Attribution needs a signature.
 *
 * <h2>What a row must now carry</h2>
 *
 * <p>Two proofs over ONE canonical pre-image, because one signature closes only half the defect:
 *
 * <ul>
 *   <li>POSSESSION, a Falcon signature by the row's own key. Proves the row is not an invented or
 *       truncated key and that somebody holds the matching secret. It does NOT close T3, T4 or T6:
 *       at the key ceremony the registry writer holds every Falcon secret, so it can sign a
 *       possession proof for key 0 sitting under validator 1's address. Anyone who claims a Falcon
 *       proof-of-possession repairs this binding defect is wrong, and the probe measures it.
 *   <li>CLAIM, an ECDSA signature by the row's own VALIDATOR key. This is the half that cuts. The
 *       registry writer cannot forge it without validator i's consensus key, so a key cannot be
 *       moved under another validator's address, indices cannot be swapped, and a key cannot appear
 *       under an address whose owner did not ask for it.
 * </ul>
 *
 * <h2>The canonical pre-image</h2>
 *
 * <pre>
 *   "AERE-PQ-POP-1"            13 bytes ASCII, at offset 0
 *   uint8(formatVersion)        1
 *   uint64be(chainId)           8
 *   uint64be(bindHeight)        8   the height in pqRegistryHash that makes THIS registry active
 *   uint32be(count)             4
 *   uint32be(index)             4
 *   address                    20
 *   uint32be(len(publicKey))    4
 *   publicKey                 len
 * </pre>
 *
 * <p>Every field earns its place against a specific, named attack:
 *
 * <ul>
 *   <li>THE DOMAIN TAG, at offset 0 and inside the hashed pre-image rather than beside it. The same
 *       Falcon key signs anchor seals over {@code keccak(RLP["AERE-PQ-COMMIT-1", chainId, number,
 *       hash])} - also a 32-byte digest, also handed to the same {@link FalconSigner}. Without a
 *       distinct tag a possession proof would be a valid Falcon signature over a 32-byte digest and
 *       could be replayed as a SEAL, filling the threshold K with a validator that never ran a
 *       block. Ristenpart and Yilek (EUROCRYPT 2007) is the general form of this: a
 *       proof-of-possession that can be reused as a working signature is not a defence, it is a
 *       second door, and the repair is separate hash inputs for the two purposes.
 *   <li>publicKey IS IN THE SIGNED MESSAGE. Falcon is not Dilithium here: Cremers, Duzlu, Fiedler,
 *       Fischlin and Janson (IEEE S&amp;P 2021) measured that Falcon does NOT have exclusive
 *       ownership, because {@code HashToPoint(r || m)} never absorbs the public key. Putting the key
 *       into the message is the Pornin-Stern PS-3 transform applied at the application layer, with
 *       no change to the Falcon implementation and no growth in signature size. NOT MEASURED HERE: a
 *       concrete key-substitution forgery against Falcon-512 at our parameters was not executed;
 *       what is established is the missing property, from the literature.
 *   <li>chainId, from Ethereum's own scar. {@code DOMAIN_DEPOSIT} omits the genesis validators root,
 *       so deposit signatures replay BETWEEN CHAINS; EIP-8205 exists to add the separation. Our
 *       scratch chain 442807 runs the same binaries and can run the same Falcon keys.
 *   <li>index and bindHeight, so a row cannot be lifted to a different index, and a row retired at
 *       one rotation cannot be replayed into a later registry.
 *   <li>count, so a registry cannot be truncated and have its surviving proofs stay valid.
 * </ul>
 *
 * <p>The CLAIM signs {@code keccak256(0x19 || 0x00 || context || preimage)}, the EIP-191 version-0
 * envelope, with {@code context} the low 20 bytes of {@code keccak256("AERE-PQ-CLAIM-1" ||
 * uint64be(chainId))}. The leading {@code 0x19} is the point: it cannot begin an RLP-encoded legacy
 * transaction (those start at {@code 0xc0}) nor a typed one ({@code 0x01}..{@code 0x04}), so a
 * validator's claim can never be replayed as a transaction it signed. The context byte string keeps
 * this registry's claims disjoint from any other EIP-191 message on the same chain.
 *
 * <h2>Where this runs, and where it deliberately does not</h2>
 *
 * <p>AT LOAD, ONCE, from {@code PqRegistryHash.assemble}, which is the single point every loader
 * funnels through, and fail-closed. The registry is immutable for the whole of an epoch, so the cost
 * is N Falcon verifications plus N ecrecover per PROCESS START and exactly ZERO per block. At N=7,
 * against the 0.068 ms median quoted in {@code PqAnchorSealsRule}, that is under a millisecond of
 * startup.
 *
 * <p>NOT per seal. That would add K verifications to every block - about 0.2 ms at K=3 out of a
 * 523 ms block - to re-establish a fact that cannot change within an epoch, and every line added to
 * that loop is a permanent reconciliation cost against upstream Besu.
 *
 * <h2>What this does NOT defend against, stated plainly</h2>
 *
 * <ul>
 *   <li>NOT the holder of the vault. All seven validator ECDSA keys live in one place; whoever has
 *       them signs a perfectly valid claim for any Falcon key they like. This moves the attack from
 *       "whoever can edit a file" to "whoever holds the consensus keys". The answer to "how many
 *       independent people must agree to stop this chain" is unchanged, and is one.
 *   <li>NOT the rewriting of historical epochs. The immutable anchor contract pins ONE hash, the
 *       head registry's at activation; earlier scheduled epochs are pinned by nothing on chain.
 *   <li>NOT key duplication. Possession is not exclusivity: a claim proves validator i asked for
 *       this key, never that nobody else has a copy. T4 is closed by the uniqueness rule in {@code
 *       PqRegistryHash.assemble}, not by either signature.
 *   <li>NOT anything about how a private key is stored or whether it was ever copied.
 * </ul>
 */
public final class PqRegistryBinding {

  private static final Logger LOG = LoggerFactory.getLogger(PqRegistryBinding.class);

  /** Domain tag of the binding pre-image. Distinct from every other Falcon message we sign. */
  public static final String DOMAIN_POSSESSION = "AERE-PQ-POP-1";

  /** Domain tag mixed into the EIP-191 context of the ECDSA claim. */
  public static final String DOMAIN_CLAIM = "AERE-PQ-CLAIM-1";

  /** Registry format version that carries binding proofs. Version 1 carries none. */
  public static final int FORMAT_VERSION = 2;

  /** r(32) || s(32) || recId(1), the encoding {@code decodeSignature} expects. */
  private static final int CLAIM_SIGNATURE_LENGTH = 65;

  private PqRegistryBinding() {}

  // ===================================================================================
  // The canonical binding pre-image and its two digests
  // ===================================================================================

  /**
   * The canonical binding pre-image for one registry row. Domain-separated, length-prefixed,
   * chain-bound, height-bound and index-bound. See the class javadoc for why each field is there.
   *
   * @param chainId the chain this registry is bound to
   * @param bindHeight the pqRegistryHash schedule height that makes this registry active
   * @param count the number of rows in the registry
   * @param index the row index
   * @param address the 20-byte validator address of the row
   * @param publicKey the Falcon public key of the row
   * @return the pre-image bytes
   */
  public static byte[] bindingPreimage(
      final long chainId,
      final long bindHeight,
      final int count,
      final int index,
      final byte[] address,
      final byte[] publicKey) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeAll(out, DOMAIN_POSSESSION.getBytes(StandardCharsets.US_ASCII));
    out.write(FORMAT_VERSION);
    writeAll(out, uint64be(chainId));
    writeAll(out, uint64be(bindHeight));
    writeAll(out, uint32be(count));
    writeAll(out, uint32be(index));
    writeAll(out, address);
    writeAll(out, uint32be(publicKey.length));
    writeAll(out, publicKey);
    return out.toByteArray();
  }

  /**
   * The 32-byte message the row's FALCON key signs.
   *
   * @param chainId the chain id
   * @param bindHeight the activation height of this registry
   * @param count the registry size
   * @param index the row index
   * @param address the row's validator address
   * @param publicKey the row's Falcon public key
   * @return the possession digest
   */
  public static Bytes32 possessionDigest(
      final long chainId,
      final long bindHeight,
      final int count,
      final int index,
      final byte[] address,
      final byte[] publicKey) {
    return Bytes32.wrap(
        keccak(bindingPreimage(chainId, bindHeight, count, index, address, publicKey)));
  }

  /**
   * The 32-byte message the row's VALIDATOR ECDSA key signs: the EIP-191 version-0 envelope around
   * the same pre-image. The leading {@code 0x19} makes the claim unrepresentable as a transaction.
   *
   * @param chainId the chain id
   * @param bindHeight the activation height of this registry
   * @param count the registry size
   * @param index the row index
   * @param address the row's validator address
   * @param publicKey the row's Falcon public key
   * @return the claim digest
   */
  public static Bytes32 claimDigest(
      final long chainId,
      final long bindHeight,
      final int count,
      final int index,
      final byte[] address,
      final byte[] publicKey) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(0x19);
    out.write(0x00);
    writeAll(out, claimContext(chainId));
    writeAll(out, bindingPreimage(chainId, bindHeight, count, index, address, publicKey));
    return Bytes32.wrap(keccak(out.toByteArray()));
  }

  /**
   * The 20-byte EIP-191 version-0 "intended validator" field for this chain's registry claims.
   *
   * @param chainId the chain id
   * @return 20 context bytes
   */
  public static byte[] claimContext(final long chainId) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    writeAll(out, DOMAIN_CLAIM.getBytes(StandardCharsets.US_ASCII));
    writeAll(out, uint64be(chainId));
    final byte[] d = keccak(out.toByteArray());
    final byte[] ctx = new byte[20];
    System.arraycopy(d, 12, ctx, 0, 20);
    return ctx;
  }

  // ===================================================================================
  // Verification of one row
  // ===================================================================================

  /**
   * Verify a Falcon possession proof. Never throws.
   *
   * @param publicKey the row's raw Falcon-512 public key
   * @param digest the possession digest
   * @param signature the Falcon signature bytes
   * @return true iff the signature verifies under that key
   */
  public static boolean verifyPossession(
      final byte[] publicKey, final Bytes32 digest, final byte[] signature) {
    if (publicKey == null || digest == null || signature == null || signature.length == 0) {
      return false;
    }
    try {
      final FalconPublicKeyParameters pub =
          new FalconPublicKeyParameters(FalconParameters.falcon_512, publicKey);
      final FalconSigner verifier = new FalconSigner();
      verifier.init(false, pub);
      return verifier.verifySignature(digest.toArray(), signature);
    } catch (final RuntimeException e) {
      LOG.debug("AERE PQC REGISTRY-BINDING: Falcon possession verify threw: {}", e.toString());
      return false;
    }
  }

  /**
   * Recover the address that produced an ECDSA claim. Never throws.
   *
   * @param digest the claim digest
   * @param signature 65 bytes, r || s || recId
   * @return the recovered address, or null when the signature is malformed or unrecoverable
   */
  public static Address recoverClaim(final Bytes32 digest, final byte[] signature) {
    if (digest == null || signature == null || signature.length != CLAIM_SIGNATURE_LENGTH) {
      return null;
    }
    try {
      final SECPSignature s =
          SignatureAlgorithmFactory.getInstance().decodeSignature(Bytes.wrap(signature));
      return Util.signatureToAddress(s, Hash.wrap(digest));
    } catch (final RuntimeException e) {
      LOG.debug("AERE PQC REGISTRY-BINDING: claim recovery threw: {}", e.toString());
      return null;
    }
  }

  // ===================================================================================
  // Verification of a whole registry, fail-closed
  // ===================================================================================

  /**
   * Verify every binding proof in a proof-bound registry, and REFUSE on the first row that does not
   * hold. Called from {@code PqRegistryHash.assemble}, so it runs on every load, on every node, at
   * every restart, and not merely once at the key ceremony.
   *
   * <p>Fail-closed is the whole point and it is not a preference. The neighbouring defect recorded
   * on 2026-08-06 is a configuration path that fails OPEN: a misplaced comma drops the schedule, the
   * threshold falls to zero, and the node starts DISARMED with nothing visible anywhere. A binding
   * check that logged and continued would be the same mistake with a different name.
   *
   * @param registry the loaded registry
   * @throws PqRegistryHash.RegistryConfigException when any row's binding does not hold
   */
  public static void verifyOrThrow(final PqRegistryHash.Registry registry) {
    if (!registry.proofBound()) {
      return;
    }
    final String source = registry.sourcePath();
    if (!registry.addressBound()) {
      throw new PqRegistryHash.RegistryConfigException(
          "AERE-PQC-REG-BIND-06",
          "AERE PQC REGISTRY-BINDING: registry '"
              + source
              + "' carries binding proofs but is NOT address-bound. A proof binds a Falcon key to a "
              + "validator ADDRESS; with no addresses there is nothing to bind to. Refusing "
              + "(fail-closed).");
    }
    final long chainId = registry.declaredChainId();
    final long bindHeight = registry.bindHeight();
    final int count = registry.count();
    final List<PqRegistryHash.Entry> entries = registry.entries();

    for (final PqRegistryHash.Entry e : entries) {
      final byte[] addr = e.address();
      final byte[] pk = e.publicKey();
      final byte[] pop = e.possessionProof();
      final byte[] claim = e.claimProof();

      if (pop == null || pop.length == 0) {
        throw new PqRegistryHash.RegistryConfigException(
            "AERE-PQC-REG-BIND-01",
            "AERE PQC REGISTRY-BINDING: registry '"
                + source
                + "' index "
                + e.index()
                + " has NO possession proof while other rows have one. Binding must be all or "
                + "nothing: one unproven row is a row whose key nobody has shown they hold, and it "
                + "counts toward the threshold exactly like a proven one. Refusing (fail-closed).");
      }
      if (claim == null || claim.length == 0) {
        throw new PqRegistryHash.RegistryConfigException(
            "AERE-PQC-REG-BIND-02",
            "AERE PQC REGISTRY-BINDING: registry '"
                + source
                + "' index "
                + e.index()
                + " has NO validator claim. The claim is the half that stops a key being filed "
                + "under somebody else's address. Refusing (fail-closed).");
      }

      final Bytes32 popDigest =
          possessionDigest(chainId, bindHeight, count, e.index(), addr, pk);
      if (!verifyPossession(pk, popDigest, pop)) {
        throw new PqRegistryHash.RegistryConfigException(
            "AERE-PQC-REG-BIND-03",
            "AERE PQC REGISTRY-BINDING: registry '"
                + source
                + "' index "
                + e.index()
                + " (address 0x"
                + hex(addr)
                + ") carries a possession proof that DOES NOT VERIFY under the public key on the "
                + "same row, for chainId="
                + chainId
                + " bindHeight="
                + bindHeight
                + " count="
                + count
                + ". Either the key was replaced without re-signing, or the row was lifted from "
                + "another index, another height or another chain. Refusing (fail-closed).");
      }

      final Bytes32 clDigest = claimDigest(chainId, bindHeight, count, e.index(), addr, pk);
      final Address recovered = recoverClaim(clDigest, claim);
      if (recovered == null) {
        throw new PqRegistryHash.RegistryConfigException(
            "AERE-PQC-REG-BIND-05",
            "AERE PQC REGISTRY-BINDING: registry '"
                + source
                + "' index "
                + e.index()
                + " carries a claim of "
                + claim.length
                + " bytes that cannot be decoded as an ECDSA signature (expected exactly "
                + CLAIM_SIGNATURE_LENGTH
                + ": r||s||recId). Refusing (fail-closed).");
      }
      final Address bound = Address.wrap(Bytes.wrap(addr));
      if (!recovered.equals(bound)) {
        throw new PqRegistryHash.RegistryConfigException(
            "AERE-PQC-REG-BIND-04",
            "AERE PQC REGISTRY-BINDING: registry '"
                + source
                + "' index "
                + e.index()
                + " is bound to validator "
                + bound
                + " but its claim was signed by "
                + recovered
                + ". THIS IS THE DEFECT THIS CHECK EXISTS FOR: the Falcon key on this row was filed "
                + "under an address whose owner did not sign for it, so every seal made with that "
                + "key would be credited to the wrong validator - and if the same key sits at two "
                + "indices, a single key holder alone satisfies the quorum threshold. Refusing "
                + "(fail-closed). WHAT TO DO: have validator "
                + bound
                + " sign the row with its own consensus key, or put the key back under the address "
                + "that did sign it.");
      }
    }
    LOG.info(
        "AERE PQC REGISTRY-BINDING: registry '{}' - all {} rows carry a verified Falcon possession "
            + "proof and a verified validator claim (chainId={}, bindHeight={}).",
        source,
        count,
        chainId,
        bindHeight);
  }

  // ===================================================================================
  // Local helpers. Same shape as PqRegistryHash's, deliberately, so the two files can be read
  // against each other without holding two conventions in your head.
  // ===================================================================================

  private static void writeAll(final ByteArrayOutputStream out, final byte[] b) {
    out.write(b, 0, b.length);
  }

  private static byte[] uint32be(final int v) {
    return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
  }

  private static byte[] uint64be(final long v) {
    final byte[] b = new byte[8];
    for (int i = 0; i < 8; i++) {
      b[i] = (byte) (v >>> (56 - 8 * i));
    }
    return b;
  }

  private static byte[] keccak(final byte[] input) {
    final KeccakDigest kd = new KeccakDigest(256);
    kd.update(input, 0, input.length);
    final byte[] d = new byte[32];
    kd.doFinal(d, 0);
    return d;
  }

  private static String hex(final byte[] b) {
    final StringBuilder s = new StringBuilder(b.length * 2);
    for (final byte x : b) {
      s.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
    }
    return s.toString();
  }
}
