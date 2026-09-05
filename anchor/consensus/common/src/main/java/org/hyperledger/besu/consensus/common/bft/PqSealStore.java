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
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPInput;
import org.hyperledger.besu.ethereum.rlp.BytesValueRLPOutput;
import org.hyperledger.besu.ethereum.rlp.RLPInput;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * AERE PERSISTENTA-SIGILII (2026-08-05): the ON-DISK half of {@link PqSealCache}, holding the Falcon
 * seals this node heard for its CHAIN HEAD so that a restart does not start from zero.
 *
 * <p><b>THE SECOND HALF OF A MEASURED CHAIN DEATH.</b> With the anchor armed at K&gt;0, a
 * SIMULTANEOUS restart of the whole fleet was measured to kill the chain for good. The first half of
 * the deadlock was the registry, which only ever activated while a block was being imported; that is
 * repaired (QbftBesuControllerBuilder, marker "AERE BLOCAJ-REPORNIRE") and the seven nodes now report
 * "anchor activation at STARTUP from head state: SUCCEEDED". The chain still died, with the refusal
 * changing shape only: "registry address-bound=TRUE ... Heard 0 seal(s)". This class is the second
 * half. The seals over M(head) travel on nothing but the Commit messages of the head block, which are
 * never replayed after a restart, so every node came back holding zero seals, nobody could reach K,
 * and nobody could propose. Seals come from Commits, Commits come from proposals, proposals need
 * seals - the same circle, one level down.
 *
 * <p><b>WHY THIS IS NOT DEFECT A8 IN ANOTHER COAT, and the distinction is the whole safety
 * argument.</b> A8 was a REGISTRY read from a local file and BELIEVED: the public keys that decide
 * who is a legitimate signer came out of a file a node could be pointed at wrongly, so the file was
 * authority. Nothing here is believed. A Falcon seal is SELF-AUTHENTICATING: {@link
 * #readVerified(Path, long, long, Hash, PqSignerRegistry)} re-verifies EVERY seal it reads against
 * the anchored registry, over the message M rebuilt from the chain-head header this process just
 * loaded, exactly as the producer does at selection time. A forged, edited or replayed file cannot
 * inject a seal, because forging one means forging a Falcon-512 signature. The worst a hostile file
 * can achieve is what an absent file already achieves: an empty cache, which is today's behaviour.
 *
 * <p><b>WHAT THE FILE IS BOUND TO.</b> The domain label, the chain id, the block NUMBER and the block
 * HASH are all in the file and all checked before a single signature is verified. A file from another
 * chain, another height, or another fork of the same height is discarded whole. That is not a
 * security property (the signature check is), it is an honesty property: it makes "these are the
 * seals for THIS head" checkable rather than assumed.
 *
 * <p><b>FAILURE IS NEVER FATAL.</b> Missing, truncated, corrupt, oversized, from another height, or
 * unreadable for any reason at all: the answer is an empty list and a log line, never an exception
 * that reaches the caller. A node that cannot read its seal file must behave exactly like a node that
 * has none, because that is precisely the state this whole class exists to make survivable.
 */
public final class PqSealStore {

  private static final Logger LOG = LoggerFactory.getLogger(PqSealStore.class);

  /** The file name, inside the node's data directory. Never an absolute configured path. */
  public static final String FILE_NAME = "aere-pq-seals.rlp";

  /** The temporary file the atomic write goes through before the rename. */
  public static final String TEMP_FILE_NAME = "aere-pq-seals.rlp.tmp";

  /**
   * D-330 (2026-09-03): the PREVIOUS slot. The main file holds the highest height heard, which can be
   * a proposal that never imported (testnet 28001: the file held 168032 while the head was 168031,
   * and after a fleet-wide restart every node had zero seals for the head). The previous slot keeps
   * what the main file held before its last rotation, so the head's seals survive one extra height.
   */
  public static final String PREVIOUS_FILE_NAME = "aere-pq-seals-anterior.rlp";

  /** Domain label, so a file written for any other purpose cannot be read as a seal set. */
  public static final String DOMAIN = "AERE-PQ-SEALSTORE-1";

  private static final Bytes DOMAIN_BYTES =
      Bytes.wrap(DOMAIN.getBytes(StandardCharsets.US_ASCII));

  /**
   * Refuse to even parse a file larger than this. A Falcon-512 signature is 666 bytes and a fleet is
   * seven, so a real file is about 5 kB; 1 MiB is four orders of magnitude of headroom and still
   * bounds what a corrupt or hostile file can make this process allocate.
   */
  public static final int MAX_FILE_BYTES = 1024 * 1024;

  /** Refuse to accumulate more seals than this from one file, for the same reason. */
  public static final int MAX_SEALS = 1024;

  /**
   * System property forcing an fsync of the temporary file before the rename. Default true: the
   * whole point of the file is to survive an unplanned restart, and the measured cost is small
   * against the block interval.
   */
  public static final String PROPERTY_FSYNC = "aere.pq.sealStore.fsync";

  private PqSealStore() {}

  /**
   * The seal file inside a node's data directory.
   *
   * @param dataDirectory the node's data directory, as Besu was started with
   * @return the path of the seal file
   */
  public static Path fileIn(final Path dataDirectory) {
    return dataDirectory.resolve(FILE_NAME);
  }

  /**
   * The previous-slot file beside {@link #fileIn}.
   *
   * @param dataDirectory the node data directory
   * @return the previous slot's path
   */
  public static Path previousFileIn(final Path dataDirectory) {
    return dataDirectory.resolve(PREVIOUS_FILE_NAME);
  }

  /**
   * The canonical bytes of a seal set.
   *
   * <p>The certificate itself is written by {@link PqAnchor#writeCertificate}, the SAME encoder that
   * produces the bytes carried in element 6 of a header and hashed into the anchor digest. One
   * logical object, one byte string, no second encoder to drift.
   *
   * @param chainId the chain id, also part of the M pre-image
   * @param blockNumber the height of the block the seals attest
   * @param blockHash the ON-CHAIN hash of that block
   * @param seals the seals to store, in the order given
   * @return the file payload
   */
  public static byte[] encode(
      final long chainId,
      final long blockNumber,
      final Bytes blockHash,
      final Collection<FalconSeal> seals) {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(DOMAIN_BYTES);
    out.writeLongScalar(chainId);
    out.writeLongScalar(blockNumber);
    out.writeBytes(blockHash);
    PqAnchor.writeCertificate(out, seals);
    out.endList();
    return out.encoded().toArrayUnsafe();
  }

  /**
   * Write the payload so that no reader can ever observe a half-written file.
   *
   * <p>Temporary file, optional fsync, then an ATOMIC_MOVE onto the target. A process killed at any
   * instant leaves either the previous complete file or the new complete file, never a prefix of
   * either. The fallback to a non-atomic move exists because ATOMIC_MOVE is not universally
   * supported; a filesystem that cannot do it is still better served by a rename than by writing in
   * place.
   *
   * @param file the target file
   * @param payload the bytes to write
   * @throws IOException if the write or the rename fails
   */
  public static void writeAtomically(final Path file, final byte[] payload) throws IOException {
    final Path directory = file.toAbsolutePath().getParent();
    if (directory != null) {
      Files.createDirectories(directory);
    }
    final Path temp =
        directory == null ? Path.of(TEMP_FILE_NAME) : directory.resolve(TEMP_FILE_NAME);
    try (FileChannel channel =
        FileChannel.open(
            temp,
            StandardOpenOption.CREATE,
            StandardOpenOption.WRITE,
            StandardOpenOption.TRUNCATE_EXISTING)) {
      final ByteBuffer buffer = ByteBuffer.wrap(payload);
      while (buffer.hasRemaining()) {
        channel.write(buffer);
      }
      if (!"false".equalsIgnoreCase(System.getProperty(PROPERTY_FSYNC))) {
        channel.force(true);
      }
    }
    try {
      Files.move(
          temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (final UnsupportedOperationException | IOException atomicUnsupported) {
      Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
    }
  }

  /**
   * Read the seals stored for a block and return ONLY those that verify RIGHT NOW against the
   * anchored registry.
   *
   * <p>Every seal is put through the same two questions the producer asks at selection time: does
   * the index map to a signer in the registry, and does the Falcon signature verify over M(this
   * block). Nothing is accepted because it is in the file. What is deliberately NOT re-checked here
   * is validator-set eligibility, and that is not a gap: the producer re-checks it against the
   * validator set FOR THE PARENT every time it assembles a certificate, so a seal from a former
   * validator is dropped there whether it came from a Commit message or from this file.
   *
   * @param file the seal file
   * @param chainId the chain id this node runs, part of the M pre-image
   * @param blockNumber the height the seals must attest, normally this node's chain head
   * @param blockHash the ON-CHAIN hash the seals must attest
   * @param registry the anchored Falcon registry to verify against
   * @return the surviving seals sorted by strictly increasing index, empty on any fault whatsoever
   */
  public static List<FalconSeal> readVerified(
      final Path file,
      final long chainId,
      final long blockNumber,
      final Hash blockHash,
      final PqSignerRegistry registry) {

    if (file == null || registry == null || blockHash == null) {
      return List.of();
    }

    final byte[] raw;
    try {
      if (!Files.isRegularFile(file)) {
        LOG.debug("AERE PERSISTENTA-SIGILII: no seal file at {}; starting with an empty cache.", file);
        return List.of();
      }
      final long size = Files.size(file);
      if (size <= 0 || size > MAX_FILE_BYTES) {
        LOG.warn(
            "AERE PERSISTENTA-SIGILII: seal file {} has an implausible size ({} bytes); IGNORED, "
                + "the cache starts empty exactly as it did before this file existed.",
            file,
            size);
        return List.of();
      }
      raw = Files.readAllBytes(file);
    } catch (final Exception e) {
      LOG.warn(
          "AERE PERSISTENTA-SIGILII: seal file {} could not be read ({}); IGNORED, the cache starts "
              + "empty. A node that cannot read this file must behave like a node that has none.",
          file,
          e.toString());
      return List.of();
    }

    final List<FalconSeal> decoded = new ArrayList<>();
    final long storedNumber;
    final Bytes storedHash;
    try {
      final RLPInput in = new BytesValueRLPInput(Bytes.wrap(raw), false);
      in.enterList();
      final Bytes domain = in.readBytes();
      if (!DOMAIN_BYTES.equals(domain)) {
        LOG.warn(
            "AERE PERSISTENTA-SIGILII: seal file {} carries domain {} instead of {}; IGNORED.",
            file,
            domain,
            DOMAIN);
        return List.of();
      }
      final long storedChainId = in.readLongScalar();
      if (storedChainId != chainId) {
        LOG.warn(
            "AERE PERSISTENTA-SIGILII: seal file {} was written for chain {} and this node runs "
                + "chain {}; IGNORED.",
            file,
            storedChainId,
            chainId);
        return List.of();
      }
      storedNumber = in.readLongScalar();
      storedHash = in.readBytes();
      in.enterList();
      while (!in.isEndOfCurrentList()) {
        if (decoded.size() >= MAX_SEALS) {
          LOG.warn(
              "AERE PERSISTENTA-SIGILII: seal file {} holds more than {} seals; IGNORED.",
              file,
              MAX_SEALS);
          return List.of();
        }
        in.enterList();
        final int index = in.readIntScalar();
        final Bytes signature = in.readBytes();
        in.leaveList();
        decoded.add(new FalconSeal(index, signature));
      }
      in.leaveList();
      in.leaveList();
    } catch (final RuntimeException e) {
      LOG.warn(
          "AERE PERSISTENTA-SIGILII: seal file {} is CORRUPT and did not decode ({}); IGNORED, the "
              + "cache starts empty. This costs at most one proposer turn; refusing to start would "
              + "cost the chain.",
          file,
          e.toString());
      return List.of();
    }

    if (storedNumber != blockNumber || !storedHash.equals(blockHash.getBytes())) {
      LOG.info(
          "AERE PERSISTENTA-SIGILII: seal file {} holds seals for block {} ({}), this node's head is "
              + "{} ({}); IGNORED. Seals over another block are of no use to the proposer of the "
              + "next one.",
          file,
          storedNumber,
          storedHash,
          blockNumber,
          blockHash);
      return List.of();
    }

    final Bytes32 message = PqAnchor.commitMessage(chainId, blockNumber, blockHash.getBytes());
    final List<FalconSeal> verified = new ArrayList<>();
    final Set<Integer> seen = new LinkedHashSet<>();
    int rejectedUnknownIndex = 0;
    int rejectedSignature = 0;
    for (final FalconSeal seal : PqAnchor.sortedByIndex(decoded)) {
      if (seal.getValidatorIndex() < 0
          || seal.getSignature() == null
          || !seen.add(seal.getValidatorIndex())
          // D2 (2026-08-06): height-resolved. These seals are over block `blockNumber`, which the
          // caller has already matched against the stored header, so the height is known exactly.
          // On a restart at the head this resolves to the same registry it always did; the point is
          // that it can no longer resolve to a DIFFERENT one without saying so.
          // D2 (b-v2): the OWN-HEAD door. The caller has already refused this file unless the
          // stored block number and hash equal this node's head, so the subject is this node's
          // own head by construction.
          || registry.addressForIndexAtOwnHead(blockNumber, seal.getValidatorIndex()) == null) {
        rejectedUnknownIndex++;
        continue;
      }
      if (!sealVerifiesAgainstAnchoredRegistry(
          registry, blockNumber, message, seal.getValidatorIndex(), seal.getSignature())) {
        rejectedSignature++;
        continue;
      }
      verified.add(seal);
    }

    LOG.info(
        "AERE PERSISTENTA-SIGILII: restored {} of {} stored seal(s) for head {} from {}; {} had no "
            + "registry index, {} FAILED Falcon verification over M(head) and were dropped.",
        verified.size(),
        decoded.size(),
        blockNumber,
        file,
        rejectedUnknownIndex,
        rejectedSignature);
    return verified;
  }

  /**
   * THE LOAD-BEARING LINE OF THIS WHOLE FILE, isolated so that removing it is a one-line edit and
   * the test suite's negative control can prove that removing it turns the forged-seal test RED.
   *
   * <p>This is the same call, on the same registry interface, that {@code PqAnchorProducer.apply}
   * makes when it decides which heard seals may enter a certificate. Nothing about a seal is trusted
   * because it was on disk.
   *
   * <p>D2 (2026-08-06): it now carries the HEIGHT the seals belong to. The adversarial review of
   * 2026-08-02 measured that every registry question in this stack was height-less, so a restart
   * after a key rotation re-checked seals over an old block against today's keys and dropped them
   * all as forged. Here the height is not in doubt: the caller has already refused the file unless
   * the stored block number and hash equal this node's head.
   *
   * @param registry the anchored Falcon registry
   * @param blockNumber the height of the block the stored seals attest
   * @param message the message M over the block the seals attest
   * @param validatorIndex the seal's registry index
   * @param signature the Falcon-512 signature bytes
   * @return true iff the signature verifies
   */
  private static boolean sealVerifiesAgainstAnchoredRegistry(
      final PqSignerRegistry registry,
      final long blockNumber,
      final Bytes32 message,
      final int validatorIndex,
      final Bytes signature) {
    return registry.verifyAtOwnHead(blockNumber, validatorIndex, message, signature);
  }
}
