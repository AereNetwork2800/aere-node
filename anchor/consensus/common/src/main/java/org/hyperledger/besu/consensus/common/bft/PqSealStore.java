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

    // 1(b) (2026-10-01): a form-1 file names no round. At a height whose commit seals are ROUND-BOUND it cannot be
    // verified honestly and is never reinterpreted as round 0: dropped with a WARN (the head then restores from a
    // SEALSTORE-2 file, readVerifiedRounds). Below H_r the reading of before, byte for byte, through the one place.
    if (org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.commitSealFormAt(
            org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.config(), blockNumber)
        == org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.CommitSealForm.ROUND_BOUND) {
      LOG.warn(
          "AERE PERSISTENTA-SIGILII: seal file {} is in the round-free form {} for block {}, whose commit seals are"
              + " bound to their round (H_r); IGNORED, never read as round 0.",
          file,
          DOMAIN,
          blockNumber);
      return List.of();
    }
    final Bytes32 message =
        org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.roundFreeMessage(
            chainId, blockNumber, blockHash.getBytes());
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

  /** 1(b) (2026-10-01): the domain of the ROUND-BOUND head file, from H_r - 1. */
  public static final String DOMAIN_2 = "AERE-PQ-SEALSTORE-2";

  private static final Bytes DOMAIN_2_BYTES = Bytes.wrap(DOMAIN_2.getBytes(StandardCharsets.US_ASCII));

  /**
   * AERE 1(b), SEALSTORE-2 (section 3.1 G): the head's seals of EVERY round this node holds, extras included
   * (the gap that stopped 2800 on 2026-09-04: extras were never persisted), as
   * RLP["AERE-PQ-SEALSTORE-2", chainId, n, hash, [[r, [[scheme, index, signature], ...]], ...]] with the rounds
   * strictly increasing and every row list canonical. Above {@link #MAX_FILE_BYTES} the rounds with the most
   * seals are kept and the rest dropped with a WARN: a short file is a lost proposer turn, a missing one the
   * same, an oversized one nothing a reader accepts.
   *
   * @param chainId the chain id
   * @param blockNumber n
   * @param blockHash hash(n)
   * @param rounds round to rows (Falcon and extras), any order
   * @return the file payload
   */
  public static byte[] encodeRounds(
      final long chainId,
      final long blockNumber,
      final Bytes blockHash,
      final java.util.NavigableMap<Integer, List<SchemeSeal>> rounds) {
    final java.util.TreeMap<Integer, List<SchemeSeal>> kept = new java.util.TreeMap<>(rounds);
    while (true) {
      final byte[] bytes = encodeRoundsOnce(chainId, blockNumber, blockHash, kept);
      if (bytes.length <= MAX_FILE_BYTES || kept.size() <= 1) {
        return bytes;
      }
      // the same ranking as the store's round cap (review of step 4): the fewest FALCON rows leaves, the larger round
      // on a tie; extras do not make a round stronger (a SLH-DSA row is ten times a Falcon row, not ten seals)
      Integer weakest = null;
      int weakestFalcon = 0;
      for (final java.util.Map.Entry<Integer, List<SchemeSeal>> e : kept.entrySet()) {
        final int falcon =
            (int) e.getValue().stream().filter(s -> s.getSchemeWireId() == SealSchemes.FALCON_512.wireId()).count();
        if (weakest == null || falcon < weakestFalcon || (falcon == weakestFalcon && e.getKey() > weakest)) {
          weakest = e.getKey();
          weakestFalcon = falcon;
        }
      }
      LOG.warn(
          "AERE PERSISTENTA-SIGILII: the seals of block {} exceed {} bytes; round {} ({} seal(s)) is not written.",
          blockNumber,
          MAX_FILE_BYTES,
          weakest,
          kept.get(weakest).size());
      kept.remove(weakest);
    }
  }

  private static byte[] encodeRoundsOnce(
      final long chainId,
      final long blockNumber,
      final Bytes blockHash,
      final java.util.NavigableMap<Integer, List<SchemeSeal>> rounds) {
    final BytesValueRLPOutput out = new BytesValueRLPOutput();
    out.startList();
    out.writeBytes(DOMAIN_2_BYTES);
    out.writeLongScalar(chainId);
    out.writeLongScalar(blockNumber);
    out.writeBytes(blockHash);
    out.startList();
    for (final java.util.Map.Entry<Integer, List<SchemeSeal>> e : rounds.entrySet()) {
      final List<SchemeSeal> rows = new ArrayList<>(e.getValue());
      rows.sort(PqAnchorV2.CANONICAL);
      out.startList();
      out.writeIntScalar(e.getKey());
      out.writeList(
          rows,
          (seal, rlp) -> {
            rlp.startList();
            rlp.writeIntScalar(seal.getSchemeWireId() & 0xff);
            rlp.writeIntScalar(seal.getValidatorIndex());
            rlp.writeBytes(seal.getSignature());
            rlp.endList();
          });
      out.endList();
    }
    out.endList();
    out.endList();
    return out.encoded().toArrayUnsafe();
  }

  /**
   * AERE 1(b): read a SEALSTORE-2 file for the head and return, per round, ONLY the rows that verify RIGHT NOW
   * over M_r(head): Falcon seals of distinct bound indices on the own-head door (as the producer), and extras
   * bound to a Falcon seal of the same index kept in the same round, under the key the producer resolves.
   * Nothing is believed because it is in the file. Never throws: any fault gives an empty map and a log line.
   *
   * @param file the seal file
   * @param chainId the chain id this node runs
   * @param blockNumber the head's height
   * @param blockHash the head's on-chain hash
   * @param registry the anchored Falcon registry
   * @return round to verified rows (canonical), possibly empty
   */
  public static java.util.NavigableMap<Integer, List<SchemeSeal>> readVerifiedRounds(
      final Path file,
      final long chainId,
      final long blockNumber,
      final Hash blockHash,
      final PqSignerRegistry registry) {
    final java.util.TreeMap<Integer, List<SchemeSeal>> out = new java.util.TreeMap<>();
    if (file == null || registry == null || blockHash == null) {
      return out;
    }
    final byte[] raw;
    try {
      if (!Files.isRegularFile(file)) {
        return out;
      }
      final long size = Files.size(file);
      if (size <= 0 || size > MAX_FILE_BYTES) {
        LOG.warn("AERE PERSISTENTA-SIGILII: seal file {} has an implausible size ({} bytes); IGNORED.", file, size);
        return out;
      }
      raw = Files.readAllBytes(file);
    } catch (final Exception e) {
      LOG.warn("AERE PERSISTENTA-SIGILII: seal file {} could not be read ({}); IGNORED.", file, e.toString());
      return out;
    }
    final java.util.TreeMap<Integer, List<SchemeSeal>> decoded = new java.util.TreeMap<>();
    try {
      final RLPInput in = new BytesValueRLPInput(Bytes.wrap(raw), false);
      in.enterList();
      final Bytes domain = in.readBytes();
      if (!DOMAIN_2_BYTES.equals(domain)) {
        LOG.info("AERE PERSISTENTA-SIGILII: seal file {} carries domain {} instead of {}; IGNORED.", file, domain, DOMAIN_2);
        return out;
      }
      if (in.readLongScalar() != chainId) {
        LOG.warn("AERE PERSISTENTA-SIGILII: seal file {} was written for another chain; IGNORED.", file);
        return out;
      }
      final long storedNumber = in.readLongScalar();
      final Bytes storedHash = in.readBytes();
      if (storedNumber != blockNumber || !storedHash.equals(blockHash.getBytes())) {
        LOG.info(
            "AERE PERSISTENTA-SIGILII: seal file {} holds block {} ({}), the head is {} ({}); IGNORED.",
            file, storedNumber, storedHash, blockNumber, blockHash);
        return out;
      }
      int total = 0;
      int previousRound = -1;
      in.enterList();
      while (!in.isEndOfCurrentList()) {
        in.enterList();
        final int round = in.readIntScalar();
        if (round <= previousRound) {
          LOG.warn("AERE PERSISTENTA-SIGILII: seal file {} has rounds out of order; IGNORED.", file);
          return out;
        }
        previousRound = round;
        final List<SchemeSeal> rows = new ArrayList<>();
        in.enterList();
        while (!in.isEndOfCurrentList()) {
          if (++total > MAX_SEALS) {
            LOG.warn("AERE PERSISTENTA-SIGILII: seal file {} holds more than {} seals; IGNORED.", file, MAX_SEALS);
            return out;
          }
          in.enterList();
          final int scheme = in.readIntScalar();
          final int index = in.readIntScalar();
          final Bytes signature = in.readBytes();
          in.leaveList();
          if (scheme < 0 || scheme > 0xff) {
            return out;
          }
          rows.add(new SchemeSeal((byte) scheme, index, signature));
        }
        in.leaveList();
        in.leaveList();
        decoded.put(round, rows);
      }
      in.leaveList();
      in.leaveList();
      if (!in.isDone()) {
        LOG.warn("AERE PERSISTENTA-SIGILII: seal file {} has bytes after its record; IGNORED.", file);
        return out;
      }
    } catch (final RuntimeException e) {
      LOG.warn("AERE PERSISTENTA-SIGILII: seal file {} is CORRUPT ({}); IGNORED.", file, e.toString());
      return out;
    }
    int kept = 0;
    int dropped = 0;
    for (final java.util.Map.Entry<Integer, List<SchemeSeal>> e : decoded.entrySet()) {
      final java.util.Optional<Bytes32> message =
          org.hyperledger.besu.consensus.common.bft.blockcreation.PqAnchorProducer.roundBoundMessage(
              chainId, blockNumber, e.getKey(), blockHash.getBytes());
      if (message.isEmpty()) {
        dropped += e.getValue().size();
        continue;
      }
      final Set<Integer> falconKept = new LinkedHashSet<>();
      final List<SchemeSeal> rows = new ArrayList<>();
      for (final SchemeSeal s : e.getValue()) {
        if (s.getSchemeWireId() != SealSchemes.FALCON_512.wireId()) {
          continue;
        }
        if (s.getValidatorIndex() >= 0
            && s.getSignature() != null
            && !falconKept.contains(s.getValidatorIndex())
            && registry.addressForIndexAtOwnHead(blockNumber, s.getValidatorIndex()) != null
            && sealVerifiesAgainstAnchoredRegistry(registry, blockNumber, message.get(), s.getValidatorIndex(), s.getSignature())) {
          falconKept.add(s.getValidatorIndex());
          rows.add(s);
        } else {
          dropped++;
        }
      }
      for (final SchemeSeal s : e.getValue()) {
        if (s.getSchemeWireId() == SealSchemes.FALCON_512.wireId()) {
          continue;
        }
        if (falconKept.contains(s.getValidatorIndex()) && extraVerifies(blockNumber, s, message.get())) {
          rows.add(s);
        } else {
          dropped++;
        }
      }
      if (!rows.isEmpty()) {
        rows.sort(PqAnchorV2.CANONICAL);
        out.put(e.getKey(), rows);
        kept += rows.size();
      }
    }
    LOG.info(
        "AERE PERSISTENTA-SIGILII: restored {} seal(s) over {} round(s) for head {} from {} ({}); {} dropped"
            + " (unbound, repeated, unverified, or an extra without its Falcon seal).",
        kept,
        out.size(),
        blockNumber,
        file,
        DOMAIN_2,
        dropped);
    return out;
  }

  /** An extra seal verified under the key the producer resolves (the v3 epoch from H_k, the hybrid registry before). */
  private static boolean extraVerifies(final long blockNumber, final SchemeSeal s, final Bytes32 message) {
    try {
      final java.util.Optional<SealScheme> scheme = SealSchemes.byWireId(s.getSchemeWireId());
      if (scheme.isEmpty()) {
        return false;
      }
      final java.util.Optional<byte[]> pk =
          AerePqIdentity.keysFromV3(blockNumber)
              ? AerePqIdentity.v3KeyAt(blockNumber, s.getValidatorIndex(), scheme.get().id())
              : HybridSealSupport.instance().registry().flatMap(r -> r.publicKey(s.getValidatorIndex(), scheme.get().id()));
      return pk.isPresent() && scheme.get().verifyRaw(pk.get(), message.toArray(), s.getSignature().toArray());
    } catch (final RuntimeException e) {
      return false;
    }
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
