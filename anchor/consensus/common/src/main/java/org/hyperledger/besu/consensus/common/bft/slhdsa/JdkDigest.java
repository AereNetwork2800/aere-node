/*
 * Derived from Bouncy Castle 1.80, package org.bouncycastle.pqc.crypto.slhdsa (MIT licence,
 * Copyright (c) 2000-2025 The Legion of the Bouncy Castle Inc., see LICENTA-BOUNCYCASTLE.txt),
 * regenerated into Aere Network by consensus-pqc/slhdsa-fork/genereaza-motorul.py on 2026-09-04 (D-337).
 * Changes of substance: the SHA-2 engine hashes through the JDK's MessageDigest (SHA-NI intrinsics)
 * instead of Bouncy Castle's pure-Java digests, which made one SLH-DSA-SHA2-128s signature cost seconds on
 * the QBFT thread at every anchor parent; and (2026-09-26) signing first tries ParallelSigning, which
 * spreads the message-independent work over the cores and gives the same bytes (HT gains a constructor
 * without the unused top-layer public key). Algorithm, key formats and signature bytes are FIPS 205 as
 * before; SlhDsaFastEngineTest and SlhDsaParallelSigningTest pin that against the original.
 * DO NOT EDIT BY HAND: regenerate with the script above.
 */
package org.hyperledger.besu.consensus.common.bft.slhdsa;

import java.security.DigestException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import org.bouncycastle.crypto.ExtendedDigest;
import org.bouncycastle.util.Memoable;

/**
 * A Bouncy Castle {@link ExtendedDigest} backed by the JDK's {@link MessageDigest}, so SLH-DSA's
 * millions of short hashes run on the SHA-NI intrinsics. Measured 2026-09-04 on an EPYC host: 3M
 * SHA-256 of 64 bytes, Bouncy Castle 2533 ms, JDK 335 ms; one sha2_128s signature 1364 ms before,
 * 325 ms after. {@link Memoable} is how the SLH-DSA engine keeps the pk-seed prefix state: it is
 * implemented here with {@link MessageDigest#clone()}, which the SUN provider supports for SHA-2.
 */
@SuppressWarnings("all")
final class JdkDigest implements ExtendedDigest, Memoable {
  private final String algorithm;
  private final int blockLength;
  private MessageDigest md;

  JdkDigest(final String algorithm, final int blockLength) {
    this.algorithm = algorithm;
    this.blockLength = blockLength;
    try {
      this.md = MessageDigest.getInstance(algorithm);
    } catch (final NoSuchAlgorithmException e) {
      throw new IllegalStateException("JDK has no " + algorithm, e);
    }
  }

  private JdkDigest(final JdkDigest other) {
    this.algorithm = other.algorithm;
    this.blockLength = other.blockLength;
    this.md = cloneOf(other.md);
  }

  private static MessageDigest cloneOf(final MessageDigest d) {
    try {
      return (MessageDigest) d.clone();
    } catch (final CloneNotSupportedException e) {
      throw new IllegalStateException(d.getAlgorithm() + " is not cloneable", e);
    }
  }

  @Override
  public String getAlgorithmName() {
    return algorithm;
  }

  @Override
  public int getDigestSize() {
    return md.getDigestLength();
  }

  @Override
  public int getByteLength() {
    return blockLength;
  }

  @Override
  public void update(final byte in) {
    md.update(in);
  }

  @Override
  public void update(final byte[] in, final int inOff, final int len) {
    md.update(in, inOff, len);
  }

  @Override
  public int doFinal(final byte[] out, final int outOff) {
    try {
      return md.digest(out, outOff, md.getDigestLength());
    } catch (final DigestException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public void reset() {
    md.reset();
  }

  @Override
  public Memoable copy() {
    return new JdkDigest(this);
  }

  @Override
  public void reset(final Memoable other) {
    this.md = cloneOf(((JdkDigest) other).md);
  }
}
