/*
 * Derived from Bouncy Castle 1.80, package org.bouncycastle.pqc.crypto.slhdsa (MIT licence,
 * Copyright (c) 2000-2025 The Legion of the Bouncy Castle Inc., see LICENTA-BOUNCYCASTLE.txt),
 * regenerated into Aere Network by consensus-pqc/slhdsa-fork/genereaza-motorul.py on 2026-09-04 (D-337).
 * The ONLY change of substance: the SHA-2 engine hashes through the JDK's MessageDigest (SHA-NI
 * intrinsics) instead of Bouncy Castle's pure-Java digests, which made one SLH-DSA-SHA2-128s signature
 * cost seconds on the QBFT thread at every anchor parent. Algorithm, key formats and signature bytes are
 * FIPS 205 as before; SlhDsaFastEngineTest pins that against the original, in both directions.
 * DO NOT EDIT BY HAND: regenerate with the script above.
 */
package org.hyperledger.besu.consensus.common.bft.slhdsa;

import org.bouncycastle.crypto.params.AsymmetricKeyParameter;

@SuppressWarnings("all")
public class SLHDSAKeyParameters
    extends AsymmetricKeyParameter
{
    private final SLHDSAParameters parameters;

    protected SLHDSAKeyParameters(boolean isPrivate, SLHDSAParameters parameters)
    {
        super(isPrivate);
        this.parameters = parameters;
    }

    public SLHDSAParameters getParameters()
    {
        return parameters;
    }
}
