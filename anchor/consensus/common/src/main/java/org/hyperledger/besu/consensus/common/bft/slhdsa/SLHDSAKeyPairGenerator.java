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

import java.security.SecureRandom;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
import org.bouncycastle.crypto.KeyGenerationParameters;

@SuppressWarnings("all")
public class SLHDSAKeyPairGenerator
    implements AsymmetricCipherKeyPairGenerator
{
    private SecureRandom random;
    private SLHDSAParameters parameters;

    public void init(KeyGenerationParameters param)
    {
        random = param.getRandom();
        parameters = ((SLHDSAKeyGenerationParameters)param).getParameters();
    }

    public AsymmetricCipherKeyPair internalGenerateKeyPair(byte[] skSeed, byte[] skPrf, byte[] pkSeed)
    {
        return implGenerateKeyPair(parameters.getEngine(), skSeed, skPrf, pkSeed);
    }

    public AsymmetricCipherKeyPair generateKeyPair()
    {
        SLHDSAEngine engine = parameters.getEngine();

        byte[] skSeed = sec_rand(engine.N);
        byte[] skPrf = sec_rand(engine.N);
        byte[] pkSeed = sec_rand(engine.N);

        return implGenerateKeyPair(engine, skSeed, skPrf, pkSeed);
    }

    private AsymmetricCipherKeyPair implGenerateKeyPair(SLHDSAEngine engine, byte[] skSeed, byte[] skPrf, byte[] pkSeed)
    {
        SK sk = new SK(skSeed, skPrf);

        engine.init(pkSeed);

        // TODO
        PK pk = new PK(pkSeed, new HT(engine, sk.seed, pkSeed).htPubKey);

        return new AsymmetricCipherKeyPair(
            new SLHDSAPublicKeyParameters(parameters, pk),
            new SLHDSAPrivateKeyParameters(parameters, sk, pk));
    }

    private byte[] sec_rand(int n)
    {
        byte[] rv = new byte[n];

        random.nextBytes(rv);

        return rv;
    }
}
