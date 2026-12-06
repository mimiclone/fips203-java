package com.mimiclone.fips203.hash.mlkem;

import com.mimiclone.fips202.keccak.core.KeccakSponge;
import com.mimiclone.fips202.keccak.io.BitInputStream;
import com.mimiclone.fips202.keccak.io.BitOutputStream;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.hash.Hash;
import com.mimiclone.fips203.hash.HashException;
import com.mimiclone.fips203.hash.XOFParameterSet;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Implements the hash functions H, J and G and the pseudorandom function PRF from Section 4.1 of FIPS 203.
 * <p>
 * This class is stateless and safe to share between threads. Each call creates its own
 * {@link MessageDigest} or {@link KeccakSponge}. Those objects keep state between absorb and
 * squeeze, so a shared instance used by several threads at once produced wrong shared secrets
 * without raising an error.
 * <p>
 * Each SHAKE256 sponge is cleared as soon as its output has been squeezed. This keeps state derived
 * from secret inputs (for example sigma, r or z) out of a long-lived object.
 */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public final class MLKEMHash implements Hash {

    private static final String SHA3_256 = "SHA3-256";
    private static final String SHA3_512 = "SHA3-512";

    private final ParameterSet parameterSet;

    public static MLKEMHash create(ParameterSet parameterSet) {

        // Fail fast at construction time if the platform lacks the required digests,
        // rather than on the first cryptographic operation.
        newDigest(SHA3_256);
        newDigest(SHA3_512);

        return new MLKEMHash(parameterSet);
    }

    private static MessageDigest newDigest(String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new HashException(algorithm + " is not available on this platform: " + e.getMessage());
        }
    }

    /**
     * SHAKE256 over the concatenation of {@code inputs}, squeezing {@code outputLength} bytes.
     * The sponge is local to this call and is cleared before returning.
     */
    private static byte[] shake256(int outputLength, byte[]... inputs) {

        for (byte[] input : inputs) {
            checkInput(input);
        }

        KeccakSponge sponge = new KeccakSponge(XOFParameterSet.SHAKE256);

        try {

            // Absorb
            BitOutputStream absorbStream = sponge.getAbsorbStream();
            for (byte[] input : inputs) {
                absorbStream.write(input);
            }

            // Squeeze
            BitInputStream squeezeStream = sponge.getSqueezeStream();
            byte[] digest = new byte[outputLength];
            if (squeezeStream.read(digest) != digest.length) {
                throw new HashException("SHAKE256.Squeeze() operation failed");
            }

            return digest;

        } finally {
            // ZERO: sponge state. getSqueezeStream() finalises any partial absorb (a no-op if already
            // squeezing), and SqueezeStream.close() clears the Keccak-f[1600] state, so this also
            // wipes the state when an exception is thrown part-way through absorbing.
            sponge.getSqueezeStream().close();
        }
    }

    private static void checkInput(byte[] input) {
        if (input == null) {
            throw new HashException("Hash input must not be null");
        }
    }

    /**
     * PRF_eta(s, b) := SHAKE256(s || b, 8 * 64 * eta) for eta = eta1.
     */
    @Override
    public byte[] prfEta1(byte[] s, byte b) {

        return shake256(64 * parameterSet.getEta1(), s, new byte[] {b});

    }

    /**
     * PRF_eta(s, b) := SHAKE256(s || b, 8 * 64 * eta) for eta = eta2.
     */
    @Override
    public byte[] prfEta2(byte[] s, byte b) {

        return shake256(64 * parameterSet.getEta2(), s, new byte[] {b});

    }

    /**
     * G(c) := SHA3-512(c)
     */
    @Override
    public byte[] gHash(byte[] c) {

        checkInput(c);
        return newDigest(SHA3_512).digest(c);

    }

    /**
     * H(s) := SHA3-256(s)
     */
    @Override
    public byte[] hHash(byte[] s) {

        checkInput(s);
        return newDigest(SHA3_256).digest(s);

    }

    /**
     * J(s) := SHAKE256(s, 8 * 32)
     */
    @Override
    public byte[] jHash(byte[] s) {

        return shake256(32, s);

    }
}
