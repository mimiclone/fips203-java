package com.mimiclone.fips203.hash.mlkem;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.hash.Hash;
import com.mimiclone.fips203.hash.HashException;
import com.mimiclone.fips203.sponge.Sponge;
import com.mimiclone.fips203.sponge.SpongeException;
import com.mimiclone.fips203.sponge.keccak.KeccakFunction;
import com.mimiclone.fips203.sponge.keccak.KeccakSponge;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;

/**
 * Implements the hash functions H, J and G and the pseudorandom function PRF from Section 4.1 of FIPS 203.
 * <p>
 * All four are computed with this library's own Keccak sponge ({@link KeccakSponge}), not with
 * {@link java.security.MessageDigest}, so the library controls every copy of the sponge state. G absorbs secret
 * inputs (d || k, m || H(ek) and m' || h), and PRF and J absorb sigma, r and z.
 * <p>
 * This class is stateless and safe to share between threads. Each call uses its own sponge, whose state is in native
 * memory that is wiped and freed before the call returns.
 */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public final class MLKEMHash implements Hash {

    private final ParameterSet parameterSet;

    public static MLKEMHash create(ParameterSet parameterSet) {
        return new MLKEMHash(parameterSet);
    }

    @Override
    public void prfEta1(MemorySegment s, byte b, MemorySegment output) {
        checkOutput(output, 64L * parameterSet.getEta1());
        hash(KeccakFunction.SHAKE256, output, s, MemorySegment.ofArray(new byte[] {b}));
    }

    @Override
    public void prfEta2(MemorySegment s, byte b, MemorySegment output) {
        checkOutput(output, 64L * parameterSet.getEta2());
        hash(KeccakFunction.SHAKE256, output, s, MemorySegment.ofArray(new byte[] {b}));
    }

    @Override
    public void gHash(MemorySegment output, MemorySegment... inputs) {
        checkOutput(output, KeccakFunction.SHA3_512.getDigestLength());
        hash(KeccakFunction.SHA3_512, output, inputs);
    }

    @Override
    public void hHash(MemorySegment input, MemorySegment output) {
        checkOutput(output, KeccakFunction.SHA3_256.getDigestLength());
        hash(KeccakFunction.SHA3_256, output, input);
    }

    @Override
    public void jHash(MemorySegment output, MemorySegment... inputs) {
        checkOutput(output, 32);
        hash(KeccakFunction.SHAKE256, output, inputs);
    }

    private static void checkOutput(MemorySegment output, long length) {
        if (output == null || output.byteSize() != length) {
            throw new HashException("Hash output must be %d bytes".formatted(length));
        }
    }

    private static void hash(KeccakFunction function, MemorySegment output, MemorySegment... inputs) {
        if (inputs == null) {
            throw new HashException("Hash input must not be null");
        }
        for (MemorySegment input : inputs) {
            if (input == null) {
                throw new HashException("Hash input must not be null");
            }
        }
        try (Sponge sponge = KeccakSponge.create(function)) {
            for (MemorySegment input : inputs) {
                sponge.absorb(input);
            }
            sponge.squeeze(output);
        } catch (SpongeException e) {
            throw new HashException(e.getMessage());
        }
    }
}
