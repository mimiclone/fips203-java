package com.mimiclone.fips203.sample.mlkem;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.sample.Sampler;
import com.mimiclone.fips203.sample.SamplerException;
import com.mimiclone.fips203.sponge.Sponge;
import com.mimiclone.fips203.sponge.SpongeException;
import com.mimiclone.fips203.sponge.keccak.KeccakFunction;
import com.mimiclone.fips203.sponge.keccak.KeccakSponge;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;

import static com.mimiclone.fips203.poly.Polynomials.*;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public class MLKEMSampler implements Sampler {

    private final ParameterSet parameterSet;

    public static MLKEMSampler create(ParameterSet parameterSet) {
        return new MLKEMSampler(parameterSet);
    }

    /** SHAKE128 rate in bytes: SampleNTT squeezes one whole block at a time. */
    private static final int SHAKE128_BLOCK = 168;

    @Override
    public void sampleNTT(MemorySegment seed, byte a, byte b, MemorySegment polynomial) throws SamplerException {

        if (!hasBytes(seed, 32)) {
            throw new SamplerException("SampleNTT seed must be 32 bytes");
        }
        if (!hasPolynomials(polynomial, 1)) {
            throw new SamplerException("SampleNTT output must be a polynomial of 256 coefficients");
        }

        int q = parameterSet.getQ();

        // rho, the indices and A-hat are public, so rejection sampling may branch on the sampled values, and the
        // squeezed block can live on the heap.
        byte[] block = new byte[SHAKE128_BLOCK];

        try (Sponge xof = KeccakSponge.create(KeccakFunction.SHAKE128)) {

            xof.absorb(seed);
            xof.absorb(new byte[] {a, b});

            int j = 0;
            int position = SHAKE128_BLOCK;
            while (j < 256) {

                if (position == SHAKE128_BLOCK) {
                    xof.squeeze(block);
                    position = 0;
                }

                // 168 is a multiple of 3, so a 3-byte sample never straddles two blocks
                int c0 = block[position] & 0xFF;
                int c1 = block[position + 1] & 0xFF;
                int c2 = block[position + 2] & 0xFF;
                position += 3;

                int d1 = c0 + 256 * (c1 & 0x0F);
                int d2 = (c1 >>> 4) + 16 * c2;

                if (d1 < q) {
                    polynomial.setAtIndex(COEFFICIENT, j++, d1);
                }
                if (d2 < q && j < 256) {
                    polynomial.setAtIndex(COEFFICIENT, j++, d2);
                }
            }
        } catch (SpongeException e) {
            throw new SamplerException(e.getMessage());
        }
    }

    @Override
    public void samplePolyCBDEta1(MemorySegment input, MemorySegment polynomial) throws SamplerException {
        samplePolyCBD(parameterSet.getEta1(), input, polynomial);
    }

    @Override
    public void samplePolyCBDEta2(MemorySegment input, MemorySegment polynomial) throws SamplerException {
        samplePolyCBD(parameterSet.getEta2(), input, polynomial);
    }

    /**
     * Algorithm 8 (SamplePolyCBD_eta) from {@code 64 * eta} bytes of PRF output.
     * <p>
     * The input and the sampled coefficients are secret (they become s, e, y, e1 and e2). So bits are pulled out with
     * shifts and masks, never with a conditional, and {@code x - y mod q} is a masked add instead of {@code %}.
     */
    private void samplePolyCBD(int eta, MemorySegment input, MemorySegment polynomial) {

        if (!hasBytes(input, 64L * eta)) {
            throw new SamplerException("PolyCBD sample input must be %d bytes".formatted(64 * eta));
        }
        if (!hasPolynomials(polynomial, 1)) {
            throw new SamplerException("PolyCBD output must be a polynomial of 256 coefficients");
        }

        int q = parameterSet.getQ();
        for (int i = 0; i < 256; i++) {
            int base = 2 * i * eta;
            int x = 0;
            for (int j = 0; j < eta; j++) {
                x += bit(input, base + j);
            }
            int y = 0;
            for (int j = 0; j < eta; j++) {
                y += bit(input, base + eta + j);
            }
            int diff = x - y;
            polynomial.setAtIndex(COEFFICIENT, i, diff + ((diff >> 31) & q));
        }
    }

    /** Bit {@code index} of {@code bytes}, least-significant bit first (BytesToBits). */
    private static int bit(MemorySegment bytes, int index) {
        return (bytes.get(JAVA_BYTE, index >>> 3) >>> (index & 7)) & 1;
    }
}
