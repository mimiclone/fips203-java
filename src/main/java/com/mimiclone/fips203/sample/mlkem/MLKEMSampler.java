package com.mimiclone.fips203.sample.mlkem;

import com.mimiclone.fips202.keccak.core.KeccakSponge;
import com.mimiclone.fips202.keccak.io.BitInputStream;
import com.mimiclone.fips202.keccak.io.BitOutputStream;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.hash.XOFParameterSet;
import com.mimiclone.fips203.sample.Sampler;
import com.mimiclone.fips203.sample.SamplerException;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;


@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public class MLKEMSampler implements Sampler {

    private final ParameterSet parameterSet;

    public static MLKEMSampler create(ParameterSet parameterSet) {
        return new MLKEMSampler(parameterSet);
    }

    @Override
    public int[] sampleNTT(byte[] seed, byte a, byte b) throws SamplerException {

        // Validate the seed rho (public)
        if (seed == null || seed.length != 32) {
            throw new SamplerException("SampleNTT seed must be 32 bytes");
        }

        // Setup internal context vars
        int j = 0;
        int[] aHat = new int[256];
        byte[] sample = new byte[3];

        // Init context for XOF
        KeccakSponge xof = new KeccakSponge(XOFParameterSet.SHAKE128);
        BitOutputStream absorbStream = xof.getAbsorbStream();
        BitInputStream squeezeStream = xof.getSqueezeStream();

        // Absorb the seed rho, and the indices i and j that have been appended as bytes
        absorbStream.write(seed);
        absorbStream.write(new byte[] {a, b});

        while (j < 256) {

            if (squeezeStream.read(sample) != 3) {
                throw new SamplerException("Unable to squeeze 3 bytes of data");
            }

            // Java doesn't have unsigned bytes, but this algorithm treats sampled bytes as if they are integers
            // which leads to strange behavior with a signed byte type.  So we extract the sample values and convert
            // them to unsigned integers.
            int c0 = Byte.toUnsignedInt(sample[0]);
            int c1 = Byte.toUnsignedInt(sample[1]);
            int c2 = Byte.toUnsignedInt(sample[2]);

            int d1 = c0 + 256 * (c1 % 16);
            int d2 = (c1 / 16) + (16 * c2);

            if (d1 < parameterSet.getQ()) {
                aHat[j] = d1;
                j++;
            }

            if (d2 < parameterSet.getQ() && j < 256) {
                aHat[j] = d2;
                j++;
            }
        }

        return aHat;

    }

    /**
     * Algorithm 8 (SamplePolyCBD_eta). Samples a polynomial from the centred binomial distribution
     * using {@code 64 * eta} bytes of PRF output.
     * <p>
     * The input and the sampled coefficients are secret (they become s, e, y, e1 and e2). So bits are
     * pulled out with shifts and masks instead of {@link java.util.BitSet} with a conditional, and
     * {@code x - y mod q} is done with a masked add instead of {@code %}.
     */
    private int[] samplePolyCBD(int eta, byte[] input) {

        // Validate input length (public)
        if (input == null || input.length != 64*eta) {
            throw new SamplerException("PolyCBD sample input must be %d bytes".formatted(64*eta));
        }

        int q = parameterSet.getQ();
        int[] result = new int[256];

        for (int i = 0; i < 256; i++) {

            int base = 2 * i * eta;

            // x = sum of bits b[2*i*eta + j] for j in [0, eta)
            int x = 0;
            for (int j = 0; j < eta; j++) {
                x += bit(input, base + j);
            }

            // y = sum of bits b[2*i*eta + eta + j] for j in [0, eta)
            int y = 0;
            for (int j = 0; j < eta; j++) {
                y += bit(input, base + eta + j);
            }

            // (x - y) mod q, with x - y in [-eta, eta]: add q if negative, branch-free
            int diff = x - y;
            result[i] = diff + ((diff >> 31) & q);
        }

        return result;

    }

    /** Bit {@code index} of {@code bytes}, least-significant bit first (BytesToBits). */
    private static int bit(byte[] bytes, int index) {
        return (bytes[index >>> 3] >>> (index & 7)) & 1;
    }

    @Override
    public int[] samplePolyCBDEta1(byte[] input) {

        return samplePolyCBD(parameterSet.getEta1(), input);

    }

    @Override
    public int[] samplePolyCBDEta2(byte[] input) {

        return samplePolyCBD(parameterSet.getEta2(), input);

    }
}
