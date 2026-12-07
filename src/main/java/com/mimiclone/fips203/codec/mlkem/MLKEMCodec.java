package com.mimiclone.fips203.codec.mlkem;

import com.mimiclone.fips203.codec.Codec;
import com.mimiclone.fips203.codec.CodecException;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;

import static com.mimiclone.fips203.poly.Polynomials.*;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * ByteEncode / ByteDecode (Algorithms 5 and 6) and Compress / Decompress (Section 4.2.1) of FIPS 203.
 * <p>
 * Coefficient values may be secret, so none of these methods branch on them, index memory by them,
 * or use {@code /} or {@code %} on them. Hardware integer division has data-dependent latency on many
 * CPUs. Dividing a secret by q in Compress is the "KyberSlash" timing leak, which has been shown to
 * allow key recovery. The loop bounds and array lengths depend only on {@code d}, which is public.
 * <ul>
 *   <li>Compress divides by q by multiplying by a precomputed 2^48/q reciprocal and shifting. This is
 *       exact for every input it can receive; the unit tests check every x in [0, q) for every d.</li>
 *   <li>Decompress divides by 2^d, so it is a shift.</li>
 *   <li>ByteEncode and ByteDecode pack bits directly through a 64-bit accumulator, instead of using
 *       {@link java.util.BitSet} with a conditional per bit.</li>
 *   <li>ByteDecode for d = 12 reduces mod q with a masked conditional subtraction.</li>
 * </ul>
 */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public class MLKEMCodec implements Codec {

    private static final int N = 256;
    private static final int RECIPROCAL_SHIFT = 48;

    private final int q;

    /** floor(2^48 / q) + 1. For 0 <= n < 2^23, (n * qReciprocal) >>> 48 == floor(n / q). */
    private final long qReciprocal;

    public static MLKEMCodec create(int modulus) {
        return new MLKEMCodec(modulus, (1L << RECIPROCAL_SHIFT) / modulus + 1);
    }

    private static void checkD(int d, int max) {
        if (d < 1 || d > max) {
            throw new CodecException("d must be in [1, %d], was %d".formatted(max, d));
        }
    }

    private static void checkPolynomial(MemorySegment polynomial) {
        if (!hasPolynomials(polynomial, 1)) {
            throw new CodecException("Polynomial must have %d coefficients".formatted(N));
        }
    }

    @Override
    public void byteEncode(int d, MemorySegment polynomial, MemorySegment output) {

        checkD(d, 12);
        checkPolynomial(polynomial);
        if (!hasBytes(output, 32L * d)) {
            throw new CodecException("ByteEncode_%d output must be %d bytes".formatted(d, 32 * d));
        }

        int mask = (1 << d) - 1;
        long accumulator = 0;
        int bits = 0;
        long out = 0;

        for (int i = 0; i < N; i++) {
            accumulator |= ((long) (polynomial.getAtIndex(COEFFICIENT, i) & mask)) << bits;
            bits += d;
            // The number of bytes flushed depends only on i and d (public)
            while (bits >= 8) {
                output.set(JAVA_BYTE, out++, (byte) accumulator);
                accumulator >>>= 8;
                bits -= 8;
            }
        }
    }

    @Override
    public void byteDecode(int d, MemorySegment input, MemorySegment polynomial) {

        checkD(d, 12);
        if (!hasBytes(input, 32L * d)) {
            throw new CodecException("ByteDecode_%d input must be %d bytes".formatted(d, 32 * d));
        }
        checkPolynomial(polynomial);

        int mask = (1 << d) - 1;
        long accumulator = 0;
        int bits = 0;
        long in = 0;

        for (int i = 0; i < N; i++) {
            // The number of bytes loaded depends only on i and d (public)
            while (bits < d) {
                accumulator |= ((long) (input.get(JAVA_BYTE, in++) & 0xFF)) << bits;
                bits += 8;
            }
            int value = (int) accumulator & mask;
            accumulator >>>= d;
            bits -= d;

            if (d == 12) {
                // Below 4096 < 2q: one branch-free conditional subtraction gives the canonical residue
                int t = value - q;
                value = t + ((t >> 31) & q);
            }
            polynomial.setAtIndex(COEFFICIENT, i, value);
        }
    }

    @Override
    public void compress(int d, MemorySegment polynomial) {

        checkD(d, 11);
        checkPolynomial(polynomial);

        int mask = (1 << d) - 1;
        int halfQ = q >> 1;

        for (int i = 0; i < N; i++) {
            long n = ((long) polynomial.getAtIndex(COEFFICIENT, i) << d) + halfQ;
            polynomial.setAtIndex(COEFFICIENT, i, (int) ((n * qReciprocal) >>> RECIPROCAL_SHIFT) & mask);
        }
    }

    @Override
    public void decompress(int d, MemorySegment polynomial) {

        checkD(d, 12);
        checkPolynomial(polynomial);

        int half = 1 << (d - 1);
        for (int i = 0; i < N; i++) {
            polynomial.setAtIndex(COEFFICIENT, i, (polynomial.getAtIndex(COEFFICIENT, i) * q + half) >>> d);
        }
    }
}
