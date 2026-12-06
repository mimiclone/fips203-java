package com.mimiclone.fips203.codec.mlkem;

import com.mimiclone.fips203.codec.Codec;
import com.mimiclone.fips203.codec.CodecException;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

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

    private static void checkCoefficients(int[] f) {
        if (f == null) {
            throw new CodecException("Coefficient array must not be null");
        }
    }

    private static void checkPolynomial(int[] f) {
        if (f == null || f.length != N) {
            throw new CodecException("Polynomial must have %d coefficients".formatted(N));
        }
    }

    /**
     * Algorithm 5 (ByteEncode_d). Packs 256 coefficients of {@code d} bits each into {@code 32 * d}
     * bytes, least-significant bit first.
     *
     * @param d the number of bits per coefficient, in [1, 12]
     * @param f 256 coefficients, each in [0, 2^d) for d below 12, or in [0, q) for d = 12
     * @return {@code 32 * d} bytes
     */
    @Override
    public byte[] byteEncode(int d, int[] f) {

        checkD(d, 12);
        checkPolynomial(f);

        int mask = (1 << d) - 1;
        byte[] result = new byte[32 * d];

        long accumulator = 0;
        int bits = 0;
        int out = 0;

        for (int i = 0; i < N; i++) {

            accumulator |= ((long) (f[i] & mask)) << bits;
            bits += d;

            // The number of bytes flushed depends only on i and d (public), never on coefficient values
            while (bits >= 8) {
                result[out++] = (byte) accumulator;
                accumulator >>>= 8;
                bits -= 8;
            }
        }

        return result;

    }

    /**
     * Algorithm 6 (ByteDecode_d). Unpacks {@code 32 * d} bytes into 256 coefficients of {@code d} bits.
     * For d = 12 each coefficient is reduced mod q, as the standard requires, in constant time.
     *
     * @param d the number of bits per coefficient, in [1, 12]
     * @param b exactly {@code 32 * d} bytes
     * @return 256 coefficients, each in [0, 2^d) for d below 12, or in [0, q) for d = 12
     */
    @Override
    public int[] byteDecode(int d, byte[] b) {

        checkD(d, 12);
        if (b == null || b.length != 32 * d) {
            throw new CodecException("ByteDecode_%d input must be %d bytes".formatted(d, 32 * d));
        }

        int mask = (1 << d) - 1;
        int[] result = new int[N];

        long accumulator = 0;
        int bits = 0;
        int in = 0;

        for (int i = 0; i < N; i++) {

            // The number of bytes loaded depends only on i and d (public)
            while (bits < d) {
                accumulator |= ((long) (b[in++] & 0xFF)) << bits;
                bits += 8;
            }

            result[i] = (int) accumulator & mask;
            accumulator >>>= d;
            bits -= d;
        }

        if (d == 12) {
            // A 12-bit value is below 4096 < 2q, so one conditional subtraction of q gives the canonical
            // residue. Branch-free: subtract q, then add it back if the result went negative.
            for (int i = 0; i < N; i++) {
                int t = result[i] - q;
                result[i] = t + ((t >> 31) & q);
            }
        }

        return result;

    }

    /**
     * Compress_d(x) = round((2^d / q) * x) mod 2^d, for each coefficient.
     * Computed as floor((x * 2^d + floor(q / 2)) / q) mod 2^d, with the division by q replaced by a
     * multiply-and-shift so that its timing does not depend on x.
     *
     * @param d the number of output bits, in [1, 11]
     * @param x coefficients in [0, q)
     * @return coefficients in [0, 2^d)
     */
    @Override
    public int[] compress(int d, int[] x) {

        checkD(d, 11);
        checkCoefficients(x);

        int mask = (1 << d) - 1;
        int halfQ = q >> 1;
        int[] result = new int[x.length];

        for (int i = 0; i < x.length; i++) {
            // n < 2^11 * q + q / 2 < 2^23, so the floor(n / q) by reciprocal multiply is exact
            long n = ((long) x[i] << d) + halfQ;
            result[i] = (int) ((n * qReciprocal) >>> RECIPROCAL_SHIFT) & mask;
        }

        return result;
    }

    /**
     * Decompress_d(y) = round((q / 2^d) * y), for each coefficient.
     * Computed as floor((y * q + 2^(d-1)) / 2^d), where the division by a power of two is a shift.
     *
     * @param d the number of input bits, in [1, 12]
     * @param y coefficients in [0, 2^d)
     * @return coefficients in [0, q)
     */
    @Override
    public int[] decompress(int d, int[] y) {

        checkD(d, 12);
        checkCoefficients(y);

        int half = 1 << (d - 1);
        int[] result = new int[y.length];

        for (int i = 0; i < y.length; i++) {
            result[i] = (y[i] * q + half) >>> d;
        }

        return result;
    }
}
