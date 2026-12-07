package com.mimiclone.fips203;

import com.mimiclone.fips203.sponge.Sponge;
import com.mimiclone.fips203.sponge.keccak.KeccakFunction;
import com.mimiclone.fips203.sponge.keccak.KeccakSponge;

/**
 * A deliberately naive, line-by-line implementation of the FIPS 203 arithmetic primitives, for tests only.
 * <p>
 * Everything here follows the text of the standard as literally as possible: explicit bit arrays,
 * exact rational rounding, {@link Math#floorMod} and zetas computed from 17^BitRev7(i). It is not
 * constant time and not fast, and does not need to be. Its only job is to be obviously correct, so
 * the optimized constant-time production code can be compared against it.
 */
public final class ReferenceMLKEM {

    public static final int N = 256;
    public static final int Q = 3329;
    public static final int ZETA = 17;

    private ReferenceMLKEM() {
    }

    public static int bitRev7(int i) {
        int r = 0;
        for (int b = 0; b < 7; b++) {
            r = (r << 1) | ((i >> b) & 1);
        }
        return r;
    }

    public static int powMod(int base, int exponent) {
        long result = 1;
        long b = Math.floorMod(base, Q);
        while (exponent > 0) {
            if ((exponent & 1) == 1) {
                result = result * b % Q;
            }
            b = b * b % Q;
            exponent >>= 1;
        }
        return (int) result;
    }

    // ---- Section 4.2.1: Compress / Decompress ---------------------------------------------------------

    /** Compress_d(x) = round((2^d / q) * x) mod 2^d. q is odd, so there are no ties. */
    public static int compress(int d, int x) {
        long numerator = ((long) x) << d;                    // x * 2^d
        long rounded = (2 * numerator + Q) / (2L * Q);       // round(numerator / q)
        return (int) (rounded % (1L << d));
    }

    /** Decompress_d(y) = round((q / 2^d) * y). */
    public static int decompress(int d, int y) {
        long numerator = (long) y * Q;                       // y * q
        return (int) ((2 * numerator + (1L << d)) / (1L << (d + 1)));
    }

    // ---- Algorithms 3-6: BitsToBytes, BytesToBits, ByteEncode, ByteDecode -----------------------------

    public static int[] bytesToBits(byte[] bytes) {
        int[] bits = new int[bytes.length * 8];
        for (int i = 0; i < bytes.length; i++) {
            int c = bytes[i] & 0xFF;
            for (int j = 0; j < 8; j++) {
                bits[8 * i + j] = c % 2;
                c = c / 2;
            }
        }
        return bits;
    }

    public static byte[] bitsToBytes(int[] bits) {
        byte[] bytes = new byte[bits.length / 8];
        for (int i = 0; i < bits.length; i++) {
            bytes[i / 8] = (byte) ((bytes[i / 8] & 0xFF) + bits[i] * (1 << (i % 8)));
        }
        return bytes;
    }

    public static byte[] byteEncode(int d, int[] f) {
        int[] b = new int[N * d];
        for (int i = 0; i < N; i++) {
            int a = f[i];
            for (int j = 0; j < d; j++) {
                b[i * d + j] = a % 2;
                a = (a - b[i * d + j]) / 2;
            }
        }
        return bitsToBytes(b);
    }

    public static int[] byteDecode(int d, byte[] bytes) {
        int m = (d < 12) ? (1 << d) : Q;
        int[] b = bytesToBits(bytes);
        int[] f = new int[N];
        for (int i = 0; i < N; i++) {
            long sum = 0;
            for (int j = 0; j < d; j++) {
                sum += (long) b[i * d + j] << j;
            }
            f[i] = (int) Math.floorMod(sum, (long) m);
        }
        return f;
    }

    // ---- Algorithm 7: SampleNTT -------------------------------------------------------------------------

    /**
     * Algorithm 7, line by line, squeezing three bytes at a time as the standard does. SHAKE128 comes from the
     * library's sponge, which has its own NIST vector tests.
     */
    public static int[] sampleNTT(byte[] rho, int j, int i) {
        int[] a = new int[N];
        try (Sponge xof = KeccakSponge.create(KeccakFunction.SHAKE128)) {
            xof.absorb(rho);
            xof.absorb(new byte[] {(byte) j, (byte) i});
            int k = 0;
            byte[] c = new byte[3];
            while (k < N) {
                xof.squeeze(c);
                int c0 = c[0] & 0xFF, c1 = c[1] & 0xFF, c2 = c[2] & 0xFF;
                int d1 = c0 + 256 * (c1 % 16);
                int d2 = c1 / 16 + 16 * c2;
                if (d1 < Q) {
                    a[k++] = d1;
                }
                if (d2 < Q && k < N) {
                    a[k++] = d2;
                }
            }
        }
        return a;
    }

    // ---- Algorithm 8: SamplePolyCBD -------------------------------------------------------------------

    public static int[] samplePolyCBD(int eta, byte[] bytes) {
        int[] b = bytesToBits(bytes);
        int[] f = new int[N];
        for (int i = 0; i < N; i++) {
            int x = 0;
            int y = 0;
            for (int j = 0; j < eta; j++) {
                x += b[2 * i * eta + j];
                y += b[2 * i * eta + eta + j];
            }
            f[i] = Math.floorMod(x - y, Q);
        }
        return f;
    }

    // ---- Algorithms 9-12: NTT, NTT^-1, MultiplyNTTs, BaseCaseMultiply ---------------------------------

    public static int[] ntt(int[] input) {
        int[] f = input.clone();
        int i = 1;
        for (int len = 128; len >= 2; len /= 2) {
            for (int start = 0; start < N; start += 2 * len) {
                long zeta = powMod(ZETA, bitRev7(i));
                i++;
                for (int j = start; j < start + len; j++) {
                    int t = (int) Math.floorMod(zeta * f[j + len], (long) Q);
                    f[j + len] = Math.floorMod(f[j] - t, Q);
                    f[j] = Math.floorMod(f[j] + t, Q);
                }
            }
        }
        return f;
    }

    public static int[] inverseNtt(int[] input) {
        int[] f = input.clone();
        int i = 127;
        for (int len = 2; len <= 128; len *= 2) {
            for (int start = 0; start < N; start += 2 * len) {
                long zeta = powMod(ZETA, bitRev7(i));
                i--;
                for (int j = start; j < start + len; j++) {
                    int t = f[j];
                    f[j] = Math.floorMod(t + f[j + len], Q);
                    f[j + len] = (int) Math.floorMod(zeta * (f[j + len] - t), (long) Q);
                }
            }
        }
        for (int j = 0; j < N; j++) {
            f[j] = (int) Math.floorMod((long) f[j] * 3303, (long) Q);
        }
        return f;
    }

    public static int[] multiplyNTTs(int[] f, int[] g) {
        int[] h = new int[N];
        for (int i = 0; i < 128; i++) {
            long gamma = powMod(ZETA, 2 * bitRev7(i) + 1);
            long a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
            h[2 * i] = (int) Math.floorMod(a0 * b0 + a1 * b1 % Q * gamma, (long) Q);
            h[2 * i + 1] = (int) Math.floorMod(a0 * b1 + a1 * b0, (long) Q);
        }
        return h;
    }
}
