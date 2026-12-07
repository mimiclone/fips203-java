package com.mimiclone.fips203.transform;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.ReferenceMLKEM;
import com.mimiclone.fips203.transform.mlkem.MLKEMTransformer;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Random;

import static com.mimiclone.fips203.SegmentTestSupport.*;
import static com.mimiclone.fips203.poly.Polynomials.element;
import static org.junit.jupiter.api.Assertions.*;

/** Compares the NTT, its inverse and NTT-domain multiplication with {@link ReferenceMLKEM}. */
public class MLKEMTransformerTests {

    private static final int Q = ReferenceMLKEM.Q;
    private final Transformer ntt = MLKEMTransformer.create(ParameterSet.ML_KEM_768);

    private static int[] randomPoly(Random random) {
        int[] f = new int[256];
        for (int i = 0; i < 256; i++) {
            f[i] = random.nextInt(Q);
        }
        return f;
    }







    @Test
    public void nttAndInverseMatchReference() {
        Random random = new Random(19);
        try (Arena arena = Arena.ofConfined()) {
            for (int trial = 0; trial < 5000; trial++) {
                int[] f = randomPoly(random);
                MemorySegment p = poly(arena, f);
                ntt.transform(p);
                assertArrayEquals(ReferenceMLKEM.ntt(f), ints(p));

                MemorySegment q = poly(arena, f);
                ntt.inverse(q);
                assertArrayEquals(ReferenceMLKEM.inverseNtt(f), ints(q));

                ntt.inverse(p);
                assertArrayEquals(f, ints(p), "inverse undoes forward");
            }
        }
    }

    @Test
    public void multiplyNttsMatchesReferenceIncludingAliasing() {
        Random random = new Random(22);
        try (Arena arena = Arena.ofConfined()) {
            for (int trial = 0; trial < 5000; trial++) {
                int[] f = randomPoly(random);
                int[] g = randomPoly(random);
                int[] expected = ReferenceMLKEM.multiplyNTTs(f, g);

                MemorySegment out = arena.allocate(1024);
                ntt.multiplyNTTs(poly(arena, f), poly(arena, g), out);
                assertArrayEquals(expected, ints(out));

                MemorySegment aliased = poly(arena, f);
                ntt.multiplyNTTs(aliased, poly(arena, g), aliased);
                assertArrayEquals(expected, ints(aliased), "out aliasing fHat");

                int[] acc = randomPoly(random);
                MemorySegment accumulator = poly(arena, acc);
                ntt.multiplyAddNTTs(poly(arena, f), poly(arena, g), accumulator);
                int[] expectedSum = new int[256];
                for (int i = 0; i < 256; i++) {
                    expectedSum[i] = (acc[i] + expected[i]) % Q;
                }
                assertArrayEquals(expectedSum, ints(accumulator), "multiply-accumulate");
            }
        }
    }

    @Test
    public void addAndSubtractMatchReference() {
        Random random = new Random(23);
        try (Arena arena = Arena.ofConfined()) {
            for (int trial = 0; trial < 1000; trial++) {
                int[] a = randomPoly(random);
                int[] b = randomPoly(random);
                int[] sum = new int[256];
                int[] difference = new int[256];
                for (int i = 0; i < 256; i++) {
                    sum[i] = (a[i] + b[i]) % Q;
                    difference[i] = Math.floorMod(a[i] - b[i], Q);
                }
                MemorySegment out = arena.allocate(1024);
                ntt.add(poly(arena, a), poly(arena, b), out);
                assertArrayEquals(sum, ints(out));
                MemorySegment left = poly(arena, a);
                ntt.subtract(left, poly(arena, b), left);
                assertArrayEquals(difference, ints(left), "out aliasing the left operand");
            }
        }
    }

    @Test
    public void matrixVectorAndDotProductMatchReference() {
        Random random = new Random(24);
        int k = ParameterSet.ML_KEM_768.getK();
        try (Arena arena = Arena.ofConfined()) {
            for (int trial = 0; trial < 200; trial++) {
                int[][] m = new int[k * k][];
                int[][] v = new int[k][];
                int[][] w = new int[k][];
                for (int i = 0; i < k * k; i++) {
                    m[i] = randomPoly(random);
                }
                for (int i = 0; i < k; i++) {
                    v[i] = randomPoly(random);
                    w[i] = randomPoly(random);
                }

                MemorySegment matrix = polys(arena, m);
                MemorySegment vector = polys(arena, v);
                MemorySegment out = arena.allocate(1024L * k);
                for (boolean transpose : new boolean[] {false, true}) {
                    ntt.matrixVectorMultiply(matrix, vector, transpose, out);
                    for (int i = 0; i < k; i++) {
                        int[] expected = new int[256];
                        for (int j = 0; j < k; j++) {
                            int[] product = ReferenceMLKEM.multiplyNTTs(transpose ? m[j * k + i] : m[i * k + j], v[j]);
                            for (int c = 0; c < 256; c++) {
                                expected[c] = (expected[c] + product[c]) % Q;
                            }
                        }
                        assertArrayEquals(expected, ints(element(out, i)), "row %d transpose=%s".formatted(i, transpose));
                    }
                }

                int[] expectedDot = new int[256];
                for (int j = 0; j < k; j++) {
                    int[] product = ReferenceMLKEM.multiplyNTTs(v[j], w[j]);
                    for (int c = 0; c < 256; c++) {
                        expectedDot[c] = (expectedDot[c] + product[c]) % Q;
                    }
                }
                MemorySegment dot = arena.allocate(1024);
                ntt.dotProduct(vector, polys(arena, w), dot);
                assertArrayEquals(expectedDot, ints(dot));
            }
        }
    }

    @Test
    public void inputValidation() {
        try (Arena arena = Arena.ofConfined()) {
            int[] valid = new int[256];
            valid[17] = Q - 1;
            assertDoesNotThrow(() -> ntt.transform(poly(arena, valid)));

            int[] equalToQ = new int[256];
            equalToQ[17] = Q;   // accepted before 1.1.0 (off-by-one)
            assertThrows(TransformerException.class, () -> ntt.transform(poly(arena, equalToQ)));
            assertThrows(TransformerException.class, () -> ntt.inverse(poly(arena, equalToQ)));
            int[] negative = new int[256];
            negative[200] = -1;
            assertThrows(TransformerException.class, () -> ntt.transform(poly(arena, negative)));
            assertThrows(TransformerException.class, () -> ntt.transform(arena.allocate(1020)));
            assertThrows(TransformerException.class, () -> ntt.multiplyNTTs(arena.allocate(1024), arena.allocate(512), arena.allocate(1024)));
            assertThrows(TransformerException.class, () -> ntt.dotProduct(arena.allocate(1024), arena.allocate(3072), arena.allocate(1024)));
            assertThrows(TransformerException.class, () -> ntt.matrixVectorMultiply(arena.allocate(1024L * 8), arena.allocate(3072), false, arena.allocate(3072)));
        }
    }
}
