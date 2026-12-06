package com.mimiclone.fips203.transform;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.ReferenceMLKEM;
import com.mimiclone.fips203.transform.mlkem.MLKEMTransformer;
import org.junit.jupiter.api.Test;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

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
    public void nttMatchesReference() {
        Random random = new Random(9);
        for (int trial = 0; trial < 5000; trial++) {
            int[] f = randomPoly(random);
            assertArrayEquals(ReferenceMLKEM.ntt(f), ntt.transform(f));
        }
    }

    @Test
    public void inverseNttMatchesReference() {
        // This many random polynomials hit the inputs where the old reducer went negative (~6% of
        // inverse NTTs), so the full-range reduction is exercised in the inverse transform.
        Random random = new Random(10);
        for (int trial = 0; trial < 5000; trial++) {
            int[] f = randomPoly(random);
            assertArrayEquals(ReferenceMLKEM.inverseNtt(f), ntt.inverse(f));
        }
    }

    @Test
    public void inverseUndoesForward() {
        Random random = new Random(11);
        for (int trial = 0; trial < 1000; trial++) {
            int[] f = randomPoly(random);
            assertArrayEquals(f, ntt.inverse(ntt.transform(f)));
        }
    }

    @Test
    public void multiplyNttsMatchesReference() {
        Random random = new Random(12);
        for (int trial = 0; trial < 5000; trial++) {
            int[] f = randomPoly(random);
            int[] g = randomPoly(random);
            assertArrayEquals(ReferenceMLKEM.multiplyNtts(f, g), ntt.multiplyNTTs(f, g));
        }
    }

    @Test
    public void vectorTransposeMultiplyMatchesReference() {
        Random random = new Random(13);
        for (int trial = 0; trial < 500; trial++) {
            int k = 4;
            int[][] a = new int[k][];
            int[][] b = new int[k][];
            int[] expected = new int[256];
            for (int i = 0; i < k; i++) {
                a[i] = randomPoly(random);
                b[i] = randomPoly(random);
                int[] product = ReferenceMLKEM.multiplyNtts(a[i], b[i]);
                for (int j = 0; j < 256; j++) {
                    expected[j] = (expected[j] + product[j]) % Q;
                }
            }
            assertArrayEquals(expected, ntt.vectorTransposeMultiply(a, b));
        }
    }

    @Test
    public void inputValidationUsesHalfOpenRange() {
        int[] valid = new int[256];
        valid[17] = Q - 1;
        assertDoesNotThrow(() -> ntt.transform(valid));

        int[] equalToQ = new int[256];
        equalToQ[17] = Q;   // previously accepted (off-by-one)
        assertThrows(TransformerException.class, () -> ntt.transform(equalToQ));
        assertThrows(TransformerException.class, () -> ntt.inverse(equalToQ));

        int[] negative = new int[256];
        negative[200] = -1;
        assertThrows(TransformerException.class, () -> ntt.transform(negative));

        assertThrows(TransformerException.class, () -> ntt.transform(new int[255]));
        assertThrows(TransformerException.class, () -> ntt.multiplyNTTs(new int[256], new int[128]));
    }
}
