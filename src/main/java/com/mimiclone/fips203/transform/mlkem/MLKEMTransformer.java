package com.mimiclone.fips203.transform.mlkem;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.reduce.Reducer;
import com.mimiclone.fips203.reduce.ReductionException;
import com.mimiclone.fips203.reduce.barrett.BarrettReducer;
import com.mimiclone.fips203.transform.Transformer;
import com.mimiclone.fips203.transform.TransformerException;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;

import static com.mimiclone.fips203.poly.Polynomials.*;

@RequiredArgsConstructor(access = lombok.AccessLevel.PRIVATE)
public class MLKEMTransformer implements Transformer {

    private final ParameterSet parameterSet;
    private final Reducer reducer;

    private static final int INPUT_OUTPUT_LENGTH = 256;

    private static final int[] transformLenVals = {
            128, 64, 64, 32, 32, 32, 32, 16, 16, 16, 16, 16, 16, 16, 16, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
            8, 8, 8, 4, 4, 4, 4,4, 4, 4, 4, 4, 4, 4, 4,4, 4, 4, 4, 4, 4, 4, 4,4, 4, 4, 4,4, 4, 4, 4,4, 4, 4, 4,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2
    };
    private static final int[] transformStartVals = {
            0, 0, 128, 0, 64, 128, 192, 0, 32, 64, 96, 128, 160, 192, 224, 0, 16, 32, 48, 64, 80, 96, 112, 128,
            144, 160, 176, 192, 208, 224, 240, 0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120,
            128, 136, 144, 152, 160, 168, 176, 184, 192, 200, 208, 216, 224, 232, 240, 248, 0, 4, 8, 12, 16, 20,
            24, 28, 32, 36, 40, 44, 48, 52, 56, 60, 64, 68, 72, 76, 80, 84, 88, 92, 96, 100, 104, 108, 112, 116,
            120, 124, 128, 132, 136, 140, 144, 148, 152, 156, 160, 164, 168, 172, 176, 180, 184, 188, 192, 196,
            200, 204, 208, 212, 216, 220, 224, 228, 232, 236, 240, 244, 248, 252
    };
    private static final int[] transformZetaVals = {
            1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296, 2447, 1339,
            1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331, 3253, 1756, 1197,
            2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435, 807, 452, 1438, 2868, 1534,
            2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409,
            2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437,
            2388, 733, 2337, 268, 641, 1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099,
            561, 2466, 2594, 2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885,
            2154
    };

    private static final int[] inverseLenVals = {
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 4, 4, 4, 4, 4,
            4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 8, 8, 8, 8, 8, 8, 8, 8,
            8, 8, 8, 8, 8, 8, 8, 8, 16, 16, 16, 16, 16, 16, 16, 16, 32, 32, 32, 32, 64, 64, 128
    };
    private static final int[] inverseStartVals = {
            0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60, 64, 68, 72, 76, 80, 84, 88, 92, 96, 100,
            104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 148, 152, 156, 160, 164, 168, 172, 176, 180, 184,
            188, 192, 196, 200, 204, 208, 212, 216, 220, 224, 228, 232, 236, 240, 244, 248, 252, 0, 8, 16, 24, 32,
            40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160, 168, 176, 184, 192, 200, 208,
            216, 224, 232, 240, 248, 0, 16, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 0, 32,
            64, 96, 128, 160, 192, 224, 0, 64, 128, 192, 0, 128, 0
    };
    private static final int[] inverseZetaVals = {
            2154, 885, 2935, 2110, 1029, 1874, 1212, 1722, 886, 2775, 2150, 1143, 1026, 403, 1092, 2804, 2594, 2466,
            561, 2099, 757, 2773, 319, 1063, 1645, 2090, 2549, 375, 3220, 2037, 2298, 1584, 641, 268, 2337, 733,
            2388, 2437, 2308, 939, 2687, 1461, 952, 1847, 1789, 2789, 1651, 1703, 3050, 3015, 2156, 756, 233, 3281,
            2662, 1409, 1100, 2288, 723, 1637, 2649, 583, 2761, 17, 910, 1227, 3110, 2474, 648, 1481, 2617, 2647,
            2402, 1534, 2868, 1438, 452, 807, 1435, 2319, 1915, 1320, 33, 2865, 632, 2513, 1977, 650, 2055, 2277,
            2304, 1197, 1756, 3253, 331, 289, 821, 1974, 2879, 2393, 2882, 535, 2094, 1426, 1333, 2240, 56, 3046,
            1476, 1339, 2447, 296, 1746, 569, 3260, 2786, 797, 193, 1919, 1062, 848, 1897, 630, 2642, 3289, 2580,
            1729
    };

    /**
     * Precomputed values of gamma = 𝜁^(2BitRev7(𝑖)+1) mod 𝑞 as provided in Appendix A of the FIPS203 Specification
     * on Page 45.  Computation of these values can overflow built-in data types before being
     * bounded by the modulus so it is significantly easier and faster to work with precomputed values.
     * These values are used in the implementation of Algorithm 11 when multiplying polynomial
     * coefficient matrices in NTT space.
     */
    private static final int[] nttGammaVals = {
            17, -17, 2761, -2761, 583, -583, 2649, -2649,
            1637, -1637, 723, -723, 2288, -2288, 1100, -1100,
            1409, -1409, 2662, -2662, 3281, -3281, 233, -233,
            756, -756, 2156, -2156, 3015, -3015, 3050, -3050,
            1703, -1703, 1651, -1651, 2789, -2789, 1789, -1789,
            1847, -1847, 952, -952, 1461, -1461, 2687, -2687,
            939, -939, 2308, -2308, 2437, -2437, 2388, -2388,
            733, -733, 2337, -2337, 268, -268, 641, -641,
            1584, -1584, 2298, -2298, 2037, -2037, 3220, -3220,
            375, -375, 2549, -2549, 2090, -2090, 1645, -1645,
            1063, -1063, 319, -319, 2773, -2773, 757, -757,
            2099, -2099, 561, -561, 2466, -2466, 2594, -2594,
            2804, -2804, 1092, -1092, 403, -403, 1026, -1026,
            1143, -1143, 2150, -2150, 2775, -2775, 886, -886,
            1722, -1722, 1212, -1212, 1874, -1874, 1029, -1029,
            2110, -2110, 2935, -2935, 885, -885, 2154, -2154
    };

    public static MLKEMTransformer create(ParameterSet parameterSet) {
        return new MLKEMTransformer(
                parameterSet,
                BarrettReducer.create(parameterSet.getQ())
        );
    }

    /**
     * Reduces {@code a} mod q, translating the reducer's {@link ReductionException} into this component's
     * {@link TransformerException}.
     */
    private int reduce(int a) throws TransformerException {
        try {
            return reducer.reduce(a);
        } catch (ReductionException e) {
            throw new TransformerException(e.getMessage());
        }
    }

    private static void checkPolynomial(MemorySegment polynomial, String name) {
        if (!hasPolynomials(polynomial, 1)) {
            throw new TransformerException("%s must be a polynomial of %d coefficients".formatted(name, INPUT_OUTPUT_LENGTH));
        }
    }

    private void checkVector(MemorySegment vector, String name) {
        if (!hasPolynomials(vector, parameterSet.getK())) {
            throw new TransformerException("%s must be a vector of %d polynomials".formatted(name, parameterSet.getK()));
        }
    }

    /** Checks that every coefficient is in [0, q), branching only once, on the aggregate (see validateInput). */
    private void checkRange(MemorySegment polynomial) {
        int q = parameterSet.getQ();
        int outOfRange = 0;
        for (int i = 0; i < INPUT_OUTPUT_LENGTH; i++) {
            int value = polynomial.getAtIndex(COEFFICIENT, i);
            outOfRange |= value | (q - 1 - value);
        }
        if (outOfRange < 0) {
            throw new TransformerException("Input values must be in [0, %d)".formatted(q));
        }
    }

    @Override
    public void transform(MemorySegment polynomial) throws TransformerException {
        checkPolynomial(polynomial, "Input");
        checkRange(polynomial);

        for (int i = 0; i < transformLenVals.length; i++) {
            int len = transformLenVals[i];
            int start = transformStartVals[i];
            int zeta = transformZetaVals[i];
            for (int j = start; j < start + len; j++) {
                int fj = polynomial.getAtIndex(COEFFICIENT, j);
                int t = reduce(zeta * polynomial.getAtIndex(COEFFICIENT, j + len));
                polynomial.setAtIndex(COEFFICIENT, j + len, reduce(fj - t));
                polynomial.setAtIndex(COEFFICIENT, j, reduce(fj + t));
            }
        }
    }

    @Override
    public void inverse(MemorySegment polynomial) throws TransformerException {
        checkPolynomial(polynomial, "Input");
        checkRange(polynomial);

        for (int i = 0; i < inverseLenVals.length; i++) {
            int len = inverseLenVals[i];
            int start = inverseStartVals[i];
            int zeta = inverseZetaVals[i];
            for (int j = start; j < start + len; j++) {
                int t = polynomial.getAtIndex(COEFFICIENT, j);
                int u = polynomial.getAtIndex(COEFFICIENT, j + len);
                polynomial.setAtIndex(COEFFICIENT, j, reduce(t + u));
                polynomial.setAtIndex(COEFFICIENT, j + len, reduce(zeta * (u - t)));
            }
        }

        // 3303 = 128^-1 mod q
        for (int i = 0; i < INPUT_OUTPUT_LENGTH; i++) {
            polynomial.setAtIndex(COEFFICIENT, i, reduce(polynomial.getAtIndex(COEFFICIENT, i) * 3303));
        }
    }

    @Override
    public void multiplyNTTs(MemorySegment fHat, MemorySegment gHat, MemorySegment out) throws TransformerException {
        checkPolynomial(fHat, "Left operand");
        checkPolynomial(gHat, "Right operand");
        checkPolynomial(out, "Output");
        multiplyNTTs(fHat, gHat, out, false);
    }

    @Override
    public void multiplyAddNTTs(MemorySegment fHat, MemorySegment gHat, MemorySegment accumulator)
            throws TransformerException {
        checkPolynomial(fHat, "Left operand");
        checkPolynomial(gHat, "Right operand");
        checkPolynomial(accumulator, "Accumulator");
        multiplyNTTs(fHat, gHat, accumulator, true);
    }

    /**
     * Algorithm 11 with Algorithm 12 (BaseCaseMultiply) inlined into local variables. Each pair of output coefficients
     * depends only on the same pair of input coefficients, which are read before either output is written, so
     * {@code out} may alias an input when not accumulating.
     */
    private void multiplyNTTs(MemorySegment fHat, MemorySegment gHat, MemorySegment out, boolean accumulate) {
        for (int i = 0; i < 128; i++) {
            int a0 = fHat.getAtIndex(COEFFICIENT, 2 * i);
            int a1 = fHat.getAtIndex(COEFFICIENT, 2 * i + 1);
            int b0 = gHat.getAtIndex(COEFFICIENT, 2 * i);
            int b1 = gHat.getAtIndex(COEFFICIENT, 2 * i + 1);
            int gamma = nttGammaVals[i];

            int c0 = reduce(reduce(a0 * b0) + reduce(reduce(a1 * b1) * gamma));
            int c1 = reduce(reduce(a0 * b1) + reduce(a1 * b0));

            if (accumulate) {
                c0 = reduce(out.getAtIndex(COEFFICIENT, 2 * i) + c0);
                c1 = reduce(out.getAtIndex(COEFFICIENT, 2 * i + 1) + c1);
            }
            out.setAtIndex(COEFFICIENT, 2 * i, c0);
            out.setAtIndex(COEFFICIENT, 2 * i + 1, c1);
        }
    }

    @Override
    public void add(MemorySegment a, MemorySegment b, MemorySegment out) throws TransformerException {
        checkPolynomial(a, "Left operand");
        checkPolynomial(b, "Right operand");
        checkPolynomial(out, "Output");
        for (int i = 0; i < INPUT_OUTPUT_LENGTH; i++) {
            out.setAtIndex(COEFFICIENT, i, reduce(a.getAtIndex(COEFFICIENT, i) + b.getAtIndex(COEFFICIENT, i)));
        }
    }

    @Override
    public void subtract(MemorySegment a, MemorySegment b, MemorySegment out) throws TransformerException {
        checkPolynomial(a, "Left operand");
        checkPolynomial(b, "Right operand");
        checkPolynomial(out, "Output");
        for (int i = 0; i < INPUT_OUTPUT_LENGTH; i++) {
            out.setAtIndex(COEFFICIENT, i, reduce(a.getAtIndex(COEFFICIENT, i) - b.getAtIndex(COEFFICIENT, i)));
        }
    }

    @Override
    public void matrixVectorMultiply(MemorySegment matrix, MemorySegment vector, boolean transpose, MemorySegment out)
            throws TransformerException {
        int k = parameterSet.getK();
        if (!hasPolynomials(matrix, k * k)) {
            throw new TransformerException("Matrix must be %d x %d polynomials".formatted(k, k));
        }
        checkVector(vector, "Vector");
        checkVector(out, "Output");

        out.fill((byte) 0);
        for (int i = 0; i < k; i++) {
            MemorySegment row = element(out, i);
            for (int j = 0; j < k; j++) {
                MemorySegment a = element(matrix, transpose ? j * k + i : i * k + j);
                multiplyNTTs(a, element(vector, j), row, true);
            }
        }
    }

    @Override
    public void dotProduct(MemorySegment a, MemorySegment b, MemorySegment out) throws TransformerException {
        checkVector(a, "Left operand");
        checkVector(b, "Right operand");
        checkPolynomial(out, "Output");

        out.fill((byte) 0);
        for (int j = 0; j < parameterSet.getK(); j++) {
            multiplyNTTs(element(a, j), element(b, j), out, true);
        }
    }
}
