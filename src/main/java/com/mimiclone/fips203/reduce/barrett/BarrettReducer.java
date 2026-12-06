package com.mimiclone.fips203.reduce.barrett;

import com.mimiclone.fips203.reduce.Reducer;
import com.mimiclone.fips203.reduce.ReductionException;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

/**
 * Constant-time Barrett reduction to the canonical range {@code [0, modulus)}.
 * <p>
 * The quotient is estimated with one 64-bit multiply and shift. The result is then brought into
 * range with two masked corrections, with no data-dependent branch and no hardware division.
 * <p>
 * The estimate {@code floor(a * floor(2^32 / q) / 2^32)} can be off by one in either direction:
 * too low for large positive {@code a}, and too high for large negative {@code a}. So the raw
 * remainder can be anywhere in {@code [-q, 2q)}. The previous implementation only corrected the
 * {@code >= q} side. For a small number of inputs in {@code [-q^2, 0)} it returned -1, -2 or -3.
 * The inverse NTT and base-case multiplication (negative gammas) do produce such inputs,
 * but a later reduction always normalized the stray values.
 * <p>
 * This implementation is exact for every {@code a} with {@code |a| <= 2^26}, which comfortably covers
 * every product of two values in {@code (-q, q)}. The unit tests check that whole range exhaustively.
 */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public final class BarrettReducer implements Reducer {

    private final int modulus;
    private final int multiplier;
    private static final int SHIFT = 32;

    private static int calculateMultiplier(int modulus) {
        return (int) ((1L << SHIFT) / modulus);
    }

    public static BarrettReducer create(int modulus) {
        return new BarrettReducer(
                modulus,
                calculateMultiplier(modulus)
        );
    }

    @Override
    public int reduce(int a) throws ReductionException {

        // Estimate the quotient (arithmetic shift = floor division by 2^32, also for negative a)
        int quotient = (int) (((long) a * multiplier) >> SHIFT);

        // Raw remainder, in [-modulus, 2 * modulus)
        int r = a - quotient * modulus;

        // Branch-free: add modulus if r < 0  ->  r in [0, 2 * modulus)
        r += (r >> 31) & modulus;

        // Branch-free: subtract modulus if r >= modulus  ->  r in [0, modulus)
        r -= modulus;
        r += (r >> 31) & modulus;

        return r;

    }
}
