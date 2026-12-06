package com.mimiclone;

import com.mimiclone.fips203.FIPS203Exception;

/**
 * Branch-free helpers for comparing and selecting secret-dependent data.
 * <p>
 * None of these methods branch on, return early because of, or index memory by the contents of
 * their array arguments. Their running time depends only on the array lengths, which are public in
 * ML-KEM. Results are given as an {@code int} mask (all ones or all zeros) rather than a
 * {@code boolean}, so callers can pass the comparison result straight into {@link #select} without
 * a conditional jump.
 * <p>
 * The JVM gives no formal constant-time guarantee. These methods use only XOR, OR, AND, negation and
 * arithmetic shifts on {@code int} values, which HotSpot compiles to straight-line code. Do not
 * "simplify" them into {@code ==}, {@code ?:} or {@code if}.
 */
public final class ConstantTime {

    private ConstantTime() {
    }

    /**
     * Compares two byte arrays of equal length without data-dependent branching.
     *
     * @param a first array
     * @param b second array, which must be the same length as {@code a}
     * @return {@code 0} if the arrays are equal, or {@code -1} (all bits set) if they differ
     * @throws FIPS203Exception if the lengths differ. Lengths are public in ML-KEM, so
     *         rejecting a mismatch up front leaks nothing.
     */
    public static int notEqualMask(byte[] a, byte[] b) {

        if (a.length != b.length) {
            throw new FIPS203Exception("Constant-time comparison requires equal-length arrays");
        }

        // Accumulate any differing bits across the whole array; never stop early.
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= a[i] ^ b[i];
        }

        // diff is non-zero iff the arrays differ. (diff | -diff) has its sign bit set for any
        // non-zero diff, so an arithmetic shift spreads it into an all-ones mask.
        diff &= 0xFF;
        return (diff | -diff) >> 31;
    }

    /**
     * Constant-time equality, for callers that only need a {@code boolean} and whose result is not secret
     * (for example, a final pass/fail decision that is thrown as an exception anyway).
     *
     * @return {@code true} if the arrays are equal
     */
    public static boolean areEqual(byte[] a, byte[] b) {
        return notEqualMask(a, b) == 0;
    }

    /**
     * Selects between two equal-length arrays without branching:
     * {@code out[i] = (mask == 0) ? ifZero[i] : ifSet[i]}.
     * <p>
     * {@code out} may be the same array as {@code ifZero} or {@code ifSet}.
     *
     * @param mask   {@code 0} to select {@code ifZero}, or {@code -1} to select {@code ifSet}. Any other
     *               value mixes bits from both inputs.
     * @param ifZero value selected when {@code mask == 0}
     * @param ifSet  value selected when {@code mask == -1}
     * @param out    destination array
     * @throws FIPS203Exception if the array lengths differ
     */
    public static void select(int mask, byte[] ifZero, byte[] ifSet, byte[] out) {

        if (ifZero.length != ifSet.length || out.length != ifZero.length) {
            throw new FIPS203Exception("Constant-time select requires equal-length arrays");
        }

        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (ifZero[i] ^ (mask & (ifZero[i] ^ ifSet[i])));
        }
    }
}
