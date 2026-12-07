package com.mimiclone.fips203;

import com.mimiclone.fips203.poly.Polynomials;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/** Converts between test arrays and the segment layout of {@link Polynomials}. */
public final class SegmentTestSupport {

    private SegmentTestSupport() {
    }

    /** A new polynomial segment holding {@code coefficients}. */
    public static MemorySegment poly(Arena arena, int[] coefficients) {
        return arena.allocateFrom(Polynomials.COEFFICIENT, coefficients);
    }

    /** A new segment of consecutive polynomials. */
    public static MemorySegment polys(Arena arena, int[]... polynomials) {
        MemorySegment out = Polynomials.allocate(arena, polynomials.length);
        for (int i = 0; i < polynomials.length; i++) {
            MemorySegment.copy(polynomials[i], 0, Polynomials.element(out, i), Polynomials.COEFFICIENT, 0, Polynomials.N);
        }
        return out;
    }

    public static int[] ints(MemorySegment polynomial) {
        return polynomial.toArray(Polynomials.COEFFICIENT);
    }

    public static MemorySegment bytes(Arena arena, byte[] bytes) {
        return arena.allocateFrom(JAVA_BYTE, bytes);
    }

    public static byte[] bytes(MemorySegment segment) {
        return segment.toArray(JAVA_BYTE);
    }
}
