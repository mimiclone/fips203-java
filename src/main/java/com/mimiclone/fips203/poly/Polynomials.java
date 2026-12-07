package com.mimiclone.fips203.poly;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;
import java.lang.foreign.ValueLayout;

/**
 * Layout of ML-KEM polynomials, vectors and matrices in native memory.
 * <p>
 * A polynomial in R_q (or T_q) is 256 coefficients, each a {@code JAVA_INT} in native byte order, so 1024 bytes. A
 * vector of k polynomials is k consecutive polynomials, and a k x k matrix is k² consecutive polynomials in row-major
 * order: entry (i, j) is polynomial {@code i * k + j}. Entries are slices of the containing segment, so they share its
 * lifetime and are wiped with it.
 * <p>
 * Coefficients may be secret. Callers index them only by public loop counters, never by coefficient values.
 */
public final class Polynomials {

    /** Number of coefficients in a polynomial (n). */
    public static final int N = 256;

    /** Layout of one coefficient. */
    public static final ValueLayout.OfInt COEFFICIENT = ValueLayout.JAVA_INT;

    /** Size of one polynomial in bytes. */
    public static final long BYTES = N * COEFFICIENT.byteSize();

    private Polynomials() {
    }

    /** Allocates {@code count} zeroed, consecutive polynomials. */
    public static MemorySegment allocate(SegmentAllocator allocator, int count) {
        return allocator.allocate(COEFFICIENT, (long) N * count);
    }

    /** Polynomial {@code index} of a vector (or of a matrix in row-major order). */
    public static MemorySegment element(MemorySegment polynomials, int index) {
        return polynomials.asSlice(index * BYTES, BYTES);
    }

    /** Entry (row, column) of a k x k matrix. */
    public static MemorySegment entry(MemorySegment matrix, int k, int row, int column) {
        return element(matrix, row * k + column);
    }

    /**
     * An upper bound on the workspace one ML-KEM operation needs (key generation, encapsulation or decapsulation,
     * including the K-PKE calls it makes), for parameter k. The largest user is decapsulation, which holds the k x k
     * matrix, about 6k + 6 polynomials and the byte strings (dk, c', and hash outputs), all well inside the margin.
     */
    public static long operationWorkspaceBytes(int k) {
        return ((long) k * k + 8L * k + 8) * BYTES + 16 * 1024;
    }

    /** {@code true} if {@code segment} is non-null and exactly {@code count} polynomials long. */
    public static boolean hasPolynomials(MemorySegment segment, int count) {
        return segment != null && segment.byteSize() == BYTES * count;
    }

    /** {@code true} if {@code segment} is non-null and exactly {@code length} bytes long. */
    public static boolean hasBytes(MemorySegment segment, long length) {
        return segment != null && segment.byteSize() == length;
    }
}
