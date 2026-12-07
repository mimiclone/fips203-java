package com.mimiclone.fips203.transform;

import java.lang.foreign.MemorySegment;

public interface Transformer {

    /** NTT (Algorithm 9), in place. Coefficients must be in [0, q). */
    void transform(MemorySegment polynomial) throws TransformerException;

    /** Inverse NTT (Algorithm 10), in place. Coefficients must be in [0, q). */
    void inverse(MemorySegment polynomial) throws TransformerException;

    /**
     * MultiplyNTTs (Algorithm 11): {@code out = fHat * gHat} in T_q. {@code out} may be the same segment as either
     * input.
     */
    void multiplyNTTs(MemorySegment fHat, MemorySegment gHat, MemorySegment out) throws TransformerException;

    /** {@code accumulator += fHat * gHat} in T_q. {@code accumulator} must not overlap either input. */
    void multiplyAddNTTs(MemorySegment fHat, MemorySegment gHat, MemorySegment accumulator) throws TransformerException;

    /** {@code out = a + b} coefficient-wise mod q. {@code out} may be the same segment as either input. */
    void add(MemorySegment a, MemorySegment b, MemorySegment out) throws TransformerException;

    /** {@code out = a - b} coefficient-wise mod q. {@code out} may be the same segment as either input. */
    void subtract(MemorySegment a, MemorySegment b, MemorySegment out) throws TransformerException;

    /**
     * {@code out = A * v} (or {@code A^T * v} when {@code transpose} is true) for a k x k matrix and length-k vectors in
     * T_q. {@code out} must not overlap {@code matrix} or {@code vector}.
     */
    void matrixVectorMultiply(MemorySegment matrix, MemorySegment vector, boolean transpose, MemorySegment out)
            throws TransformerException;

    /** {@code out = a^T * b} (the sum of the k products {@code a[j] * b[j]}) in T_q. {@code out} must not overlap. */
    void dotProduct(MemorySegment a, MemorySegment b, MemorySegment out) throws TransformerException;

}
