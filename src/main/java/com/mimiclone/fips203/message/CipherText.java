package com.mimiclone.fips203.message;

import com.mimiclone.fips203.FIPS203Exception;

import java.lang.foreign.MemorySegment;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * An ML-KEM ciphertext. Ciphertexts are public, so implementations may keep them on the Java heap.
 * <p>
 * The default methods are built on {@link #getBytes()}, so implementations written before 2.0.0 keep working.
 */
public interface CipherText {

    /** A copy of the ciphertext bytes. */
    byte[] getBytes();

    /** The length of the ciphertext in bytes. */
    default int length() {
        return getBytes().length;
    }

    /**
     * Copies the ciphertext into {@code destination}, which must be exactly {@link #length()} bytes long.
     *
     * @throws FIPS203Exception if {@code destination} is null, read-only or the wrong length
     */
    default void copyTo(MemorySegment destination) throws FIPS203Exception {
        byte[] bytes = getBytes();
        if (destination == null || destination.isReadOnly() || destination.byteSize() != bytes.length) {
            throw new FIPS203Exception("Destination must be a writable segment of %d bytes".formatted(bytes.length));
        }
        MemorySegment.copy(bytes, 0, destination, JAVA_BYTE, 0, bytes.length);
    }

    /** A read-only view of the ciphertext bytes. */
    default MemorySegment asReadOnlySegment() {
        return MemorySegment.ofArray(getBytes()).asReadOnly();
    }

}
