package com.mimiclone.fips203.key;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.secure.Wipe;

import java.lang.foreign.MemorySegment;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * Key material used by ML-KEM.
 * <p>
 * This library's implementations of the secret keys ({@link DecapsulationKey}, {@link SharedSecretKey}) keep their
 * bytes in native memory that is wiped when the key is destroyed, and never on the Java heap. {@link #copyTo} copies
 * the key into memory the caller controls without making a heap copy. {@link #getBytes()} still works, but its result
 * is an ordinary array that the garbage collector may copy, so prefer {@code copyTo} for secret keys.
 * <p>
 * Keys are {@link AutoCloseable}: {@link #close()} destroys the key, so a secret key can be scoped with
 * try-with-resources.
 * <p>
 * The default methods let existing implementations of this interface keep working: they are built on
 * {@link #getBytes()}, and so do make a short-lived heap copy, which they wipe.
 */
public interface Key extends AutoCloseable {

    /**
     * A copy of the key bytes in a new array. For secret keys, prefer {@link #copyTo(MemorySegment)}: the array is
     * outside this library's control, and the garbage collector may copy it before it is wiped.
     */
    byte[] getBytes();

    /**
     * Any class which implements this method must zero out memory containing key values.
     */
    void destroy();

    /** {@code true} once {@link #destroy()} has been called. The default returns {@code false}. */
    default boolean isDestroyed() {
        return false;
    }

    /** The length of the key in bytes. */
    default int length() {
        byte[] bytes = getBytes();
        try {
            return bytes.length;
        } finally {
            Wipe.wipe(bytes);
        }
    }

    /**
     * Copies the key into {@code destination}, which must be exactly {@link #length()} bytes long.
     *
     * @throws FIPS203Exception if {@code destination} is null, read-only or the wrong length, or the key has been
     *                          destroyed
     */
    default void copyTo(MemorySegment destination) throws FIPS203Exception {
        if (destination == null || destination.isReadOnly()) {
            throw new FIPS203Exception("Destination must be a writable segment");
        }
        byte[] bytes = getBytes();
        try {
            if (destination.byteSize() != bytes.length) {
                throw new FIPS203Exception("Destination must be %d bytes, was %d".formatted(bytes.length, destination.byteSize()));
            }
            MemorySegment.copy(bytes, 0, destination, JAVA_BYTE, 0, bytes.length);
        } finally {
            Wipe.wipe(bytes);
        }
    }

    /**
     * A read-only view of the key bytes, valid until the key is destroyed.
     * <p>
     * For this library's secret keys the view is of the key's own native memory: no copy is made, and reading it after
     * {@link #destroy()} throws {@link IllegalStateException}. A view has no protection against a concurrent
     * {@code destroy()}, so a reader racing one can see zeros; use {@link #copyTo(MemorySegment)} when that matters.
     * <p>
     * The default implementation returns a view of a new heap copy from {@link #getBytes()}, which this method cannot
     * wipe, so implementations holding secrets should override it.
     */
    default MemorySegment asReadOnlySegment() {
        return MemorySegment.ofArray(getBytes()).asReadOnly();
    }

    /** Destroys the key. Equivalent to {@link #destroy()}. */
    @Override
    default void close() {
        destroy();
    }

}
