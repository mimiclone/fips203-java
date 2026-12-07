package com.mimiclone.secure;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.VarHandle;
import java.util.Arrays;
import java.util.Objects;

/**
 * Overwrites memory that held secret values.
 * <p>
 * For a native segment, {@link MemorySegment#fill(byte)} becomes a single {@code Unsafe.setMemory} call, which the JIT
 * compiler treats as an opaque memory operation and does not remove as a dead store, even when the memory is freed
 * straight afterwards. The full fence that follows orders the zeroing before any later operation, including the
 * {@code free()} that releases the memory and any hand-off to another thread.
 * <p>
 * Heap arrays can be wiped too, but that only clears the array's current location: the garbage collector may already
 * have copied it elsewhere. That is the reason secrets in this library live in native segments.
 */
public final class Wipe {

    private Wipe() {
    }

    /**
     * Overwrites every byte of {@code segment} with zero.
     *
     * @throws IllegalArgumentException if {@code segment} is read-only
     * @throws IllegalStateException    if the segment's arena has been closed
     * @throws WrongThreadException     if the segment belongs to a confined arena owned by another thread
     */
    public static void wipe(MemorySegment segment) {
        Objects.requireNonNull(segment, "segment");
        if (segment.isReadOnly()) {
            throw new IllegalArgumentException("Cannot wipe a read-only segment");
        }
        segment.fill((byte) 0);
        VarHandle.fullFence();
    }

    /**
     * Overwrites every element of {@code array} with zero. This clears only the array's current location; see the
     * class description. Does nothing if {@code array} is null.
     */
    public static void wipe(byte[] array) {
        if (array != null) {
            Arrays.fill(array, (byte) 0);
            VarHandle.fullFence();
        }
    }
}
