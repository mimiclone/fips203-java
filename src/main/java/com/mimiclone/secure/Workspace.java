package com.mimiclone.secure;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;

/**
 * Scratch memory for one cryptographic operation: a single zeroed native block from a confined {@link SecureArena},
 * handed out in slices.
 * <p>
 * Every intermediate value of the operation is a slice of the same block, so the operation costs one allocation, and
 * {@link #close()} wipes everything with one fill before freeing it. Slices are never reused within a workspace, so
 * each one starts out zeroed. Allocating more than the capacity throws {@link IndexOutOfBoundsException}; capacities
 * are sized for the worst case of each operation, so that indicates a bug.
 * <p>
 * Confined to the creating thread. Use with try-with-resources.
 */
public final class Workspace implements SegmentAllocator, AutoCloseable {

    private final SecureArena arena;
    private final SegmentAllocator slices;

    private Workspace(SecureArena arena, long capacity) {
        this.arena = arena;
        this.slices = SegmentAllocator.slicingAllocator(arena.allocate(capacity, Long.BYTES));
    }

    /** Opens a workspace of {@code capacity} bytes. */
    public static Workspace open(long capacity) {
        return new Workspace(SecureArena.ofConfined(), capacity);
    }

    /** Test hook: a workspace whose memory comes from {@code arena}, which it then owns. */
    static Workspace open(SecureArena arena, long capacity) {
        return new Workspace(arena, capacity);
    }

    /**
     * The next zeroed slice of {@code byteSize} bytes.
     *
     * @throws IndexOutOfBoundsException if the workspace does not have enough capacity left
     */
    @Override
    public MemorySegment allocate(long byteSize, long byteAlignment) {
        return slices.allocate(byteSize, byteAlignment);
    }

    /** Wipes and frees the whole workspace. Every slice becomes unusable. */
    @Override
    public void close() {
        arena.close();
    }
}
