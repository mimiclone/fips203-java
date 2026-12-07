package com.mimiclone.secure;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * An {@link Arena} that overwrites every segment it allocated with zeros before freeing the memory.
 * <p>
 * The memory is native (off-heap), so the garbage collector never moves or copies it, and {@link #close()} wipes it
 * before releasing it. Together, these mean that a secret kept only in segments from a {@code SecureArena} leaves no
 * copy behind in process memory once the arena is closed. The JDK's own arenas free memory without clearing it.
 * <p>
 * Two kinds are available:
 * <ul>
 *   <li>{@link #ofConfined()}: only the creating thread may allocate, access the segments, or close the arena. Use it
 *       for short-lived scratch memory, ideally with try-with-resources.</li>
 *   <li>{@link #ofShared()}: any thread may allocate, access the segments, or close the arena. Use it for longer-lived
 *       secrets that several threads use, or that a {@link java.lang.ref.Cleaner} may need to release.</li>
 * </ul>
 * All of {@code Arena}'s allocation methods ({@code allocate}, {@code allocateFrom} and the rest) go through
 * {@link #allocate(long, long)}, so every segment is tracked and wiped. As with any arena, segments cannot be used once
 * the arena is closed: an access throws {@link IllegalStateException}, never touching freed memory.
 * <p>
 * Closing a shared arena while another thread is still using one of its segments is a programming error: that thread
 * may observe partly zeroed data before its next access fails.
 */
public final class SecureArena implements Arena {

    private final Arena delegate;
    private final Thread owner;                       // null for a shared arena
    private final Consumer<MemorySegment> beforeFree; // test hook, called for each segment after wiping
    private final List<MemorySegment> allocations = new ArrayList<>();
    private boolean closed;                           // guarded by allocations

    private SecureArena(Arena delegate, Thread owner, Consumer<MemorySegment> beforeFree) {
        this.delegate = delegate;
        this.owner = owner;
        this.beforeFree = beforeFree;
    }

    /** A new confined secure arena, owned by the current thread. */
    public static SecureArena ofConfined() {
        return ofConfined(null);
    }

    /** A new shared secure arena, usable from any thread. */
    public static SecureArena ofShared() {
        return ofShared(null);
    }

    /** Test hook: {@code beforeFree} sees each segment after it has been wiped and before its memory is freed. */
    static SecureArena ofConfined(Consumer<MemorySegment> beforeFree) {
        return new SecureArena(Arena.ofConfined(), Thread.currentThread(), beforeFree);
    }

    /** Test hook: {@code beforeFree} sees each segment after it has been wiped and before its memory is freed. */
    static SecureArena ofShared(Consumer<MemorySegment> beforeFree) {
        return new SecureArena(Arena.ofShared(), null, beforeFree);
    }

    /**
     * Allocates a zero-filled native segment that is wiped when this arena closes.
     *
     * @throws IllegalStateException if this arena has been closed
     * @throws WrongThreadException  if this arena is confined and the current thread is not its owner
     */
    @Override
    public MemorySegment allocate(long byteSize, long byteAlignment) {
        checkOwner();
        synchronized (allocations) {
            if (closed) {
                throw new IllegalStateException("Arena is closed");
            }
            MemorySegment segment = delegate.allocate(byteSize, byteAlignment);
            allocations.add(segment);
            return segment;
        }
    }

    @Override
    public MemorySegment.Scope scope() {
        return delegate.scope();
    }

    /**
     * Wipes every segment this arena allocated, then frees the memory. The memory is freed even if wiping fails.
     *
     * @throws IllegalStateException if this arena has already been closed
     * @throws WrongThreadException  if this arena is confined and the current thread is not its owner
     */
    @Override
    public void close() {
        checkOwner();
        List<MemorySegment> toWipe;
        synchronized (allocations) {
            if (closed) {
                throw new IllegalStateException("Arena is already closed");
            }
            closed = true;
            toWipe = List.copyOf(allocations);
            allocations.clear();
        }

        try {
            for (MemorySegment segment : toWipe) {
                Wipe.wipe(segment);
            }
            if (beforeFree != null) {
                toWipe.forEach(beforeFree);
            }
        } finally {
            delegate.close();
        }
    }

    /** {@code true} once {@link #close()} has started. */
    public boolean isClosed() {
        synchronized (allocations) {
            return closed;
        }
    }

    private void checkOwner() {
        if (owner != null && owner != Thread.currentThread()) {
            throw new WrongThreadException("Confined SecureArena is owned by another thread");
        }
    }
}
