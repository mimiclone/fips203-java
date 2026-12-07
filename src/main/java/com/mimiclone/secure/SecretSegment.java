package com.mimiclone.secure;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * A fixed-length secret value held in native memory that this object owns, for example a decapsulation key or a
 * shared secret.
 * <p>
 * The bytes live in a segment from a private shared {@link SecureArena}. {@link #destroy()} wipes and frees them,
 * from any thread, and is safe to call more than once. If the object becomes unreachable without being destroyed, a
 * {@link Cleaner} wipes and frees the memory when the garbage collector notices, as a safety net. That can happen
 * much later, so callers should still destroy secrets explicitly.
 * <p>
 * After destruction, every method that reads the value throws {@link IllegalStateException}, and so does any read
 * through a view previously returned by {@link #readOnlyView()}.
 * <p>
 * {@link #copyTo} and {@link #toByteArray} never return a partly wiped value, even if another thread destroys the
 * secret while they run: {@link #destroy()} marks the secret destroyed before it starts wiping, and both methods check
 * that mark again after copying, throwing instead of returning if it has been set. A view from {@link #readOnlyView()}
 * has no such check, so a reader racing {@code destroy()} through a view can see zeros.
 */
public final class SecretSegment {

    private static final Cleaner CLEANER = Cleaner.create();

    private final MemorySegment segment;
    private final Cleaner.Cleanable cleanable;  // null for a secret in the caller's arena
    private final AtomicBoolean destroyed = new AtomicBoolean();

    /** Test hook: runs after a copy and before the destroyed check that follows it. */
    private volatile Runnable afterCopy;

    /** A secret in its own arena, which it owns and closes. */
    private SecretSegment(SecureArena arena, long byteSize) {
        this.segment = arena.allocate(byteSize);
        // The cleaning action must not refer to this object, or it would never become unreachable.
        this.cleanable = CLEANER.register(this, new Release(arena));
    }

    /** A secret in the caller's arena, which frees it. */
    private SecretSegment(MemorySegment segment) {
        this.segment = segment;
        this.cleanable = null;
    }

    /** Copies {@code source} into a new secret. The caller still owns, and should wipe, {@code source}. */
    public static SecretSegment copyOf(MemorySegment source) {
        return copyOf(SecureArena.ofShared(), source);
    }

    /**
     * Copies {@code source} into a new secret. The caller still owns {@code source}; wipe it if it held a secret.
     * This is for the {@code byte[]} API only, since the array's contents may already have been copied by the
     * garbage collector.
     */
    public static SecretSegment copyOf(byte[] source) {
        Objects.requireNonNull(source, "source");
        return copyOf(MemorySegment.ofArray(source));
    }

    /**
     * Copies {@code source} into a new secret allocated from the caller's {@code arena}. The secret does not own that
     * memory: {@link #destroy()} wipes it, and closing the arena frees it (a {@link SecureArena} wipes it again as it
     * does so). Once the arena is closed the secret counts as destroyed. If the arena is confined, the secret can only
     * be used, or destroyed, from the arena's thread.
     *
     * @throws IllegalStateException if {@code arena} is closed
     */
    public static SecretSegment copyOf(MemorySegment source, Arena arena) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(arena, "arena");
        MemorySegment segment = arena.allocate(source.byteSize());
        MemorySegment.copy(source, 0, segment, 0, source.byteSize());
        return new SecretSegment(segment);
    }

    /** Test hook: the secret is allocated from {@code arena}, which it then owns. */
    static SecretSegment copyOf(SecureArena arena, MemorySegment source) {
        Objects.requireNonNull(source, "source");
        SecretSegment secret = new SecretSegment(arena, source.byteSize());
        MemorySegment.copy(source, 0, secret.segment, 0, source.byteSize());
        return secret;
    }

    /** The length of the secret in bytes. Available after destruction too, since lengths are public. */
    public long byteSize() {
        return segment.byteSize();
    }

    /**
     * A read-only view of the secret, valid until {@link #destroy()}. Reading it after that throws
     * {@link IllegalStateException}.
     */
    public MemorySegment readOnlyView() {
        checkNotDestroyed();
        return segment.asReadOnly();
    }

    /**
     * Copies the secret into {@code destination}, which must be exactly {@link #byteSize()} bytes long.
     *
     * @throws IllegalArgumentException if the length of {@code destination} is wrong
     */
    public void copyTo(MemorySegment destination) {
        Objects.requireNonNull(destination, "destination");
        if (destination.byteSize() != segment.byteSize()) {
            throw new IllegalArgumentException("Destination must be %d bytes, was %d"
                    .formatted(segment.byteSize(), destination.byteSize()));
        }
        checkNotDestroyed();
        MemorySegment.copy(segment, 0, destination, 0, segment.byteSize());
        runAfterCopy();
        // destroy() sets the mark before wiping, so if it is still clear, the copy finished before any wiping began
        checkNotDestroyed();
    }

    /**
     * A copy of the secret in a new heap array, for the {@code byte[]} API. The array is outside this library's
     * control: the garbage collector may copy it, so prefer {@link #copyTo(MemorySegment)}.
     */
    public byte[] toByteArray() {
        checkNotDestroyed();
        byte[] copy = segment.toArray(JAVA_BYTE);
        runAfterCopy();
        if (isDestroyed()) {
            // Destroyed during the copy: the array may be partly wiped, so discard it
            Wipe.wipe(copy);
            throw new IllegalStateException("Secret has been destroyed");
        }
        return copy;
    }

    /** Wipes and frees the secret. Safe to call more than once, and from any thread. */
    public void destroy() {
        if (destroyed.compareAndSet(false, true)) {
            if (cleanable != null) {
                cleanable.clean();
            } else if (segment.scope().isAlive()) {
                Wipe.wipe(segment);   // the caller's arena frees it later
            }
        }
    }

    /**
     * {@code true} once {@link #destroy()} has been called, or, for a secret in the caller's arena, once that arena has
     * been closed.
     */
    public boolean isDestroyed() {
        return destroyed.get() || !segment.scope().isAlive();
    }

    /** Test hook: {@code hook} runs inside {@link #copyTo} and {@link #toByteArray}, between the copy and the check. */
    void afterCopy(Runnable hook) {
        this.afterCopy = hook;
    }

    private void runAfterCopy() {
        Runnable hook = afterCopy;
        if (hook != null) {
            hook.run();
        }
    }

    private void checkNotDestroyed() {
        if (isDestroyed()) {
            throw new IllegalStateException("Secret has been destroyed");
        }
    }

    /** Wipes and frees the arena. Run at most once, by {@link #destroy()} or by the {@link Cleaner}. */
    private record Release(SecureArena arena) implements Runnable {
        @Override
        public void run() {
            arena.close();
        }
    }
}
