package com.mimiclone.secure;

import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.*;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests that {@link SecureArena} wipes every segment before freeing it. The package-private {@code beforeFree} hook
 * runs after the wipe and before {@code free()}, so the tests can read the memory at exactly that point, without
 * touching freed memory.
 */
public class SecureArenaTests {

    /** Records each segment the hook sees, and whether it was entirely zero at that moment. */
    private static final class FreeRecorder {
        final List<MemorySegment> seen = Collections.synchronizedList(new ArrayList<>());
        final List<Boolean> allZero = Collections.synchronizedList(new ArrayList<>());

        void record(MemorySegment segment) {
            seen.add(segment);
            boolean zero = true;
            for (long i = 0; i < segment.byteSize(); i++) {
                zero &= segment.get(JAVA_BYTE, i) == 0;
            }
            allZero.add(zero);
        }
    }

    private static void fillPattern(MemorySegment segment) {
        for (long i = 0; i < segment.byteSize(); i++) {
            segment.set(JAVA_BYTE, i, (byte) (i * 31 + 7 | 1));
        }
    }

    @Test
    public void confinedArenaWipesEverySegmentBeforeFreeing() {
        FreeRecorder recorder = new FreeRecorder();
        MemorySegment a;
        MemorySegment b;
        MemorySegment c;
        try (SecureArena arena = SecureArena.ofConfined(recorder::record)) {
            a = arena.allocate(32);
            b = arena.allocate(JAVA_INT, 256);
            c = arena.allocateFrom(JAVA_BYTE, (byte) 1, (byte) 2, (byte) 3);  // default Arena method, still tracked
            fillPattern(a);
            fillPattern(b);
        }
        assertEquals(List.of(a, b, c), recorder.seen);
        assertEquals(List.of(true, true, true), recorder.allZero);
        assertFalse(a.scope().isAlive(), "memory should be freed after close");
    }

    @Test
    public void segmentsCannotBeUsedAfterClose() {
        SecureArena arena = SecureArena.ofConfined();
        MemorySegment segment = arena.allocate(16);
        arena.close();
        assertTrue(arena.isClosed());
        assertThrows(IllegalStateException.class, () -> segment.get(JAVA_BYTE, 0));
        assertThrows(IllegalStateException.class, () -> arena.allocate(8));
        assertThrows(IllegalStateException.class, arena::close);
    }

    @Test
    public void confinedArenaRejectsOtherThreadsAndStaysUsable() throws Exception {
        FreeRecorder recorder = new FreeRecorder();
        SecureArena arena = SecureArena.ofConfined(recorder::record);
        MemorySegment segment = arena.allocate(64);
        fillPattern(segment);

        ExecutorService other = Executors.newSingleThreadExecutor();
        try {
            Future<Throwable> closeAttempt = other.submit(() -> catching(arena::close));
            Future<Throwable> allocAttempt = other.submit(() -> catching(() -> arena.allocate(8)));
            assertInstanceOf(WrongThreadException.class, closeAttempt.get());
            assertInstanceOf(WrongThreadException.class, allocAttempt.get());
        } finally {
            other.shutdownNow();
        }

        // The failed attempts must not have closed or wiped anything
        assertFalse(arena.isClosed());
        assertEquals((byte) 7, segment.get(JAVA_BYTE, 0));

        arena.close();
        assertEquals(List.of(true), recorder.allZero);
    }

    @Test
    public void sharedArenaCanBeClosedFromAnotherThread() throws Exception {
        FreeRecorder recorder = new FreeRecorder();
        MemorySegment segment;
        Thread closer;
        try (SecureArena arena = SecureArena.ofShared(recorder::record)) {
            segment = arena.allocate(128);
            fillPattern(segment);

            closer = new Thread(arena::close);
        }
        closer.start();
        closer.join();

        assertEquals(List.of(true), recorder.allZero);
        assertThrows(IllegalStateException.class, () -> segment.get(JAVA_BYTE, 0));
    }

    @Test
    public void sharedArenaTracksConcurrentAllocations() throws Exception {
        FreeRecorder recorder = new FreeRecorder();
        SecureArena arena = SecureArena.ofShared(recorder::record);
        int threads = 8;
        int perThread = 200;
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                futures.add(pool.submit(() -> {
                    start.await();
                    for (int i = 0; i < perThread; i++) {
                        fillPattern(arena.allocate(48));
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> future : futures) {
                future.get(30, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }

        arena.close();
        assertEquals(threads * perThread, recorder.seen.size());
        assertTrue(recorder.allZero.stream().allMatch(Boolean::booleanValue));
    }

    @Test
    public void memoryIsFreedEvenIfTheHookFails() {
        SecureArena arena = SecureArena.ofConfined(segment -> {
            throw new IllegalStateException("hook failure");
        });
        MemorySegment segment = arena.allocate(8);
        assertThrows(IllegalStateException.class, arena::close);
        assertFalse(segment.scope().isAlive(), "memory should be freed even when the close fails part-way");
    }

    @Test
    public void wipeRejectsReadOnlySegments() {
        try (SecureArena arena = SecureArena.ofConfined()) {
            MemorySegment segment = arena.allocate(8);
            assertThrows(IllegalArgumentException.class, () -> Wipe.wipe(segment.asReadOnly()));
        }
    }

    @Test
    public void wipeZeroesArrays() {
        byte[] array = {1, 2, 3, 4};
        Wipe.wipe(array);
        assertEquals(0, array[0] | array[1] | array[2] | array[3]);
        Wipe.wipe((byte[]) null); // no-op
    }

    private static Throwable catching(Runnable action) {
        try {
            action.run();
            return null;
        } catch (Throwable t) {
            return t;
        }
    }
}
