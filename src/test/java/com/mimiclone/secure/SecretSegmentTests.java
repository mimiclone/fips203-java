package com.mimiclone.secure;

import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static org.junit.jupiter.api.Assertions.*;

public class SecretSegmentTests {

    private static final byte[] VALUE = {
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, (byte) 0x87,
            (byte) 0x98, (byte) 0xA9, (byte) 0xBA, (byte) 0xCB, (byte) 0xDC, (byte) 0xED, (byte) 0xFE, 0x0F
    };

    @Test
    public void copiesAreIndependentOfTheSource() {
        byte[] source = VALUE.clone();
        SecretSegment secret = SecretSegment.copyOf(source);
        source[0] = 0;
        assertArrayEquals(VALUE, secret.toByteArray());
        assertEquals(VALUE.length, secret.byteSize());
        secret.destroy();
    }

    @Test
    public void copyToAndReadOnlyView() {
        try (Arena arena = Arena.ofConfined()) {
            SecretSegment secret = SecretSegment.copyOf(arena.allocateFrom(JAVA_BYTE, VALUE));

            MemorySegment destination = arena.allocate(VALUE.length);
            secret.copyTo(destination);
            assertArrayEquals(VALUE, destination.toArray(JAVA_BYTE));
            assertThrows(IllegalArgumentException.class, () -> secret.copyTo(arena.allocate(VALUE.length + 1)));

            MemorySegment view = secret.readOnlyView();
            assertTrue(view.isReadOnly());
            assertArrayEquals(VALUE, view.toArray(JAVA_BYTE));
            assertThrows(IllegalArgumentException.class, () -> view.set(JAVA_BYTE, 0, (byte) 0)); // FFM: "Attempt to write a read-only segment"

            secret.destroy();
        }
    }

    @Test
    public void destroyWipesAndBlocksAllAccess() {
        List<Boolean> wipedBeforeFree = new ArrayList<>();
        SecretSegment secret = SecretSegment.copyOf(
                SecureArena.ofShared(segment -> wipedBeforeFree.add(isZero(segment))),
                MemorySegment.ofArray(VALUE.clone()));
        MemorySegment view = secret.readOnlyView();

        secret.destroy();

        assertEquals(List.of(true), wipedBeforeFree);
        assertTrue(secret.isDestroyed());
        assertEquals(VALUE.length, secret.byteSize(), "length stays available");
        assertThrows(IllegalStateException.class, secret::toByteArray);
        assertThrows(IllegalStateException.class, secret::readOnlyView);
        assertThrows(IllegalStateException.class, () -> secret.copyTo(MemorySegment.ofArray(new byte[VALUE.length])));
        assertThrows(IllegalStateException.class, () -> view.get(JAVA_BYTE, 0), "old views are invalidated");

        secret.destroy(); // idempotent
        assertEquals(1, wipedBeforeFree.size(), "memory is released exactly once");
    }

    @Test
    public void concurrentDestroyReleasesExactlyOnce() throws Exception {
        List<Boolean> releases = new java.util.concurrent.CopyOnWriteArrayList<>();
        SecretSegment secret = SecretSegment.copyOf(
                SecureArena.ofShared(segment -> releases.add(isZero(segment))),
                MemorySegment.ofArray(VALUE.clone()));

        int threads = 16;
        CountDownLatch start = new CountDownLatch(1);
        List<Thread> workers = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            Thread worker = new Thread(() -> {
                try {
                    start.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                secret.destroy();
            });
            worker.start();
            workers.add(worker);
        }
        start.countDown();
        for (Thread worker : workers) {
            worker.join(TimeUnit.SECONDS.toMillis(30));
        }

        assertEquals(List.of(true), releases);
    }

    @Test
    public void secretInTheCallersArena() {
        List<Boolean> wipedAtClose = new ArrayList<>();
        SecureArena arena = SecureArena.ofConfined(segment -> wipedAtClose.add(isZero(segment)));
        SecretSegment secret = SecretSegment.copyOf(MemorySegment.ofArray(VALUE.clone()), arena);
        assertArrayEquals(VALUE, secret.toByteArray());
        MemorySegment view = secret.readOnlyView();

        secret.destroy();
        assertTrue(secret.isDestroyed());
        assertTrue(isZero(view), "destroy() wipes the caller's memory in place");
        assertThrows(IllegalStateException.class, secret::toByteArray);

        arena.close();
        assertEquals(List.of(true), wipedAtClose, "the arena frees (and wipes again) the memory");
        secret.destroy(); // harmless after the arena has gone
    }

    @Test
    public void closingTheCallersArenaCountsAsDestruction() {
        SecureArena arena = SecureArena.ofConfined();
        SecretSegment secret = SecretSegment.copyOf(MemorySegment.ofArray(VALUE.clone()), arena);
        assertFalse(secret.isDestroyed());
        arena.close();
        assertTrue(secret.isDestroyed());
        assertThrows(IllegalStateException.class, secret::toByteArray);
        assertThrows(IllegalStateException.class, () -> secret.copyTo(MemorySegment.ofArray(new byte[VALUE.length])));
    }

    /**
     * A destroy that starts while a copy is in progress must make the copy fail rather than return data that may be
     * partly wiped. The hook destroys the secret between the copy and the check that follows it.
     */
    @Test
    public void destroyDuringACopyMakesTheCopyFail() {
        SecretSegment forCopyTo = SecretSegment.copyOf(VALUE.clone());
        forCopyTo.afterCopy(forCopyTo::destroy);
        MemorySegment destination = MemorySegment.ofArray(new byte[VALUE.length]);
        assertThrows(IllegalStateException.class, () -> forCopyTo.copyTo(destination));

        SecretSegment forArray = SecretSegment.copyOf(VALUE.clone());
        forArray.afterCopy(forArray::destroy);
        assertThrows(IllegalStateException.class, forArray::toByteArray);
    }

    /**
     * The safety net: an unreachable, undestroyed secret is wiped and freed by the {@link java.lang.ref.Cleaner}.
     * Garbage collection is not deterministic, so this asks for it repeatedly, for up to 30 seconds.
     */
    @Test
    public void unreachableSecretIsReleasedByTheCleaner() throws Exception {
        AtomicBoolean wiped = new AtomicBoolean();
        CountDownLatch released = new CountDownLatch(1);
        createAndDrop(segment -> {
            wiped.set(isZero(segment));
            released.countDown();
        });

        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (released.getCount() > 0 && System.nanoTime() < deadline) {
            System.gc();
            released.await(100, TimeUnit.MILLISECONDS);
        }
        assertEquals(0, released.getCount(), "Cleaner did not release the secret");
        assertTrue(wiped.get(), "memory should be wiped before it is freed");
    }

    private static void createAndDrop(java.util.function.Consumer<MemorySegment> beforeFree) {
        SecretSegment secret = SecretSegment.copyOf(SecureArena.ofShared(beforeFree), MemorySegment.ofArray(VALUE.clone()));
        assertFalse(secret.isDestroyed());
        // secret goes out of scope here without being destroyed
    }

    private static boolean isZero(MemorySegment segment) {
        boolean zero = true;
        for (long i = 0; i < segment.byteSize(); i++) {
            zero &= segment.get(JAVA_BYTE, i) == 0;
        }
        return zero;
    }
}
