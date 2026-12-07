package com.mimiclone.secure;

import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static org.junit.jupiter.api.Assertions.*;

public class WorkspaceTests {

    @Test
    public void slicesAreZeroedDisjointAndWipedOnClose() {
        List<MemorySegment> freed = new ArrayList<>();
        List<Boolean> zeroAtFree = new ArrayList<>();
        SecureArena arena = SecureArena.ofConfined(segment -> {
            freed.add(segment);
            boolean zero = true;
            for (long i = 0; i < segment.byteSize(); i++) {
                zero &= segment.get(JAVA_BYTE, i) == 0;
            }
            zeroAtFree.add(zero);
        });

        MemorySegment a;
        MemorySegment b;
        try (Workspace workspace = Workspace.open(arena, 4096)) {
            a = workspace.allocate(100);
            b = workspace.allocate(JAVA_INT, 256);
            for (long i = 0; i < a.byteSize(); i++) {
                assertEquals(0, a.get(JAVA_BYTE, i), "slices start zeroed");
            }
            a.fill((byte) 0x5A);
            b.fill((byte) 0xA5);
            assertEquals((byte) 0x5A, a.get(JAVA_BYTE, 99), "writing b must not touch a");
            assertEquals(0, b.address() % JAVA_INT.byteAlignment(), "alignment is honoured");
        }

        assertEquals(1, freed.size(), "one block for the whole workspace");
        assertEquals(List.of(true), zeroAtFree, "the block is wiped before it is freed");
        assertFalse(a.scope().isAlive());
        assertFalse(b.scope().isAlive());
    }

    @Test
    public void exceedingTheCapacityFails() {
        try (Workspace workspace = Workspace.open(64)) {
            workspace.allocate(64);
            assertThrows(IndexOutOfBoundsException.class, () -> workspace.allocate(1));
        }
    }

    @Test
    public void slicesCannotBeUsedAfterClose() {
        MemorySegment slice;
        try (Workspace workspace = Workspace.open(32)) {
            slice = workspace.allocate(32);
        }
        assertThrows(IllegalStateException.class, () -> slice.get(JAVA_BYTE, 0));
        assertEquals(32, slice.byteSize());
    }
}
