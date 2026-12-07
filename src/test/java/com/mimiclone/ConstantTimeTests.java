package com.mimiclone;

import com.mimiclone.fips203.FIPS203Exception;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static org.junit.jupiter.api.Assertions.*;

public class ConstantTimeTests {

    private static byte[] pattern(int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            out[i] = (byte) (i * 37 + 11);
        }
        return out;
    }

    @Test
    public void equalArraysGiveZeroMask() {
        byte[] a = pattern(1568);
        assertEquals(0, ConstantTime.notEqualMask(a, a.clone()));
        assertEquals(0, ConstantTime.notEqualMask(new byte[0], new byte[0]));
        assertTrue(ConstantTime.areEqual(a, a.clone()));
    }

    @Test
    public void everySingleBitDifferenceGivesAllOnesMask() {
        byte[] a = pattern(64);
        for (int i = 0; i < a.length; i++) {
            for (int bit = 0; bit < 8; bit++) {
                byte[] b = a.clone();
                b[i] ^= (byte) (1 << bit);
                assertEquals(-1, ConstantTime.notEqualMask(a, b), "byte " + i + " bit " + bit);
                assertFalse(ConstantTime.areEqual(a, b));
            }
        }
    }

    @Test
    public void signExtendedBytesDoNotProduceFalseMatchesOrBadMasks() {
        // 0x80 vs 0x00 and 0xFF vs 0x7F exercise the sign-extension path of byte ^ byte
        assertEquals(-1, ConstantTime.notEqualMask(new byte[] {(byte) 0x80}, new byte[] {0x00}));
        assertEquals(-1, ConstantTime.notEqualMask(new byte[] {(byte) 0xFF}, new byte[] {0x7F}));
        assertEquals(0, ConstantTime.notEqualMask(new byte[] {(byte) 0xFF}, new byte[] {(byte) 0xFF}));
    }

    @Test
    public void lengthMismatchIsRejected() {
        assertThrows(FIPS203Exception.class, () -> ConstantTime.notEqualMask(new byte[3], new byte[4]));
        assertThrows(FIPS203Exception.class, () -> ConstantTime.select(0, new byte[3], new byte[4], new byte[3]));
        assertThrows(FIPS203Exception.class, () -> ConstantTime.select(0, new byte[3], new byte[3], new byte[2]));
    }

    @Test
    public void selectPicksTheRightInput() {
        byte[] zero = pattern(32);
        byte[] set = new byte[32];
        for (int i = 0; i < 32; i++) {
            set[i] = (byte) ~zero[i];
        }

        byte[] out = new byte[32];
        ConstantTime.select(0, zero, set, out);
        assertArrayEquals(zero, out);

        ConstantTime.select(-1, zero, set, out);
        assertArrayEquals(set, out);
    }

    @Test
    public void selectAllowsOutputToAliasAnInput() {
        byte[] zero = pattern(32);
        byte[] set = pattern(32);
        set[5] ^= 0x5A;

        byte[] aliased = zero.clone();
        ConstantTime.select(-1, aliased, set, aliased);
        assertArrayEquals(set, aliased);

        aliased = zero.clone();
        ConstantTime.select(0, aliased, set, aliased);
        assertArrayEquals(zero, aliased);
    }
    // --- MemorySegment overloads: same behavior as the byte[] forms ---

    @Test
    public void segmentComparisonMatchesArrayComparison() {
        try (Arena arena = Arena.ofConfined()) {
            byte[] a = pattern(1568);
            MemorySegment sa = arena.allocateFrom(JAVA_BYTE, a);
            assertEquals(0, ConstantTime.notEqualMask(sa, arena.allocateFrom(JAVA_BYTE, a)));
            assertTrue(ConstantTime.areEqual(sa, arena.allocateFrom(JAVA_BYTE, a)));
            assertEquals(0, ConstantTime.notEqualMask(arena.allocate(0), arena.allocate(0)));

            for (int i = 0; i < 64; i++) {
                for (int bit = 0; bit < 8; bit++) {
                    byte[] b = a.clone();
                    b[i] ^= (byte) (1 << bit);
                    MemorySegment sb = arena.allocateFrom(JAVA_BYTE, b);
                    assertEquals(-1, ConstantTime.notEqualMask(sa, sb), "byte " + i + " bit " + bit);
                    assertFalse(ConstantTime.areEqual(sa, sb));
                }
            }
        }
    }

    @Test
    public void segmentSelectChoosesByMask() {
        try (Arena arena = Arena.ofConfined()) {
            byte[] zero = pattern(32);
            byte[] set = pattern(32);
            for (int i = 0; i < set.length; i++) {
                set[i] ^= (byte) 0xA5;
            }
            MemorySegment sZero = arena.allocateFrom(JAVA_BYTE, zero);
            MemorySegment sSet = arena.allocateFrom(JAVA_BYTE, set);
            MemorySegment out = arena.allocate(32);

            ConstantTime.select(0, sZero, sSet, out);
            assertArrayEquals(zero, out.toArray(JAVA_BYTE));
            ConstantTime.select(-1, sZero, sSet, out);
            assertArrayEquals(set, out.toArray(JAVA_BYTE));

            // out aliasing an input
            ConstantTime.select(-1, sZero, sSet, sZero);
            assertArrayEquals(set, sZero.toArray(JAVA_BYTE));
        }
    }

    @Test
    public void segmentLengthMismatchIsRejected() {
        try (Arena arena = Arena.ofConfined()) {
            assertThrows(FIPS203Exception.class, () -> ConstantTime.notEqualMask(arena.allocate(4), arena.allocate(5)));
            assertThrows(FIPS203Exception.class,
                    () -> ConstantTime.select(0, arena.allocate(4), arena.allocate(4), arena.allocate(5)));
        }
    }
}
