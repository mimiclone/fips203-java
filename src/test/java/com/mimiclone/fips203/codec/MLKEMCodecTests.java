package com.mimiclone.fips203.codec;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.ReferenceMLKEM;
import com.mimiclone.fips203.SegmentTestSupport;
import com.mimiclone.fips203.codec.mlkem.MLKEMCodec;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Random;

import static com.mimiclone.fips203.SegmentTestSupport.ints;
import static com.mimiclone.fips203.SegmentTestSupport.poly;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Compares the constant-time codec with {@link ReferenceMLKEM}. Compress and Decompress are checked
 * exhaustively over their whole input domain, for every d that is valid for the operation.
 */
public class MLKEMCodecTests {

    private static final int Q = ReferenceMLKEM.Q;
    private final Codec codec = MLKEMCodec.create(ParameterSet.ML_KEM_768.getQ());





    @Test
    public void byteDecode12ReducesEveryOutOfRangeValue() {
        // Every 12-bit value v in [0, 4096), in all 256 positions over successive calls
        for (int base = 0; base < 4096; base += 256) {
            int[] values = new int[256];
            for (int i = 0; i < 256; i++) {
                values[i] = base + i;
            }
            byte[] packed = ReferenceMLKEM.bitsToBytes(toBits(values));
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment decoded = arena.allocate(1024);
                codec.byteDecode(12, SegmentTestSupport.bytes(arena, packed), decoded);
                for (int i = 0; i < 256; i++) {
                    assertEquals((base + i) % Q, ints(decoded)[i], "ByteDecode_12 of " + (base + i));
                }
            }
        }
    }

    private static int[] toBits(int[] values12) {
        int[] bits = new int[256 * 12];
        for (int i = 0; i < 256; i++) {
            for (int j = 0; j < 12; j++) {
                bits[i * 12 + j] = (values12[i] >> j) & 1;
            }
        }
        return bits;
    }


    @Test
    public void compressAndDecompressMatchReferenceForEveryInput() {
        try (Arena arena = Arena.ofConfined()) {
            for (int d = 1; d <= 11; d++) {
                for (int base = 0; base < Q; base += 256) {
                    int[] x = new int[256];
                    for (int i = 0; i < 256; i++) {
                        x[i] = Math.min(base + i, Q - 1);
                    }
                    MemorySegment p = poly(arena, x);
                    codec.compress(d, p);
                    for (int i = 0; i < 256; i++) {
                        assertEquals(ReferenceMLKEM.compress(d, x[i]), ints(p)[i], "Compress_%d(%d)".formatted(d, x[i]));
                    }
                }
            }
            for (int d = 1; d <= 12; d++) {
                for (int base = 0; base < (1 << d); base += 256) {
                    int[] y = new int[256];
                    for (int i = 0; i < 256; i++) {
                        y[i] = Math.min(base + i, (1 << d) - 1);
                    }
                    MemorySegment p = poly(arena, y);
                    codec.decompress(d, p);
                    for (int i = 0; i < 256; i++) {
                        assertEquals(ReferenceMLKEM.decompress(d, y[i]), ints(p)[i], "Decompress_%d(%d)".formatted(d, y[i]));
                    }
                }
            }
        }
    }

    @Test
    public void byteEncodeAndDecodeMatchReference() {
        Random random = new Random(2030);
        try (Arena arena = Arena.ofConfined()) {
            for (int d = 1; d <= 12; d++) {
                int bound = (d < 12) ? (1 << d) : Q;
                for (int trial = 0; trial < 200; trial++) {
                    int[] f = new int[256];
                    for (int i = 0; i < 256; i++) {
                        f[i] = random.nextInt(bound);
                    }
                    f[0] = 0;
                    f[255] = bound - 1;

                    MemorySegment encoded = arena.allocate(32L * d);
                    codec.byteEncode(d, poly(arena, f), encoded);
                    assertArrayEquals(ReferenceMLKEM.byteEncode(d, f), SegmentTestSupport.bytes(encoded), "ByteEncode_" + d);

                    MemorySegment decoded = arena.allocate(1024);
                    codec.byteDecode(d, encoded, decoded);
                    assertArrayEquals(f, ints(decoded), "round trip d=" + d);
                }
                // Arbitrary bytes, including 12-bit values in [q, 4096) that ByteDecode_12 must reduce
                for (int trial = 0; trial < 200; trial++) {
                    byte[] b = new byte[32 * d];
                    random.nextBytes(b);
                    MemorySegment decoded = arena.allocate(1024);
                    codec.byteDecode(d, SegmentTestSupport.bytes(arena, b), decoded);
                    assertArrayEquals(ReferenceMLKEM.byteDecode(d, b), ints(decoded), "ByteDecode_" + d);
                }
            }
        }
    }

    @Test
    public void invalidArgumentsAreRejected() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment p = arena.allocate(1024);
            assertThrows(CodecException.class, () -> codec.byteDecode(12, arena.allocate(383), p));
            assertThrows(CodecException.class, () -> codec.byteDecode(12, arena.allocate(384), arena.allocate(1020)));
            assertThrows(CodecException.class, () -> codec.byteEncode(12, p, arena.allocate(385)));
            assertThrows(CodecException.class, () -> codec.byteEncode(13, p, arena.allocate(416)));
            assertThrows(CodecException.class, () -> codec.compress(12, p));
            assertThrows(CodecException.class, () -> codec.decompress(4, (MemorySegment) null));
        }
    }
}
