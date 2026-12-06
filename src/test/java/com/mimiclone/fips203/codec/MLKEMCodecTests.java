package com.mimiclone.fips203.codec;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.ReferenceMLKEM;
import com.mimiclone.fips203.codec.mlkem.MLKEMCodec;
import org.junit.jupiter.api.Test;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Compares the constant-time codec with {@link ReferenceMLKEM}. Compress and Decompress are checked
 * exhaustively over their whole input domain, for every d that is valid for the operation.
 */
public class MLKEMCodecTests {

    private static final int Q = ReferenceMLKEM.Q;
    private final Codec codec = MLKEMCodec.create(ParameterSet.ML_KEM_768.getQ());

    @Test
    public void compressMatchesReferenceForEveryInput() {
        int[] all = new int[Q];
        for (int x = 0; x < Q; x++) {
            all[x] = x;
        }
        for (int d = 1; d <= 11; d++) {
            int[] actual = codec.compress(d, all);
            for (int x = 0; x < Q; x++) {
                assertEquals(ReferenceMLKEM.compress(d, x), actual[x], "Compress_%d(%d)".formatted(d, x));
            }
        }
    }

    @Test
    public void decompressMatchesReferenceForEveryInput() {
        for (int d = 1; d <= 12; d++) {
            int[] all = new int[1 << d];
            for (int y = 0; y < all.length; y++) {
                all[y] = y;
            }
            int[] actual = codec.decompress(d, all);
            for (int y = 0; y < all.length; y++) {
                assertEquals(ReferenceMLKEM.decompress(d, y), actual[y], "Decompress_%d(%d)".formatted(d, y));
            }
        }
    }

    @Test
    public void byteEncodeAndDecodeMatchReference() {
        Random random = new Random(203);
        for (int d = 1; d <= 12; d++) {
            int bound = (d < 12) ? (1 << d) : Q;
            for (int trial = 0; trial < 200; trial++) {
                int[] f = new int[256];
                for (int i = 0; i < 256; i++) {
                    f[i] = random.nextInt(bound);
                }
                // Make sure the extremes are always present
                f[0] = 0;
                f[255] = bound - 1;

                byte[] expectedBytes = ReferenceMLKEM.byteEncode(d, f);
                byte[] actualBytes = codec.byteEncode(d, f);
                assertArrayEquals(expectedBytes, actualBytes, "ByteEncode_" + d);

                assertArrayEquals(ReferenceMLKEM.byteDecode(d, actualBytes), codec.byteDecode(d, actualBytes), "ByteDecode_" + d);
                assertArrayEquals(f, codec.byteDecode(d, actualBytes), "round trip d=" + d);
            }
        }
    }

    @Test
    public void byteDecodeOfArbitraryBytesMatchesReference() {
        // Arbitrary byte strings include 12-bit values in [q, 4096), which ByteDecode_12 must reduce mod q
        Random random = new Random(7);
        for (int d = 1; d <= 12; d++) {
            for (int trial = 0; trial < 200; trial++) {
                byte[] b = new byte[32 * d];
                random.nextBytes(b);
                assertArrayEquals(ReferenceMLKEM.byteDecode(d, b), codec.byteDecode(d, b), "ByteDecode_" + d);
            }
        }
    }

    @Test
    public void byteDecode12ReducesEveryOutOfRangeValue() {
        // Every 12-bit value v in [0, 4096), in all 256 positions over successive calls
        for (int base = 0; base < 4096; base += 256) {
            int[] values = new int[256];
            for (int i = 0; i < 256; i++) {
                values[i] = base + i;
            }
            byte[] packed = ReferenceMLKEM.bitsToBytes(toBits(values));
            int[] decoded = codec.byteDecode(12, packed);
            for (int i = 0; i < 256; i++) {
                assertEquals((base + i) % Q, decoded[i], "ByteDecode_12 of " + (base + i));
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
    public void invalidArgumentsAreRejected() {
        assertThrows(CodecException.class, () -> codec.byteDecode(12, new byte[383]));
        assertThrows(CodecException.class, () -> codec.byteDecode(0, new byte[0]));
        assertThrows(CodecException.class, () -> codec.byteEncode(13, new int[256]));
        assertThrows(CodecException.class, () -> codec.byteEncode(12, new int[255]));
        assertThrows(CodecException.class, () -> codec.compress(12, new int[256]));
        assertThrows(CodecException.class, () -> codec.decompress(13, new int[256]));
    }
}
