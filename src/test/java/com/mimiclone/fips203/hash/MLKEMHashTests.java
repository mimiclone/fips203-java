package com.mimiclone.fips203.hash;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.hash.mlkem.MLKEMHash;
import com.mimiclone.fips203.sponge.Sponge;
import com.mimiclone.fips203.sponge.keccak.KeccakFunction;
import com.mimiclone.fips203.sponge.keccak.KeccakSponge;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Random;

import static com.mimiclone.fips203.SegmentTestSupport.bytes;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests G, H, J and PRF. G and H are checked against the JDK's SHA3 (an independent implementation); J and PRF
 * against SHAKE256 computed directly with the sponge, which has its own NIST vector tests.
 */
public class MLKEMHashTests {

    private final Hash hash = MLKEMHash.create(ParameterSet.ML_KEM_512);

    @Test
    public void gAndHMatchTheJdkSha3() throws Exception {
        MessageDigest sha3_512 = MessageDigest.getInstance("SHA3-512");
        MessageDigest sha3_256 = MessageDigest.getInstance("SHA3-256");
        Random random = new Random(3);
        try (Arena arena = Arena.ofConfined()) {
            for (int length = 0; length < 400; length += 7) {
                byte[] a = new byte[length];
                byte[] b = new byte[32];
                random.nextBytes(a);
                random.nextBytes(b);
                byte[] ab = Arrays.copyOf(a, a.length + b.length);
                System.arraycopy(b, 0, ab, a.length, b.length);

                MemorySegment g = arena.allocate(64);
                hash.gHash(g, bytes(arena, a), bytes(arena, b));
                assertArrayEquals(sha3_512.digest(ab), bytes(g), "G of two inputs, length " + length);

                MemorySegment h = arena.allocate(32);
                hash.hHash(bytes(arena, a), h);
                assertArrayEquals(sha3_256.digest(a), bytes(h), "H, length " + length);
            }
        }
    }

    @Test
    public void jAndPrfMatchShake256() {
        Random random = new Random(4);
        try (Arena arena = Arena.ofConfined()) {
            for (int trial = 0; trial < 50; trial++) {
                byte[] z = new byte[32];
                byte[] c = new byte[768];
                random.nextBytes(z);
                random.nextBytes(c);
                byte[] zc = Arrays.copyOf(z, z.length + c.length);
                System.arraycopy(c, 0, zc, z.length, c.length);

                MemorySegment j = arena.allocate(32);
                hash.jHash(j, bytes(arena, z), bytes(arena, c));
                assertArrayEquals(shake256(32, zc), bytes(j));

                MemorySegment prf1 = arena.allocate(64L * ParameterSet.ML_KEM_512.getEta1());
                hash.prfEta1(bytes(arena, z), (byte) trial, prf1);
                assertArrayEquals(shake256(64 * ParameterSet.ML_KEM_512.getEta1(), z, new byte[] {(byte) trial}), bytes(prf1));

                MemorySegment prf2 = arena.allocate(64L * ParameterSet.ML_KEM_512.getEta2());
                hash.prfEta2(bytes(arena, z), (byte) trial, prf2);
                assertArrayEquals(shake256(64 * ParameterSet.ML_KEM_512.getEta2(), z, new byte[] {(byte) trial}), bytes(prf2));
            }
        }
    }

    @Test
    public void wrongOutputLengthsAndNullsAreRejected() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment in = arena.allocate(32);
            assertThrows(HashException.class, () -> hash.gHash(arena.allocate(32), in));
            assertThrows(HashException.class, () -> hash.hHash(in, arena.allocate(64)));
            assertThrows(HashException.class, () -> hash.jHash(arena.allocate(31), in));
            assertThrows(HashException.class, () -> hash.prfEta1(in, (byte) 0, arena.allocate(128)));
            assertThrows(HashException.class, () -> hash.gHash(arena.allocate(64), in, null));
            assertThrows(HashException.class, () -> hash.hHash(null, arena.allocate(32)));
        }
    }

    private static byte[] shake256(int outputLength, byte[]... inputs) {
        try (Sponge sponge = KeccakSponge.create(KeccakFunction.SHAKE256)) {
            for (byte[] input : inputs) {
                sponge.absorb(input);
            }
            byte[] output = new byte[outputLength];
            sponge.squeeze(output);
            return output;
        }
    }
}
