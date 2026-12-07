package com.mimiclone.fips203.sponge.keccak;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mimiclone.fips203.sponge.Sponge;
import com.mimiclone.fips203.sponge.SpongeException;
import com.mimiclone.secure.SecureArena;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.security.MessageDigest;
import java.util.*;
import java.util.function.BiFunction;
import java.util.function.Function;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests {@link KeccakSponge} for SHA3-256, SHA3-512, SHAKE128 and SHAKE256 against the NIST ACVP vectors, against the
 * JDK's own SHA3 {@link MessageDigest} (as an independent implementation), and for the sponge's incremental and
 * lifecycle behavior.
 * <p>
 * The vector files are the byte-aligned subset of the ACVP-Server {@code internalProjection.json} files; each file
 * records its source. AFT tests are single messages, MCT tests are the ACVP "standard" Monte Carlo chains, and VOT
 * tests vary the SHAKE output length.
 */
public class KeccakSpongeTests {

    private static final HexFormat HEX = HexFormat.of();

    /** One-shot hash through the sponge: absorb every input in order, squeeze {@code outputLength} bytes. */
    static byte[] hash(KeccakFunction function, int outputLength, byte[]... inputs) {
        try (Sponge sponge = KeccakSponge.create(function)) {
            for (byte[] input : inputs) {
                sponge.absorb(input);
            }
            byte[] output = new byte[outputLength];
            sponge.squeeze(output);
            return output;
        }
    }

    static byte[] sha3_256(byte[]... inputs) {
        return hash(KeccakFunction.SHA3_256, 32, inputs);
    }

    static byte[] sha3_512(byte[]... inputs) {
        return hash(KeccakFunction.SHA3_512, 64, inputs);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // NIST ACVP vectors
    // ---------------------------------------------------------------------------------------------------------------

    @TestFactory
    public List<DynamicTest> sha3_256Vectors() throws IOException {
        return sha3Vectors("sha3-256.json", KeccakSpongeTests::sha3_256);
    }

    @TestFactory
    public List<DynamicTest> sha3_512Vectors() throws IOException {
        return sha3Vectors("sha3-512.json", KeccakSpongeTests::sha3_512);
    }

    @TestFactory
    public List<DynamicTest> shake128Vectors() throws IOException {
        return shakeVectors("shake128.json", (msg, outLen) -> hash(KeccakFunction.SHAKE128, outLen, msg));
    }

    @TestFactory
    public List<DynamicTest> shake256Vectors() throws IOException {
        return shakeVectors("shake256.json", (msg, outLen) -> hash(KeccakFunction.SHAKE256, outLen, msg));
    }

    private static List<DynamicTest> sha3Vectors(String resource, Function<byte[], byte[]> sha3) throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode group : load(resource).get("testGroups")) {
            String type = group.get("testType").asText();
            for (JsonNode test : group.get("tests")) {
                int tcId = test.get("tcId").asInt();
                byte[] msg = message(test);
                switch (type) {
                    case "AFT" -> {
                        byte[] expected = HEX.parseHex(test.get("md").asText());
                        tests.add(DynamicTest.dynamicTest("%s AFT tcId %d (%d bytes)".formatted(resource, tcId, msg.length),
                                () -> assertArrayEquals(expected, sha3.apply(msg))));
                    }
                    case "MCT" -> tests.add(DynamicTest.dynamicTest("%s MCT tcId %d".formatted(resource, tcId),
                            () -> sha3MonteCarlo(test, msg, sha3)));
                    default -> throw new IllegalStateException("Unexpected test type " + type);
                }
            }
        }
        return tests;
    }

    /** ACVP SHA3 "standard" Monte Carlo: 100 checkpoints, each the end of a chain of 1000 iterated hashes. */
    private static void sha3MonteCarlo(JsonNode test, byte[] seed, Function<byte[], byte[]> sha3) {
        byte[] md = seed;
        int checkpoint = 0;
        for (JsonNode result : test.get("resultsArray")) {
            for (int i = 0; i < 1000; i++) {
                md = sha3.apply(md);
            }
            assertArrayEquals(HEX.parseHex(result.get("md").asText()), md, "MCT checkpoint " + checkpoint++);
        }
    }

    private static List<DynamicTest> shakeVectors(String resource, BiFunction<byte[], Integer, byte[]> shake)
            throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode group : load(resource).get("testGroups")) {
            String type = group.get("testType").asText();
            for (JsonNode test : group.get("tests")) {
                int tcId = test.get("tcId").asInt();
                byte[] msg = message(test);
                switch (type) {
                    case "AFT", "VOT" -> {
                        byte[] expected = HEX.parseHex(test.get("md").asText());
                        int outBytes = test.get("outLen").asInt() / 8;
                        tests.add(DynamicTest.dynamicTest("%s %s tcId %d (%d -> %d bytes)".formatted(
                                        resource, type, tcId, msg.length, outBytes),
                                () -> assertArrayEquals(expected, shake.apply(msg, outBytes))));
                    }
                    case "MCT" -> {
                        int minBytes = group.get("minOutLen").asInt() / 8;
                        int maxBytes = group.get("maxOutLen").asInt() / 8;
                        tests.add(DynamicTest.dynamicTest("%s MCT tcId %d".formatted(resource, tcId),
                                () -> shakeMonteCarlo(test, msg, minBytes, maxBytes, shake)));
                    }
                    default -> throw new IllegalStateException("Unexpected test type " + type);
                }
            }
        }
        return tests;
    }

    /**
     * ACVP SHAKE "standard" Monte Carlo. Each step hashes the leftmost 128 bits of the previous output (zero-padded),
     * and the next output length is derived from the rightmost 16 bits of the current output.
     */
    private static void shakeMonteCarlo(JsonNode test, byte[] seed, int minBytes, int maxBytes,
                                        BiFunction<byte[], Integer, byte[]> shake) {
        int range = maxBytes - minBytes + 1;
        int outputLength = maxBytes;
        byte[] output = seed;
        int checkpoint = 0;
        for (JsonNode result : test.get("resultsArray")) {
            for (int i = 0; i < 1000; i++) {
                byte[] msg = Arrays.copyOf(output, 16);
                output = shake.apply(msg, outputLength);
                int rightmost = ((output[output.length - 2] & 0xFF) << 8) | (output[output.length - 1] & 0xFF);
                outputLength = minBytes + (rightmost % range);
            }
            assertEquals(result.get("outLen").asInt(), output.length * 8, "MCT checkpoint %d length".formatted(checkpoint));
            assertArrayEquals(HEX.parseHex(result.get("md").asText()), output, "MCT checkpoint " + checkpoint++);
        }
    }

    private static JsonNode load(String resource) throws IOException {
        try (InputStream in = KeccakSpongeTests.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IOException("Missing test resource " + resource);
            }
            return new ObjectMapper().readTree(in);
        }
    }

    /** The message bytes; ACVP encodes an empty message (len 0) as "00". */
    private static byte[] message(JsonNode test) {
        int bytes = test.get("len").asInt() / 8;
        return Arrays.copyOf(HEX.parseHex(test.get("msg").asText()), bytes);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Differential tests against the JDK's SHA3 (an independent implementation)
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    public void sha3MatchesJdkForEveryLengthAcrossSeveralBlocks() throws Exception {
        MessageDigest jdk256 = MessageDigest.getInstance("SHA3-256");
        MessageDigest jdk512 = MessageDigest.getInstance("SHA3-512");
        Random random = new Random(202);
        // Every length from 0 to just over three SHA3-256 blocks (3 * 136 bytes), which crosses every
        // padding case, including the one where the suffix and final padding bit share a byte.
        for (int length = 0; length <= 3 * 136 + 1; length++) {
            byte[] msg = new byte[length];
            random.nextBytes(msg);
            assertArrayEquals(jdk256.digest(msg), sha3_256(msg), "SHA3-256 length " + length);
            assertArrayEquals(jdk512.digest(msg), sha3_512(msg), "SHA3-512 length " + length);
        }
    }

    @Test
    public void multipleInputsHashTheirConcatenation() throws Exception {
        MessageDigest jdk512 = MessageDigest.getInstance("SHA3-512");
        byte[] a = HEX.parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] b = HEX.parseHex("ff");
        byte[] concatenated = Arrays.copyOf(a, a.length + 1);
        concatenated[a.length] = b[0];
        assertArrayEquals(jdk512.digest(concatenated), sha3_512(a, b));
        assertArrayEquals(hash(KeccakFunction.SHAKE256, 64, concatenated), hash(KeccakFunction.SHAKE256, 64, a, b));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Incremental use and sponge lifecycle
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    public void incrementalAbsorbAndSqueezeMatchOneShot() {
        Random random = new Random(1600);
        byte[] msg = new byte[1000];
        random.nextBytes(msg);
        byte[] expected = hash(KeccakFunction.SHAKE128, 1000, msg);

        for (int trial = 0; trial < 50; trial++) {
            try (Sponge sponge = KeccakSponge.create(KeccakFunction.SHAKE128)) {
                int offset = 0;
                while (offset < msg.length) {
                    int chunk = Math.min(msg.length - offset, random.nextInt(200));
                    sponge.absorb(msg, offset, chunk);
                    offset += chunk;
                }
                byte[] actual = new byte[expected.length];
                offset = 0;
                while (offset < actual.length) {
                    int chunk = Math.min(actual.length - offset, 1 + random.nextInt(200));
                    sponge.squeeze(actual, offset, chunk);
                    offset += chunk;
                }
                assertArrayEquals(expected, actual, "trial " + trial);
            }
        }
    }

    @Test
    public void segmentAbsorbAndSqueezeMatchArrays() {
        Random random = new Random(2024);
        for (KeccakFunction function : KeccakFunction.values()) {
            int outLength = function.getDigestLength() > 0 ? function.getDigestLength() : 333;
            for (int length : new int[] {0, 1, 7, 8, 9, 71, 72, 73, 135, 136, 137, 167, 168, 169, 1000}) {
                byte[] msg = new byte[length];
                random.nextBytes(msg);
                byte[] expected = hash(function, outLength, msg);

                try (Arena arena = Arena.ofConfined();
                     Sponge sponge = KeccakSponge.create(function)) {
                    // Native input at an odd offset, so whole-lane reads are unaligned
                    MemorySegment input = arena.allocate(length + 3).asSlice(3, length);
                    MemorySegment.copy(msg, 0, input, JAVA_BYTE, 0, length);
                    sponge.absorb(input);
                    MemorySegment output = arena.allocate(outLength);
                    sponge.squeeze(output);
                    assertArrayEquals(expected, output.toArray(JAVA_BYTE), function + " length " + length);
                }
            }
        }
    }

    @Test
    public void callerArenaHoldsTheStateAndCloseWipesIt() {
        byte[] msg = "caller arena".getBytes();
        byte[] expected = hash(KeccakFunction.SHAKE256, 64, msg);
        try (SecureArena arena = SecureArena.ofConfined()) {
            KeccakSponge sponge = KeccakSponge.create(KeccakFunction.SHAKE256, arena);
            sponge.absorb(msg);
            byte[] actual = new byte[64];
            sponge.squeeze(actual);
            assertArrayEquals(expected, actual);
            assertFalse(sponge.isStateZero(), "state should be non-zero before close");

            sponge.close();

            assertTrue(sponge.isStateAllocated(), "the caller's arena still owns the memory");
            assertTrue(sponge.isStateZero(), "close should wipe the state");
            assertThrows(SpongeException.class, () -> sponge.absorb(msg));
        }
    }

    @Test
    public void closingAfterTheCallerClosedItsArenaIsHarmless() {
        SecureArena arena = SecureArena.ofConfined();
        KeccakSponge sponge = KeccakSponge.create(KeccakFunction.SHA3_256, arena);
        sponge.absorb(new byte[] {1});
        arena.close();
        sponge.close(); // nothing left to wipe; must not throw
        assertFalse(sponge.isStateAllocated());
    }

    @Test
    public void ownedArenaIsFreedOnClose() {
        KeccakSponge sponge = KeccakSponge.create(KeccakFunction.SHAKE256);
        sponge.absorb(new byte[] {1, 2, 3});
        sponge.squeeze(new byte[8]);
        assertTrue(sponge.isStateAllocated());

        sponge.close();

        assertFalse(sponge.isStateAllocated(), "the owned SecureArena should be closed (wiped, then freed)");
        assertThrows(SpongeException.class, () -> sponge.absorb(new byte[] {4}));
        assertThrows(SpongeException.class, () -> sponge.squeeze(new byte[8]));
        sponge.close(); // idempotent
    }

    @Test
    public void ownedSpongeIsConfinedToItsThread() throws Exception {
        KeccakSponge sponge = KeccakSponge.create(KeccakFunction.SHAKE128);
        Throwable[] failure = new Throwable[1];
        Thread other = new Thread(() -> {
            try {
                sponge.absorb(new byte[] {1});
            } catch (Throwable t) {
                failure[0] = t;
            }
        });
        other.start();
        other.join();
        assertInstanceOf(WrongThreadException.class, failure[0], "got " + failure[0]);
        sponge.close();
    }

    @Test
    public void absorbAfterSqueezeIsRejected() {
        try (Sponge sponge = KeccakSponge.create(KeccakFunction.SHAKE256)) {
            sponge.absorb(new byte[] {1, 2, 3});
            sponge.squeeze(new byte[8]);
            assertThrows(SpongeException.class, () -> sponge.absorb(new byte[] {4}));
        }
    }

    @Test
    public void invalidArgumentsAreRejected() {
        assertThrows(SpongeException.class, () -> KeccakSponge.create(null));
        assertThrows(SpongeException.class, () -> KeccakSponge.create(KeccakFunction.SHA3_256, null));
        SecureArena closed = SecureArena.ofConfined();
        closed.close();
        assertThrows(SpongeException.class, () -> KeccakSponge.create(KeccakFunction.SHA3_256, closed));

        try (Sponge sponge = KeccakSponge.create(KeccakFunction.SHAKE128)) {
            assertThrows(SpongeException.class, () -> sponge.absorb((byte[]) null));
            assertThrows(SpongeException.class, () -> sponge.absorb((MemorySegment) null));
            assertThrows(SpongeException.class, () -> sponge.absorb(new byte[4], 2, 3));
            assertThrows(SpongeException.class, () -> sponge.absorb(new byte[4], -1, 2));
            assertThrows(SpongeException.class, () -> sponge.squeeze((byte[]) null));
            assertThrows(SpongeException.class, () -> sponge.squeeze(new byte[4], 3, 2));
            assertThrows(SpongeException.class, () -> sponge.squeeze(MemorySegment.ofArray(new byte[4]).asReadOnly()));
        }
    }
}
