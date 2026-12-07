package com.mimiclone.fips203;

import com.mimiclone.fips203.decaps.Decapsulator;
import com.mimiclone.fips203.decaps.mlkem.MLKEMDecapsulator;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.Encapsulator;
import com.mimiclone.fips203.encaps.mlkem.MLKEMEncapsulator;
import com.mimiclone.fips203.hash.Hash;
import com.mimiclone.fips203.hash.mlkem.MLKEMHash;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.key.gen.mlkem.MLKEMKeyPairGenerator;
import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Regression tests for thread safety. A single {@link FIPS203} instance, and the components it is built
 * from, must give the same results when shared between threads as when used from one thread.
 * <p>
 * Each check uses fixed seeds, so every result can be compared byte-for-byte with a baseline computed
 * on one thread. All workers wait on a start latch to make the calls overlap as much as possible.
 */
public class ConcurrencyTests {

    private static final int THREADS = Math.max(8, Runtime.getRuntime().availableProcessors() * 2);
    private static final int ITERATIONS = 100;

    /** Deterministic test input: {@code length} bytes derived from {@code seed}. */
    private static byte[] seeded(int seed, int length) {
        byte[] result = new byte[length];
        for (int i = 0; i < length; i++) {
            result[i] = (byte) (seed * 31 + i * 7 + 1);
        }
        return result;
    }

    /**
     * Runs {@code task} {@link #ITERATIONS} times on each of {@link #THREADS} threads, all released at once.
     * The first assertion failure or exception from any worker is rethrown (wrapped in an
     * {@link java.util.concurrent.ExecutionException}) so its cause shows up in the test report.
     */
    private static void runConcurrently(Callable<Void> task) throws Exception {
        try (ExecutorService executor = Executors.newFixedThreadPool(THREADS)) {
            try {
                CountDownLatch start = new CountDownLatch(1);
                List<Future<Void>> futures = new ArrayList<>();
                for (int t = 0; t < THREADS; t++) {
                    futures.add(executor.submit(() -> {
                        start.await();
                        for (int i = 0; i < ITERATIONS; i++) {
                            task.call();
                        }
                        return null;
                    }));
                }
                start.countDown();
                for (Future<Void> future : futures) {
                    future.get(); // propagates any assertion failure or exception from a worker
                }
            } finally {
                executor.shutdownNow();
            }
        }
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void sharedHashIsThreadSafe(ParameterSet params) throws Exception {

        Hash hash = MLKEMHash.create(params);

        byte[] input        = seeded(1, 32);
        byte[] jInput       = seeded(2, 1600);
        byte[] expectedPrf1 = prf(hash, true, params, input, (byte) 3);
        byte[] expectedPrf2 = prf(hash, false, params, input, (byte) 4);
        byte[] expectedJ    = j(hash, jInput);
        byte[] expectedG    = g(hash, input);
        byte[] expectedH    = h(hash, input);

        runConcurrently(() -> {
            assertArrayEquals(expectedPrf1, prf(hash, true, params, input, (byte) 3), "PRF(eta1) diverged");
            assertArrayEquals(expectedPrf2, prf(hash, false, params, input, (byte) 4), "PRF(eta2) diverged");
            assertArrayEquals(expectedJ, j(hash, jInput), "J diverged");
            assertArrayEquals(expectedG, g(hash, input), "G diverged");
            assertArrayEquals(expectedH, h(hash, input), "H diverged");
            return null;
        });
    }

    private static byte[] prf(Hash hash, boolean eta1, ParameterSet params, byte[] s, byte b) {
        byte[] out = new byte[64 * (eta1 ? params.getEta1() : params.getEta2())];
        if (eta1) {
            hash.prfEta1(MemorySegment.ofArray(s), b, MemorySegment.ofArray(out));
        } else {
            hash.prfEta2(MemorySegment.ofArray(s), b, MemorySegment.ofArray(out));
        }
        return out;
    }

    private static byte[] j(Hash hash, byte[] input) {
        byte[] out = new byte[32];
        hash.jHash(MemorySegment.ofArray(out), MemorySegment.ofArray(input));
        return out;
    }

    private static byte[] g(Hash hash, byte[] input) {
        byte[] out = new byte[64];
        hash.gHash(MemorySegment.ofArray(out), MemorySegment.ofArray(input));
        return out;
    }

    private static byte[] h(Hash hash, byte[] input) {
        byte[] out = new byte[32];
        hash.hHash(MemorySegment.ofArray(input), MemorySegment.ofArray(out));
        return out;
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void sharedInternalComponentsAreThreadSafe(ParameterSet params) throws Exception {

        MLKEMKeyPairGenerator generator = MLKEMKeyPairGenerator.create(params);
        Encapsulator encapsulator = MLKEMEncapsulator.create(params);
        Decapsulator decapsulator = MLKEMDecapsulator.create(params);

        byte[] d = seeded(10, 32);
        byte[] z = seeded(11, 32);
        byte[] m = seeded(12, 32);

        // Single-threaded baseline
        KeyPair baseline = generator.generateKeyPair(MemorySegment.ofArray(d), MemorySegment.ofArray(z));
        byte[] expectedEk = baseline.getEncapsulationKey().getBytes();
        byte[] expectedDk = baseline.getDecapsulationKey().getBytes();
        Encapsulation baselineEncaps = encapsulator.encapsulate(baseline.getEncapsulationKey(), MemorySegment.ofArray(m));
        byte[] expectedCiphertext = baselineEncaps.getCipherText().getBytes();
        byte[] expectedSecret = baselineEncaps.getSharedSecretKey().getBytes();

        // Implicit-rejection path: a corrupted ciphertext must give the same K-bar every time
        byte[] corrupted = expectedCiphertext.clone();
        corrupted[0] ^= 0x01;
        byte[] expectedRejection = decapsulator.decapsulate(
                baseline.getDecapsulationKey(),
                MLKEMCipherText.create(corrupted)
        ).getBytes();

        runConcurrently(() -> {
            KeyPair keyPair = generator.generateKeyPair(MemorySegment.ofArray(d), MemorySegment.ofArray(z));
            assertArrayEquals(expectedEk, keyPair.getEncapsulationKey().getBytes(), "KeyGen ek diverged");
            assertArrayEquals(expectedDk, keyPair.getDecapsulationKey().getBytes(), "KeyGen dk diverged");

            Encapsulation encapsulation = encapsulator.encapsulate(keyPair.getEncapsulationKey(), MemorySegment.ofArray(m));
            assertArrayEquals(expectedCiphertext, encapsulation.getCipherText().getBytes(), "Encaps c diverged");
            assertArrayEquals(expectedSecret, encapsulation.getSharedSecretKey().getBytes(), "Encaps K diverged");

            SharedSecretKey recovered = decapsulator.decapsulate(keyPair.getDecapsulationKey(), encapsulation.getCipherText());
            assertArrayEquals(expectedSecret, recovered.getBytes(), "Decaps K diverged");

            SharedSecretKey rejected = decapsulator.decapsulate(
                    keyPair.getDecapsulationKey(),
                    MLKEMCipherText.create(corrupted)
            );
            assertArrayEquals(expectedRejection, rejected.getBytes(), "Decaps K-bar diverged");
            return null;
        });
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void sharedFips203InstanceRoundTripsUnderContention(ParameterSet params) throws Exception {

        FIPS203 fips203 = MimicloneFIPS203.create(params);
        KeyPair keyPair = fips203.generateKeyPair();

        runConcurrently(() -> {
            Encapsulation encapsulation = fips203.encapsulate(keyPair.getEncapsulationKey());
            SharedSecretKey recovered = fips203.decapsulate(keyPair.getDecapsulationKey(), encapsulation.getCipherText());
            byte[] sent = encapsulation.getSharedSecretKey().getBytes();
            byte[] received = recovered.getBytes();
            assertEquals(params.getSharedSecretKeyLength(), received.length);
            assertArrayEquals(sent, received, () -> "Round trip mismatch: sent=%s received=%s".formatted(
                    HexFormat.of().formatHex(sent), HexFormat.of().formatHex(received)));
            return null;
        });
    }

    @Test
    public void sharedKeyPairCheckerIsThreadSafe() throws Exception {

        FIPS203 fips203 = MimicloneFIPS203.create(ParameterSet.ML_KEM_768);
        KeyPair keyPair = fips203.generateKeyPair();

        // checkKeyPair runs a full encapsulate/decapsulate internally and throws on any mismatch
        runConcurrently(() -> {
            fips203.checkKeyPair(keyPair);
            return null;
        });
    }

}
