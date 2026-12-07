package com.mimiclone.fips203.key.mlkem;

import com.mimiclone.fips203.FIPS203;
import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.MimicloneFIPS203;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.decaps.DecapsulationException;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.key.DecapsulationKey;
import com.mimiclone.fips203.key.Key;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.key.check.KeyPairCheckException;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static org.junit.jupiter.api.Assertions.*;

/** Lifecycle of the native-memory secret keys: {@link MLKEMDecapsulationKey} and {@link MLKEMSharedSecretKey}. */
public class MLKEMSecretKeyTests {

    private static final ParameterSet PARAMS = ParameterSet.ML_KEM_768;

    private static byte[] pattern(int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            out[i] = (byte) (i * 31 + 7);
        }
        return out;
    }

    @Test
    public void createCopiesTheSource() {
        byte[] source = pattern(32);
        MLKEMSharedSecretKey fromArray = MLKEMSharedSecretKey.create(source);
        source[0] ^= 1;
        assertArrayEquals(pattern(32), fromArray.getBytes(), "changing the array must not change the key");

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment segment = arena.allocateFrom(JAVA_BYTE, pattern(32));
            MLKEMSharedSecretKey fromSegment = MLKEMSharedSecretKey.create(segment);
            segment.fill((byte) 0);
            assertArrayEquals(pattern(32), fromSegment.getBytes(), "changing the segment must not change the key");
        }
    }

    @Test
    public void accessorsReturnCopies() {
        MLKEMDecapsulationKey key = MLKEMDecapsulationKey.create(pattern(PARAMS.getDecapsulationKeyLength()));
        assertEquals(PARAMS.getDecapsulationKeyLength(), key.length());

        byte[] first = key.getBytes();
        first[0] ^= 1;
        assertArrayEquals(pattern(PARAMS.getDecapsulationKeyLength()), key.getBytes(), "getBytes returns a copy");

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment destination = arena.allocate(key.length());
            key.copyTo(destination);
            assertArrayEquals(pattern(PARAMS.getDecapsulationKeyLength()), destination.toArray(JAVA_BYTE));

            assertThrows(FIPS203Exception.class, () -> key.copyTo(arena.allocate(key.length() - 1)));
            assertThrows(FIPS203Exception.class, () -> key.copyTo(destination.asReadOnly()));
            assertThrows(FIPS203Exception.class, () -> key.copyTo(null));
        }
        assertFalse(key.toString().contains(Byte.toString(pattern(1)[0])), "toString must not reveal key bytes");
        key.destroy();
    }

    @Test
    public void destroyBlocksFurtherUse() {
        MLKEMSharedSecretKey key = MLKEMSharedSecretKey.create(pattern(32));
        assertFalse(key.isDestroyed());

        key.destroy();

        assertTrue(key.isDestroyed());
        assertEquals(32, key.length(), "the length is public and stays available");
        assertThrows(FIPS203Exception.class, key::getBytes);
        try (Arena arena = Arena.ofConfined()) {
            assertThrows(FIPS203Exception.class, () -> key.copyTo(arena.allocate(32)));
        }
        key.destroy(); // idempotent
    }

    @Test
    public void nullSourcesAreRejected() {
        assertThrows(FIPS203Exception.class, () -> MLKEMDecapsulationKey.create((byte[]) null));
        assertThrows(FIPS203Exception.class, () -> MLKEMDecapsulationKey.create((MemorySegment) null));
        assertThrows(FIPS203Exception.class, () -> MLKEMSharedSecretKey.create((byte[]) null));
        assertThrows(FIPS203Exception.class, () -> MLKEMSharedSecretKey.create((MemorySegment) null));
    }

    @Test
    public void operationsProduceNativeKeysThatAreIndependent() {
        FIPS203 fips203 = MimicloneFIPS203.create(PARAMS);
        KeyPair keyPair = fips203.generateKeyPair();
        assertTrue(keyPair.getDecapsulationKey() instanceof MLKEMDecapsulationKey);

        Encapsulation encapsulation = fips203.encapsulate(keyPair.getEncapsulationKey());
        SharedSecretKey sent = encapsulation.getSharedSecretKey();
        SharedSecretKey received = fips203.decapsulate(keyPair.getDecapsulationKey(), encapsulation.getCipherText());
        assertTrue(sent instanceof MLKEMSharedSecretKey);
        assertTrue(received instanceof MLKEMSharedSecretKey);
        assertArrayEquals(sent.getBytes(), received.getBytes());

        sent.destroy();
        assertFalse(received.isDestroyed(), "each shared secret owns its own memory");
        assertEquals(32, received.getBytes().length);
        received.destroy();
        keyPair.getDecapsulationKey().destroy();
    }

    @Test
    public void destroyedKeysAreRejectedWithTheOperationsException() {
        FIPS203 fips203 = MimicloneFIPS203.create(PARAMS);
        KeyPair keyPair = fips203.generateKeyPair();
        Encapsulation encapsulation = fips203.encapsulate(keyPair.getEncapsulationKey());
        keyPair.getDecapsulationKey().destroy();

        assertThrows(DecapsulationException.class,
                () -> fips203.decapsulate(keyPair.getDecapsulationKey(), encapsulation.getCipherText()));
        assertThrows(KeyPairCheckException.class, () -> fips203.checkDecapsulationKey(keyPair.getDecapsulationKey()));
    }

    /**
     * Destroying a key while other threads are decapsulating with it must never produce a wrong shared secret: each
     * call either finishes with the right one or fails with {@link DecapsulationException}.
     * <p>
     * This is an end-to-end smoke test. The window in which a destroy overlaps the copy of the key is very short, so it
     * is rarely hit here; {@code SecretSegmentTests.destroyDuringACopyMakesTheCopyFail} tests that case deterministically.
     */
    @Test
    public void destroyDuringDecapsulationNeverYieldsAWrongSecret() throws Exception {
        FIPS203 fips203 = MimicloneFIPS203.create(PARAMS);
        for (int round = 0; round < 5; round++) {
            KeyPair keyPair = fips203.generateKeyPair();
            Encapsulation encapsulation = fips203.encapsulate(keyPair.getEncapsulationKey());
            byte[] expected = encapsulation.getSharedSecretKey().getBytes();
            DecapsulationKey key = keyPair.getDecapsulationKey();

            int threads = 4;
            AtomicInteger succeeded = new AtomicInteger();
            AtomicInteger rejected = new AtomicInteger();
            CountDownLatch started = new CountDownLatch(threads);
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            try {
                List<Future<?>> futures = new ArrayList<>();
                for (int t = 0; t < threads; t++) {
                    futures.add(pool.submit(() -> {
                        started.countDown();
                        for (int i = 0; i < 200; i++) {
                            try {
                                byte[] actual = fips203.decapsulate(key, encapsulation.getCipherText()).getBytes();
                                if (!Arrays.equals(expected, actual)) {
                                    throw new AssertionError("wrong shared secret after a concurrent destroy");
                                }
                                succeeded.incrementAndGet();
                            } catch (DecapsulationException e) {
                                rejected.incrementAndGet();
                            }
                        }
                        return null;
                    }));
                }
                started.await();
                Thread.sleep(round * 2L);
                key.destroy();
                for (Future<?> future : futures) {
                    future.get(60, TimeUnit.SECONDS);
                }
            } finally {
                pool.shutdownNow();
            }
            assertEquals(threads * 200, succeeded.get() + rejected.get());
            assertTrue(rejected.get() > 0, "calls after the destroy must be rejected");
        }
    }

    /** A Key implementation written before 2.0.0, with only getBytes and destroy, gets working default methods. */
    @Test
    public void defaultMethodsWorkForOtherImplementations() {
        byte[] value = pattern(32);
        Key legacy = new Key() {
            @Override
            public byte[] getBytes() {
                return value.clone();
            }

            @Override
            public void destroy() {
                Arrays.fill(value, (byte) 0);
            }
        };

        assertEquals(32, legacy.length());
        assertFalse(legacy.isDestroyed());
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment destination = arena.allocate(32);
            legacy.copyTo(destination);
            assertArrayEquals(pattern(32), destination.toArray(JAVA_BYTE));
            assertThrows(FIPS203Exception.class, () -> legacy.copyTo(arena.allocate(31)));
        }
    }
}
