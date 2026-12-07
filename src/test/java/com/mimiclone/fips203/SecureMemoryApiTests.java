package com.mimiclone.fips203;

import com.mimiclone.fips203.decaps.DecapsulationException;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.EncapsulationException;
import com.mimiclone.fips203.key.DecapsulationKey;
import com.mimiclone.fips203.key.EncapsulationKey;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.key.check.KeyPairCheckException;
import com.mimiclone.fips203.key.gen.KeyPairGenerationException;
import com.mimiclone.fips203.key.gen.mlkem.MLKEMKeyPairGenerator;
import com.mimiclone.fips203.key.mlkem.MLKEMEncapsulationKey;
import com.mimiclone.fips203.key.mlkem.MLKEMKeyPair;
import com.mimiclone.fips203.message.CipherText;
import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;
import com.mimiclone.secure.SecureArena;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static org.junit.jupiter.api.Assertions.*;

/** The 2.0.0 additions to the public API: segment factories and views, try-with-resources, caller arenas, seeds. */
public class SecureMemoryApiTests {

    private static final ParameterSet PARAMS = ParameterSet.ML_KEM_768;
    private final FIPS203 fips203 = MimicloneFIPS203.create(PARAMS);

    // ---- try-with-resources -----------------------------------------------------------------------------

    @Test
    public void closeDestroysKeysPairsAndSharedSecrets() {
        KeyPair keyPair;
        Encapsulation encapsulation;
        SharedSecretKey received;
        try (KeyPair pair = fips203.generateKeyPair()) {
            keyPair = pair;
            try (Encapsulation sent = fips203.encapsulate(pair.getEncapsulationKey());
                 SharedSecretKey key = fips203.decapsulate(pair.getDecapsulationKey(), sent.getCipherText())) {
                encapsulation = sent;
                received = key;
                assertArrayEquals(sent.getSharedSecretKey().getBytes(), key.getBytes());
            }
        }
        assertTrue(keyPair.getDecapsulationKey().isDestroyed());
        assertTrue(keyPair.getEncapsulationKey().isDestroyed());
        assertTrue(encapsulation.getSharedSecretKey().isDestroyed());
        assertTrue(received.isDestroyed());
        assertEquals(PARAMS.getCiphertextLength(), encapsulation.getCipherText().getBytes().length,
                "closing an encapsulation leaves the public ciphertext alone");
    }

    // ---- Segment factories, copies and views ------------------------------------------------------------

    @Test
    public void segmentFactoriesRoundTrip() {
        KeyPair original = fips203.generateKeyPair();
        Encapsulation encapsulation = fips203.encapsulate(original.getEncapsulationKey());
        byte[] expectedSecret = encapsulation.getSharedSecretKey().getBytes();

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment ek = arena.allocate(original.getEncapsulationKey().length());
            MemorySegment dk = arena.allocate(original.getDecapsulationKey().length());
            MemorySegment c = arena.allocate(encapsulation.getCipherText().length());
            original.getEncapsulationKey().copyTo(ek);
            original.getDecapsulationKey().copyTo(dk);
            encapsulation.getCipherText().copyTo(c);

            KeyPair rebuilt = MLKEMKeyPair.fromSegments(ek, dk);
            CipherText cipherText = MLKEMCipherText.create(c);
            dk.fill((byte) 0); // the key pair has its own copy

            assertArrayEquals(original.getEncapsulationKey().getBytes(), rebuilt.getEncapsulationKey().getBytes());
            assertArrayEquals(expectedSecret, fips203.decapsulate(rebuilt.getDecapsulationKey(), cipherText).getBytes());
            assertArrayEquals(original.getEncapsulationKey().getBytes(), MLKEMEncapsulationKey.create(ek).getBytes());
        }
    }

    @Test
    public void readOnlyViews() {
        KeyPair keyPair = fips203.generateKeyPair();
        DecapsulationKey dk = keyPair.getDecapsulationKey();
        MemorySegment view = dk.asReadOnlySegment();
        assertTrue(view.isReadOnly());
        assertArrayEquals(dk.getBytes(), view.toArray(JAVA_BYTE));
        assertThrows(IllegalArgumentException.class, () -> view.set(JAVA_BYTE, 0, (byte) 1));

        CipherText c = fips203.encapsulate(keyPair.getEncapsulationKey()).getCipherText();
        assertArrayEquals(c.getBytes(), c.asReadOnlySegment().toArray(JAVA_BYTE));
        assertTrue(c.asReadOnlySegment().isReadOnly());
        assertEquals(PARAMS.getCiphertextLength(), c.length());

        EncapsulationKey ek = keyPair.getEncapsulationKey();
        assertArrayEquals(ek.getBytes(), ek.asReadOnlySegment().toArray(JAVA_BYTE));

        dk.destroy();
        assertThrows(IllegalStateException.class, () -> view.get(JAVA_BYTE, 0), "views die with the key");
        assertThrows(FIPS203Exception.class, dk::asReadOnlySegment);
    }

    // ---- Caller-supplied arenas -------------------------------------------------------------------------

    @Test
    public void secretsCanLiveInTheCallersArena() {
        KeyPair keyPair;
        Encapsulation encapsulation;
        SharedSecretKey received;
        try (SecureArena arena = SecureArena.ofConfined()) {
            keyPair = fips203.generateKeyPair(arena);
            encapsulation = fips203.encapsulate(keyPair.getEncapsulationKey(), arena);
            received = fips203.decapsulate(keyPair.getDecapsulationKey(), encapsulation.getCipherText(), arena);

            assertArrayEquals(encapsulation.getSharedSecretKey().getBytes(), received.getBytes());
            assertTrue(keyPair.getDecapsulationKey().asReadOnlySegment().scope().equals(arena.scope()),
                    "the decapsulation key is in the caller's arena");
            fips203.checkKeyPair(keyPair);
        }

        // Closing the arena wiped and freed all three secrets
        assertTrue(keyPair.getDecapsulationKey().isDestroyed());
        assertTrue(encapsulation.getSharedSecretKey().isDestroyed());
        assertTrue(received.isDestroyed());
        assertThrows(FIPS203Exception.class, received::getBytes);
        assertThrows(DecapsulationException.class,
                () -> fips203.decapsulate(keyPair.getDecapsulationKey(), encapsulation.getCipherText()));
        assertThrows(KeyPairCheckException.class, () -> fips203.checkDecapsulationKey(keyPair.getDecapsulationKey()));
    }

    @Test
    public void destroyingAKeyInTheCallersArenaWipesItEarly() {
        try (SecureArena arena = SecureArena.ofConfined()) {
            KeyPair keyPair = fips203.generateKeyPair(arena);
            MemorySegment view = keyPair.getDecapsulationKey().asReadOnlySegment();
            keyPair.getDecapsulationKey().destroy();
            assertTrue(keyPair.getDecapsulationKey().isDestroyed());

            // The memory still belongs to the open arena, so it can be read, and must now be all zeros
            byte[] afterDestroy = view.toArray(JAVA_BYTE);
            assertArrayEquals(new byte[afterDestroy.length], afterDestroy, "destroy() wipes in place");
        }
    }

    @Test
    public void nullOrClosedArenasAreRejected() {
        KeyPair keyPair = fips203.generateKeyPair();
        CipherText c = fips203.encapsulate(keyPair.getEncapsulationKey()).getCipherText();
        assertThrows(KeyPairGenerationException.class, () -> fips203.generateKeyPair((SecureArena) null));
        assertThrows(EncapsulationException.class, () -> fips203.encapsulate(keyPair.getEncapsulationKey(), null));
        assertThrows(DecapsulationException.class, () -> fips203.decapsulate(keyPair.getDecapsulationKey(), c, null));

        SecureArena closed = SecureArena.ofConfined();
        closed.close();
        assertThrows(KeyPairGenerationException.class, () -> fips203.generateKeyPair(closed));
        assertThrows(EncapsulationException.class, () -> fips203.encapsulate(keyPair.getEncapsulationKey(), closed));
        assertThrows(DecapsulationException.class, () -> fips203.decapsulate(keyPair.getDecapsulationKey(), c, closed));
    }

    // ---- Seeds ------------------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void seedExpansionIsDeterministicAndMatchesKeyGenInternal(ParameterSet params) {
        FIPS203 instance = MimicloneFIPS203.create(params);
        byte[] seed = new byte[64];
        for (int i = 0; i < seed.length; i++) {
            seed[i] = (byte) (i * 17 + params.ordinal());
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment seedSegment = arena.allocateFrom(JAVA_BYTE, seed);
            KeyPair first = instance.generateKeyPair(seedSegment);
            KeyPair second = instance.generateKeyPair(seedSegment);
            KeyPair internal = MLKEMKeyPairGenerator.create(params)
                    .generateKeyPair(seedSegment.asSlice(0, 32), seedSegment.asSlice(32, 32));

            assertArrayEquals(first.getEncapsulationKey().getBytes(), second.getEncapsulationKey().getBytes());
            assertArrayEquals(first.getDecapsulationKey().getBytes(), second.getDecapsulationKey().getBytes());
            assertArrayEquals(internal.getDecapsulationKey().getBytes(), first.getDecapsulationKey().getBytes());
            assertArrayEquals(seed, seedSegment.toArray(JAVA_BYTE), "the seed is not modified");
            instance.checkKeyPair(first);
        }
    }

    @Test
    public void badSeedsAreRejected() {
        assertThrows(KeyPairGenerationException.class, () -> fips203.generateKeyPair((MemorySegment) null));
        try (Arena arena = Arena.ofConfined()) {
            assertThrows(KeyPairGenerationException.class, () -> fips203.generateKeyPair(arena.allocate(63)));
            assertThrows(KeyPairGenerationException.class, () -> fips203.generateKeyPair(arena.allocate(65)));
        }
    }

    // ---- Other FIPS203 implementations ------------------------------------------------------------------

    /** An implementation written against 1.x still compiles; the new methods report that they are unsupported. */
    @Test
    public void newFips203MethodsAreOptionalForOtherImplementations() {
        FIPS203 legacy = new FIPS203() {
            public ParameterSet getParameterSet() { return PARAMS; }
            public KeyPair generateKeyPair() { return fips203.generateKeyPair(); }
            public void checkKeyPair(KeyPair keyPair) { }
            public void checkEncapsulationKey(EncapsulationKey key) { }
            public void checkDecapsulationKey(DecapsulationKey key) { }
            public Encapsulation encapsulate(EncapsulationKey key) { return fips203.encapsulate(key); }
            public SharedSecretKey decapsulate(DecapsulationKey key, CipherText c) { return fips203.decapsulate(key, c); }
        };
        try (SecureArena arena = SecureArena.ofConfined()) {
            assertThrows(UnsupportedOperationException.class, () -> legacy.generateKeyPair(arena));
            assertThrows(UnsupportedOperationException.class, () -> legacy.generateKeyPair(arena.allocate(64)));
            KeyPair keyPair = legacy.generateKeyPair();
            assertThrows(UnsupportedOperationException.class, () -> legacy.encapsulate(keyPair.getEncapsulationKey(), arena));
            CipherText c = legacy.encapsulate(keyPair.getEncapsulationKey()).getCipherText();
            assertThrows(UnsupportedOperationException.class, () -> legacy.decapsulate(keyPair.getDecapsulationKey(), c, arena));
        }
    }
}
