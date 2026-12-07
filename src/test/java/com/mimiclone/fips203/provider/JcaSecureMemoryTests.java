package com.mimiclone.fips203.provider;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.key.provider.MLKEMPrivateKey;
import com.mimiclone.fips203.key.provider.MLKEMSecretKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.PKCS8EncodedKeySpec;

import static com.mimiclone.fips203.provider.ProviderTestSupport.PROVIDER;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static org.junit.jupiter.api.Assertions.*;

/** The JCA provider's secret material in native memory: private keys and the secret keys the KEM returns. */
public class JcaSecureMemoryTests {

    @BeforeAll
    static void installProvider() {
        ProviderTestSupport.install();
    }

    private static KeyPair generate() throws Exception {
        return KeyPairGenerator.getInstance("ML-KEM-768", PROVIDER).generateKeyPair();
    }

    @Test
    public void kemSecretKeysAreNativeAndWorkWithSunJceCiphers() throws Exception {
        KeyPair keyPair = generate();
        KEM kem = KEM.getInstance("ML-KEM", PROVIDER);
        KEM.Encapsulated encapsulated = kem.newEncapsulator(keyPair.getPublic()).encapsulate(0, 32, "AES");
        SecretKey aliceKey = encapsulated.key();
        SecretKey bobKey = kem.newDecapsulator(keyPair.getPrivate()).decapsulate(encapsulated.encapsulation(), 0, 32, "AES");

        MLKEMSecretKey alice = assertInstanceOf(MLKEMSecretKey.class, aliceKey);
        MLKEMSecretKey bob = assertInstanceOf(MLKEMSecretKey.class, bobKey);
        assertTrue(alice.asReadOnlySegment().isNative(), "the key bytes are off-heap");
        assertEquals("AES", alice.getAlgorithm());
        assertEquals("RAW", alice.getFormat());
        assertEquals(alice, bob);
        assertEquals(alice.hashCode(), bob.hashCode());

        // AES-256-GCM through SunJCE with the two keys
        byte[] iv = new byte[12];
        Cipher encrypt = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
        encrypt.init(Cipher.ENCRYPT_MODE, aliceKey, new GCMParameterSpec(128, iv));
        byte[] sealed = encrypt.doFinal("hello, Bob".getBytes(StandardCharsets.UTF_8));
        Cipher decrypt = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
        decrypt.init(Cipher.DECRYPT_MODE, bobKey, new GCMParameterSpec(128, iv));
        assertEquals("hello, Bob", new String(decrypt.doFinal(sealed), StandardCharsets.UTF_8));

        aliceKey.destroy();
        bobKey.destroy();
    }

    @Test
    public void kemSecretKeyRangesMatchTheFullSecret() throws Exception {
        KeyPair keyPair = generate();
        KEM kem = KEM.getInstance("ML-KEM", PROVIDER);
        KEM.Encapsulated encapsulated = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
        byte[] full = encapsulated.key().getEncoded();
        SecretKey range = kem.newDecapsulator(keyPair.getPrivate()).decapsulate(encapsulated.encapsulation(), 8, 24, "HmacSHA256");
        assertEquals(16, range.getEncoded().length);
        assertArrayEquals(java.util.Arrays.copyOfRange(full, 8, 24), range.getEncoded());
    }

    @Test
    public void kemSecretKeyLifecycle() throws Exception {
        KeyPair keyPair = generate();
        KEM kem = KEM.getInstance("ML-KEM", PROVIDER);
        MLKEMSecretKey key = (MLKEMSecretKey) kem.newEncapsulator(keyPair.getPublic()).encapsulate().key();
        byte[] expected = key.getEncoded();

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment copy = arena.allocate(key.length());
            key.copyTo(copy);
            assertArrayEquals(expected, copy.toArray(JAVA_BYTE));
        }

        // Serializes as a KeyRep that comes back as a SecretKeySpec with the same bytes
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(key);
        }
        Object restored;
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            restored = in.readObject();
        }
        SecretKeySpec spec = assertInstanceOf(SecretKeySpec.class, restored);
        assertArrayEquals(expected, spec.getEncoded());

        MemorySegment view = key.asReadOnlySegment();
        key.destroy();
        assertTrue(key.isDestroyed());
        assertThrows(IllegalStateException.class, key::getEncoded);
        assertThrows(IllegalStateException.class, () -> view.get(JAVA_BYTE, 0));
        assertFalse(key.toString().contains("0x"));
        key.destroy(); // idempotent
        assertNotEquals(key, MLKEMSecretKey.create("AES", MemorySegment.ofArray(expected)), "destroyed keys equal nothing");
    }

    @Test
    public void privateKeysAreNativeAndDestroyable() throws Exception {
        KeyPair keyPair = generate();
        MLKEMPrivateKey privateKey = assertInstanceOf(MLKEMPrivateKey.class, keyPair.getPrivate());
        assertTrue(privateKey.asReadOnlySegment().isNative(), "the expanded key is off-heap");
        byte[] expanded = privateKey.getBytes();
        byte[] pkcs8 = privateKey.getEncoded();

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment copy = arena.allocate(privateKey.length());
            privateKey.copyTo(copy);
            assertArrayEquals(expanded, copy.toArray(JAVA_BYTE));
        }

        // A KeyFactory import from the seed encoding is equal (constant-time comparison of the native keys)
        KeyFactory keyFactory = KeyFactory.getInstance("ML-KEM", PROVIDER);
        MLKEMPrivateKey imported = (MLKEMPrivateKey) keyFactory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        assertEquals(privateKey, imported);
        assertTrue(imported.hasSeed());

        privateKey.destroy();
        assertTrue(privateKey.isDestroyed());
        assertThrows(FIPS203Exception.class, privateKey::getBytes);
        assertThrows(FIPS203Exception.class, privateKey::getEncoded);
        assertThrows(FIPS203Exception.class, privateKey::asReadOnlySegment);
        assertNotEquals(privateKey, imported);
        assertFalse(imported.isDestroyed(), "keys own separate memory");
    }

    @Test
    public void destroyedPrivateKeysCannotBeUsedForNewDecapsulators() throws Exception {
        KeyPair keyPair = generate();
        keyPair.getPrivate().destroy();
        KEM kem = KEM.getInstance("ML-KEM", PROVIDER);
        assertThrows(java.security.InvalidKeyException.class, () -> kem.newDecapsulator(keyPair.getPrivate()));
    }
}
