package com.mimiclone.fips203.provider;

import com.mimiclone.fips203.FIPS203;
import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.MimicloneFIPS203;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.key.provider.MLKEMPrivateKey;
import com.mimiclone.fips203.key.provider.MLKEMPublicKey;
import com.mimiclone.fips203.key.provider.MLKEMRawKeySpec;
import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;
import com.mimiclone.harness.TestCase;
import com.mimiclone.harness.TestGroup;
import com.mimiclone.harness.TestPrompt;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import javax.crypto.DecapsulateException;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static com.mimiclone.fips203.provider.ProviderTestSupport.PROVIDER;
import static com.mimiclone.fips203.provider.ProviderTestSupport.concat;
import static com.mimiclone.fips203.provider.ProviderTestSupport.hex;
import static com.mimiclone.fips203.provider.ProviderTestSupport.parameterSet;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** KeyPairGenerator and KEM through the JCA APIs, including the NIST ACVP vectors. */
public class JcaOperationsTests {

    @BeforeAll
    public static void install() {
        ProviderTestSupport.install();
    }

    private static KeyPair generate(ParameterSet parameterSet) throws Exception {
        return KeyPairGenerator.getInstance(parameterSet.getName(), PROVIDER).generateKeyPair();
    }

    // ---- KeyPairGenerator -----------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void keyPairGeneratorProducesMlKemKeys(ParameterSet parameterSet) throws Exception {
        KeyPair keyPair = generate(parameterSet);

        MLKEMPublicKey publicKey = assertInstanceOf(MLKEMPublicKey.class, keyPair.getPublic());
        MLKEMPrivateKey privateKey = assertInstanceOf(MLKEMPrivateKey.class, keyPair.getPrivate());

        assertEquals("ML-KEM", publicKey.getAlgorithm());
        assertEquals("ML-KEM", privateKey.getAlgorithm());
        assertEquals("X.509", publicKey.getFormat());
        assertEquals("PKCS#8", privateKey.getFormat());
        assertEquals(parameterSet, publicKey.getParameterSet());
        assertEquals(parameterSet.getName(), privateKey.getParams().getName());
        assertEquals(parameterSet.getEncapsulationKeyLength(), publicKey.getBytes().length);
        assertEquals(parameterSet.getDecapsulationKeyLength(), privateKey.getBytes().length);

        // Generated keys keep their seed and encode in the compact seed form (86 bytes for every parameter set)
        assertTrue(privateKey.hasSeed());
        assertEquals(86, privateKey.getEncoded().length);
    }

    @Test
    public void genericKeyPairGeneratorDefaultsTo768AndAcceptsNamedSpecs() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM", PROVIDER);
        assertEquals(ParameterSet.ML_KEM_768, ((MLKEMPublicKey) generator.generateKeyPair().getPublic()).getParameterSet());

        for (ParameterSet parameterSet : ParameterSet.values()) {
            generator.initialize(new NamedParameterSpec(parameterSet.getName()));
            assertEquals(parameterSet, ((MLKEMPublicKey) generator.generateKeyPair().getPublic()).getParameterSet());
        }
    }

    @Test
    public void keyPairGeneratorRejectsUnsupportedInitialisation() throws Exception {
        KeyPairGenerator fixed = KeyPairGenerator.getInstance("ML-KEM-768", PROVIDER);
        assertThrows(InvalidAlgorithmParameterException.class, () -> fixed.initialize(new NamedParameterSpec("ML-KEM-512")));
        assertThrows(InvalidAlgorithmParameterException.class, () -> fixed.initialize(new NamedParameterSpec("X25519")));
        assertThrows(InvalidAlgorithmParameterException.class, () -> fixed.initialize((NamedParameterSpec) null));
        assertThrows(InvalidParameterException.class, () -> fixed.initialize(768));
    }

    @Test
    public void acvpKeyGenVectorsThroughKeyPairGenerator() throws Exception {
        TestPrompt prompt = ProviderTestSupport.loadPrompt("/com/mimiclone/fips203/key/gen/mlkem/internalProjection.json");
        int checked = 0;
        for (TestGroup group : prompt.getTestGroups()) {
            ParameterSet parameterSet = parameterSet(group.getParameterSet());
            for (TestCase testCase : group.getTests()) {
                KeyPairGenerator generator = KeyPairGenerator.getInstance(parameterSet.getName(), PROVIDER);
                generator.initialize(new NamedParameterSpec(parameterSet.getName()),
                        new ProviderTestSupport.FixedSecureRandom(concat(hex(testCase, "d"), hex(testCase, "z"))));
                KeyPair keyPair = generator.generateKeyPair();
                assertArrayEquals(hex(testCase, "ek"), ((MLKEMPublicKey) keyPair.getPublic()).getBytes(), "ek tcId " + testCase.getTcId());
                assertArrayEquals(hex(testCase, "dk"), ((MLKEMPrivateKey) keyPair.getPrivate()).getBytes(), "dk tcId " + testCase.getTcId());
                checked++;
            }
        }
        assertEquals(75, checked);
    }

    // ---- KEM ------------------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void kemRoundTripsThroughGenericAndSpecificServices(ParameterSet parameterSet) throws Exception {
        KeyPair keyPair = generate(parameterSet);
        for (String algorithm : new String[] {"ML-KEM", parameterSet.getName(), parameterSet.getObjectIdentifier()}) {
            KEM kem = KEM.getInstance(algorithm, PROVIDER);
            KEM.Encapsulator encapsulator = kem.newEncapsulator(keyPair.getPublic());
            KEM.Decapsulator decapsulator = kem.newDecapsulator(keyPair.getPrivate());

            assertEquals(32, encapsulator.secretSize());
            assertEquals(parameterSet.getCiphertextLength(), encapsulator.encapsulationSize());
            assertEquals(parameterSet.getCiphertextLength(), decapsulator.encapsulationSize());

            KEM.Encapsulated sent = encapsulator.encapsulate();
            assertEquals("Generic", sent.key().getAlgorithm());
            assertEquals(parameterSet.getCiphertextLength(), sent.encapsulation().length);
            SecretKey received = decapsulator.decapsulate(sent.encapsulation());
            assertArrayEquals(sent.key().getEncoded(), received.getEncoded(), algorithm);

            // Sub-range and algorithm name
            KEM.Encapsulated aes = encapsulator.encapsulate(0, 16, "AES");
            SecretKey aesReceived = decapsulator.decapsulate(aes.encapsulation(), 0, 16, "AES");
            assertEquals("AES", aesReceived.getAlgorithm());
            assertArrayEquals(aes.key().getEncoded(), aesReceived.getEncoded());
            assertEquals(16, aesReceived.getEncoded().length);
        }
    }

    @Test
    public void kemKeysWorkWithTheLibraryApiAndViceVersa() throws Exception {
        // JCA keys are also EncapsulationKey/DecapsulationKey, usable with the FIPS203 facade
        ParameterSet parameterSet = ParameterSet.ML_KEM_1024;
        KeyPair keyPair = generate(parameterSet);
        FIPS203 fips203 = MimicloneFIPS203.create(parameterSet);

        var encapsulation = fips203.encapsulate((MLKEMPublicKey) keyPair.getPublic());
        SecretKey viaJca = KEM.getInstance("ML-KEM", PROVIDER).newDecapsulator(keyPair.getPrivate())
                .decapsulate(encapsulation.getCipherText().getBytes());
        assertArrayEquals(encapsulation.getSharedSecretKey().getBytes(), viaJca.getEncoded());

        KEM.Encapsulated sent = KEM.getInstance("ML-KEM", PROVIDER).newEncapsulator(keyPair.getPublic()).encapsulate();
        byte[] viaFacade = fips203.decapsulate((MLKEMPrivateKey) keyPair.getPrivate(), MLKEMCipherText.create(sent.encapsulation())).getBytes();
        assertArrayEquals(sent.key().getEncoded(), viaFacade);
    }

    @Test
    public void kemFollowsTheKemSpiArgumentContract() throws Exception {
        KeyPair keyPair = generate(ParameterSet.ML_KEM_768);
        KEM kem = KEM.getInstance("ML-KEM", PROVIDER);

        assertThrows(InvalidAlgorithmParameterException.class, () -> kem.newEncapsulator(keyPair.getPublic(), new NamedParameterSpec("ML-KEM-768"), null));
        assertThrows(InvalidAlgorithmParameterException.class, () -> kem.newDecapsulator(keyPair.getPrivate(), new NamedParameterSpec("ML-KEM-768")));
        assertThrows(InvalidKeyException.class, () -> kem.newEncapsulator(null));
        assertThrows(InvalidKeyException.class, () -> kem.newDecapsulator(null));

        KEM.Encapsulator encapsulator = kem.newEncapsulator(keyPair.getPublic());
        assertThrows(IndexOutOfBoundsException.class, () -> encapsulator.encapsulate(-1, 16, "AES"));
        assertThrows(IndexOutOfBoundsException.class, () -> encapsulator.encapsulate(0, 33, "AES"));
        assertThrows(IndexOutOfBoundsException.class, () -> encapsulator.encapsulate(17, 16, "AES"));
        assertThrows(NullPointerException.class, () -> encapsulator.encapsulate(0, 16, null));
        assertThrows(UnsupportedOperationException.class, () -> encapsulator.encapsulate(4, 4, "AES"));

        KEM.Decapsulator decapsulator = kem.newDecapsulator(keyPair.getPrivate());
        byte[] c = encapsulator.encapsulate().encapsulation();
        assertThrows(NullPointerException.class, () -> decapsulator.decapsulate(null));
        assertThrows(NullPointerException.class, () -> decapsulator.decapsulate(c, 0, 32, null));
        assertThrows(IndexOutOfBoundsException.class, () -> decapsulator.decapsulate(c, 0, 33, "AES"));
        assertThrows(UnsupportedOperationException.class, () -> decapsulator.decapsulate(c, 8, 8, "AES"));
        assertThrows(DecapsulateException.class, () -> decapsulator.decapsulate(Arrays.copyOf(c, c.length - 1)));
    }

    @Test
    public void tamperedCiphertextGivesImplicitRejectionNotAnException() throws Exception {
        KeyPair keyPair = generate(ParameterSet.ML_KEM_512);
        KEM kem = KEM.getInstance("ML-KEM", PROVIDER);
        KEM.Encapsulated sent = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
        byte[] tampered = sent.encapsulation().clone();
        tampered[0] ^= 0x01;
        SecretKey rejected = kem.newDecapsulator(keyPair.getPrivate()).decapsulate(tampered);
        assertFalse(Arrays.equals(sent.key().getEncoded(), rejected.getEncoded()));
        assertEquals(32, rejected.getEncoded().length);
    }

    @Test
    public void fixedParameterServicesRejectOtherParameterSets() throws Exception {
        KeyPair keyPair768 = generate(ParameterSet.ML_KEM_768);
        KEM kem512 = KEM.getInstance("ML-KEM-512", PROVIDER);
        assertThrows(InvalidKeyException.class, () -> kem512.newEncapsulator(keyPair768.getPublic()));
        assertThrows(InvalidKeyException.class, () -> kem512.newDecapsulator(keyPair768.getPrivate()));
    }

    @Test
    public void nonMlKemKeysAreRejected() throws Exception {
        KeyPair ec = KeyPairGenerator.getInstance("EC").generateKeyPair();
        KEM kem = KEM.getInstance("ML-KEM", PROVIDER);
        assertThrows(InvalidKeyException.class, () -> kem.newEncapsulator(ec.getPublic()));
        assertThrows(InvalidKeyException.class, () -> kem.newDecapsulator(ec.getPrivate()));
    }

    @Test
    public void destroyedKeysCannotBeUsed() throws Exception {
        KeyPair keyPair = generate(ParameterSet.ML_KEM_768);
        KEM kem = KEM.getInstance("ML-KEM", PROVIDER);
        KEM.Encapsulated sent = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
        KEM.Decapsulator decapsulator = kem.newDecapsulator(keyPair.getPrivate());

        keyPair.getPrivate().destroy();
        assertTrue(keyPair.getPrivate().isDestroyed());
        assertThrows(FIPS203Exception.class, () -> keyPair.getPrivate().getEncoded());
        assertThrows(FIPS203Exception.class, () -> ((MLKEMPrivateKey) keyPair.getPrivate()).getBytes());
        // An existing decapsulator references the key, so destroying the key disables it
        assertThrows(DecapsulateException.class, () -> decapsulator.decapsulate(sent.encapsulation()));
        // And new decapsulators refuse it
        assertThrows(InvalidKeyException.class, () -> kem.newDecapsulator(keyPair.getPrivate()));

        ((MLKEMPublicKey) keyPair.getPublic()).destroy();
        assertThrows(InvalidKeyException.class, () -> kem.newEncapsulator(keyPair.getPublic()));
    }

    @Test
    public void encapsulatorAndDecapsulatorAreSafeForConcurrentUse() throws Exception {
        KeyPair keyPair = generate(ParameterSet.ML_KEM_768);
        KEM kem = KEM.getInstance("ML-KEM", PROVIDER);
        KEM.Encapsulator encapsulator = kem.newEncapsulator(keyPair.getPublic());
        KEM.Decapsulator decapsulator = kem.newDecapsulator(keyPair.getPrivate());

        ExecutorService executor = Executors.newFixedThreadPool(8);
        try {
            List<Future<Boolean>> results = new ArrayList<>();
            for (int i = 0; i < 400; i++) {
                results.add(executor.submit(() -> {
                    KEM.Encapsulated sent = encapsulator.encapsulate();
                    return Arrays.equals(sent.key().getEncoded(), decapsulator.decapsulate(sent.encapsulation()).getEncoded());
                }));
            }
            for (Future<Boolean> result : results) {
                assertTrue(result.get());
            }
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    public void acvpEncapsulationVectorsThroughKem() throws Exception {
        TestPrompt prompt = ProviderTestSupport.loadPrompt("/com/mimiclone/fips203/encaps/mlkem/internalProjection.json");
        int checked = 0;
        for (TestGroup group : prompt.getTestGroups()) {
            if (!"encapsulation".equals(group.getFunction())) {
                continue;
            }
            ParameterSet parameterSet = parameterSet(group.getParameterSet());
            KeyFactory keyFactory = KeyFactory.getInstance(parameterSet.getName(), PROVIDER);
            for (TestCase testCase : group.getTests()) {
                PublicKey publicKey = keyFactory.generatePublic(new MLKEMRawKeySpec(hex(testCase, "ek"), parameterSet));
                KEM.Encapsulated sent = KEM.getInstance("ML-KEM", PROVIDER)
                        .newEncapsulator(publicKey, new ProviderTestSupport.FixedSecureRandom(hex(testCase, "m")))
                        .encapsulate();
                assertArrayEquals(hex(testCase, "c"), sent.encapsulation(), "c tcId " + testCase.getTcId());
                assertArrayEquals(hex(testCase, "k"), sent.key().getEncoded(), "k tcId " + testCase.getTcId());
                checked++;
            }
        }
        assertEquals(75, checked);
    }

    @Test
    public void acvpDecapsulationVectorsThroughKem() throws Exception {
        TestPrompt prompt = ProviderTestSupport.loadPrompt("/com/mimiclone/fips203/decaps/mlkem/internalProjection.json");
        int checked = 0;
        for (TestGroup group : prompt.getTestGroups()) {
            if (!"decapsulation".equals(group.getFunction())) {
                continue;
            }
            ParameterSet parameterSet = parameterSet(group.getParameterSet());
            KeyFactory keyFactory = KeyFactory.getInstance("ML-KEM", PROVIDER);
            for (TestCase testCase : group.getTests()) {
                PrivateKey privateKey = keyFactory.generatePrivate(new MLKEMRawKeySpec(hex(testCase, "dk"), parameterSet));
                SecretKey k = KEM.getInstance("ML-KEM", PROVIDER).newDecapsulator(privateKey).decapsulate(hex(testCase, "c"));
                assertArrayEquals(hex(testCase, "k"), k.getEncoded(), "tcId " + testCase.getTcId() + " (" + testCase.getValues().get("reason") + ")");
                checked++;
            }
        }
        assertEquals(60, checked);
    }
}
