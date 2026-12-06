package com.mimiclone.fips203.provider;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.key.encode.DecodedPrivateKey;
import com.mimiclone.fips203.key.encode.KeyEncoder;
import com.mimiclone.fips203.key.encode.PrivateKeyFormat;
import com.mimiclone.fips203.key.encode.mlkem.MLKEMKeyEncoder;
import com.mimiclone.fips203.key.provider.MLKEMPrivateKey;
import com.mimiclone.fips203.key.provider.MLKEMPublicKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import javax.crypto.KEM;
import javax.crypto.SecretKey;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import static com.mimiclone.fips203.provider.ProviderTestSupport.PROVIDER;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Interoperability with the JDK's built-in ML-KEM (SunJCE, JDK 24+). Skipped automatically on older JDKs. Run
 * the test suite on JDK 25 to exercise it.
 */
public class SunJceInteropTests {

    private static final String SUN = "SunJCE";
    private static final KeyEncoder ENCODER = MLKEMKeyEncoder.create();

    @BeforeAll
    public static void setUp() {
        assumeTrue(ProviderTestSupport.sunJceHasMlKem(), "SunJCE has no ML-KEM on this JDK (needs JDK 24+)");
        ProviderTestSupport.install();
    }

    private static void assertSameSecret(SecretKey expected, SecretKey actual) {
        assertArrayEquals(expected.getEncoded(), actual.getEncoded());
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void kemOperationsInteroperateInBothDirections(ParameterSet parameterSet) throws Exception {
        for (String keyProvider : new String[] {PROVIDER, SUN}) {
            KeyPair keyPair = KeyPairGenerator.getInstance(parameterSet.getName(), keyProvider).generateKeyPair();

            // Mimiclone encapsulates, SunJCE decapsulates
            KEM.Encapsulated ours = KEM.getInstance("ML-KEM", PROVIDER).newEncapsulator(keyPair.getPublic()).encapsulate();
            assertSameSecret(ours.key(), KEM.getInstance("ML-KEM", SUN).newDecapsulator(keyPair.getPrivate()).decapsulate(ours.encapsulation()));

            // SunJCE encapsulates, Mimiclone decapsulates
            KEM.Encapsulated theirs = KEM.getInstance("ML-KEM", SUN).newEncapsulator(keyPair.getPublic()).encapsulate();
            assertSameSecret(theirs.key(), KEM.getInstance("ML-KEM", PROVIDER).newDecapsulator(keyPair.getPrivate()).decapsulate(theirs.encapsulation()));

            // Implicit rejection agrees too: a tampered ciphertext yields the same K-bar from both
            byte[] tampered = ours.encapsulation().clone();
            tampered[tampered.length - 1] ^= 0x01;
            assertSameSecret(KEM.getInstance("ML-KEM", SUN).newDecapsulator(keyPair.getPrivate()).decapsulate(tampered),
                    KEM.getInstance("ML-KEM", PROVIDER).newDecapsulator(keyPair.getPrivate()).decapsulate(tampered));
        }
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void sunJceKeysImportIntoMimicloneWithIdenticalEncodings(ParameterSet parameterSet) throws Exception {
        KeyPair sun = KeyPairGenerator.getInstance(parameterSet.getName(), SUN).generateKeyPair();
        KeyFactory ours = KeyFactory.getInstance("ML-KEM", PROVIDER);

        PublicKey publicKey = ours.generatePublic(new X509EncodedKeySpec(sun.getPublic().getEncoded()));
        PrivateKey privateKey = ours.generatePrivate(new PKCS8EncodedKeySpec(sun.getPrivate().getEncoded()));
        assertInstanceOf(MLKEMPublicKey.class, publicKey);
        assertInstanceOf(MLKEMPrivateKey.class, privateKey);

        // Re-encoding reproduces SunJCE's bytes exactly (public X.509, and the private key in whatever form
        // SunJCE wrote: seed on current JDK 25)
        assertArrayEquals(sun.getPublic().getEncoded(), publicKey.getEncoded());
        assertArrayEquals(sun.getPrivate().getEncoded(), privateKey.getEncoded());

        // translateKey does the same directly from the SunJCE key objects
        assertArrayEquals(sun.getPublic().getEncoded(), ours.translateKey(sun.getPublic()).getEncoded());
        assertArrayEquals(sun.getPrivate().getEncoded(), ours.translateKey(sun.getPrivate()).getEncoded());
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void everyMimiclonePrivateKeyFormIsReadableBySunJce(ParameterSet parameterSet) throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance(parameterSet.getName(), PROVIDER).generateKeyPair();
        DecodedPrivateKey decoded = ENCODER.decodePrivateKey(keyPair.getPrivate().getEncoded());
        byte[] seed = decoded.seed();
        byte[] expanded = ((MLKEMPrivateKey) keyPair.getPrivate()).getBytes();

        KeyFactory sunFactory = KeyFactory.getInstance("ML-KEM", SUN);
        PublicKey sunPublic = sunFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic().getEncoded()));
        KEM.Encapsulated sent = KEM.getInstance("ML-KEM", SUN).newEncapsulator(sunPublic).encapsulate();

        for (PrivateKeyFormat format : PrivateKeyFormat.values()) {
            byte[] pkcs8 = ENCODER.encodePrivateKey(parameterSet, format, seed, expanded);
            PrivateKey sunPrivate = sunFactory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            assertSameSecret(sent.key(), KEM.getInstance("ML-KEM", SUN).newDecapsulator(sunPrivate).decapsulate(sent.encapsulation()));
        }
    }
}
