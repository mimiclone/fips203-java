package com.mimiclone.fips203.provider;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.key.encode.DecodedPrivateKey;
import com.mimiclone.fips203.key.encode.KeyEncoder;
import com.mimiclone.fips203.key.encode.KeyEncodingException;
import com.mimiclone.fips203.key.encode.PrivateKeyFormat;
import com.mimiclone.fips203.key.encode.mlkem.MLKEMKeyEncoder;
import com.mimiclone.fips203.key.provider.MLKEMPrivateKey;
import com.mimiclone.fips203.key.provider.MLKEMPublicKey;
import com.mimiclone.fips203.key.provider.MLKEMRawKeySpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

import static com.mimiclone.fips203.provider.ProviderTestSupport.PROVIDER;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The ML-KEM KeyFactory, the JCA key classes and the RFC 9935 encoder. */
public class JcaKeyFactoryTests {

    private static final KeyEncoder ENCODER = MLKEMKeyEncoder.create();

    @BeforeAll
    public static void install() {
        ProviderTestSupport.install();
    }

    private static KeyPair generate(ParameterSet parameterSet) throws Exception {
        return KeyPairGenerator.getInstance(parameterSet.getName(), PROVIDER).generateKeyPair();
    }

    private static byte[] seedOf(KeyPair keyPair) {
        DecodedPrivateKey decoded = ENCODER.decodePrivateKey(keyPair.getPrivate().getEncoded());
        assertEquals(PrivateKeyFormat.SEED, decoded.format());
        return decoded.seed();
    }

    // ---- Round trips ----------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void encodedKeysRoundTrip(ParameterSet parameterSet) throws Exception {
        KeyPair keyPair = generate(parameterSet);
        KeyFactory keyFactory = KeyFactory.getInstance("ML-KEM", PROVIDER);

        PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic().getEncoded()));
        PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(keyPair.getPrivate().getEncoded()));

        assertEquals(keyPair.getPublic(), publicKey);
        assertEquals(keyPair.getPublic().hashCode(), publicKey.hashCode());
        assertEquals(keyPair.getPrivate(), privateKey);
        assertArrayEquals(keyPair.getPrivate().getEncoded(), privateKey.getEncoded());
        assertTrue(((MLKEMPrivateKey) privateKey).hasSeed());
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void allThreePrivateKeyFormsAreReadAndWrittenAsAppropriate(ParameterSet parameterSet) throws Exception {
        KeyPair keyPair = generate(parameterSet);
        byte[] seed = seedOf(keyPair);
        byte[] expanded = ((MLKEMPrivateKey) keyPair.getPrivate()).getBytes();
        KeyFactory keyFactory = KeyFactory.getInstance(parameterSet.getName(), PROVIDER);

        for (PrivateKeyFormat format : PrivateKeyFormat.values()) {
            byte[] encoded = ENCODER.encodePrivateKey(parameterSet, format, seed, expanded);
            MLKEMPrivateKey imported = (MLKEMPrivateKey) keyFactory.generatePrivate(new PKCS8EncodedKeySpec(encoded));
            assertArrayEquals(expanded, imported.getBytes(), format.name());
            assertEquals(keyPair.getPrivate(), imported, format.name());
            // Keys with a seed write the seed form; keys from the expanded form alone write the expandedKey form
            PrivateKeyFormat expectedOutput = format == PrivateKeyFormat.EXPANDED_KEY ? PrivateKeyFormat.EXPANDED_KEY : PrivateKeyFormat.SEED;
            assertEquals(expectedOutput, ENCODER.decodePrivateKey(imported.getEncoded()).format(), format.name());
        }
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void rawKeySpecsRoundTrip(ParameterSet parameterSet) throws Exception {
        KeyPair keyPair = generate(parameterSet);
        KeyFactory keyFactory = KeyFactory.getInstance("ML-KEM", PROVIDER);

        MLKEMRawKeySpec rawPublic = keyFactory.getKeySpec(keyPair.getPublic(), MLKEMRawKeySpec.class);
        assertEquals("RAW", rawPublic.getFormat());
        assertEquals(parameterSet, rawPublic.getParameterSet());
        assertEquals(keyPair.getPublic(), keyFactory.generatePublic(rawPublic));

        MLKEMRawKeySpec rawPrivate = keyFactory.getKeySpec(keyPair.getPrivate(), MLKEMRawKeySpec.class);
        assertEquals(parameterSet.getDecapsulationKeyLength(), rawPrivate.getEncoded().length);
        assertEquals(keyPair.getPrivate(), keyFactory.generatePrivate(rawPrivate));

        // A raw 64-byte seed is also accepted for private keys
        MLKEMPrivateKey fromSeed = (MLKEMPrivateKey) keyFactory.generatePrivate(new MLKEMRawKeySpec(seedOf(keyPair), parameterSet));
        assertEquals(keyPair.getPrivate(), fromSeed);
        assertTrue(fromSeed.hasSeed());

        // Encoded specs are available through getKeySpec as well
        assertArrayEquals(keyPair.getPublic().getEncoded(), keyFactory.getKeySpec(keyPair.getPublic(), X509EncodedKeySpec.class).getEncoded());
        assertArrayEquals(keyPair.getPrivate().getEncoded(), keyFactory.getKeySpec(keyPair.getPrivate(), PKCS8EncodedKeySpec.class).getEncoded());
    }

    @Test
    public void translateKeyReturnsMimicloneKeysUnchanged() throws Exception {
        KeyPair keyPair = generate(ParameterSet.ML_KEM_768);
        KeyFactory keyFactory = KeyFactory.getInstance("ML-KEM", PROVIDER);
        assertSame(keyPair.getPublic(), keyFactory.translateKey(keyPair.getPublic()));
        assertSame(keyPair.getPrivate(), keyFactory.translateKey(keyPair.getPrivate()));
    }

    @Test
    public void foreignEncodedKeysAreTranslated() throws Exception {
        // A key object from "another provider", represented only by its standard encoding
        KeyPair keyPair = generate(ParameterSet.ML_KEM_512);
        byte[] x509 = keyPair.getPublic().getEncoded();
        PublicKey foreign = new PublicKey() {
            public String getAlgorithm() { return "ML-KEM"; }
            public String getFormat() { return "X.509"; }
            public byte[] getEncoded() { return x509.clone(); }
        };
        Key translated = KeyFactory.getInstance("ML-KEM", PROVIDER).translateKey(foreign);
        assertInstanceOf(MLKEMPublicKey.class, translated);
        assertEquals(keyPair.getPublic(), translated);
    }

    @Test
    public void keysSerializeAsStandardKeyReps() throws Exception {
        KeyPair keyPair = generate(ParameterSet.ML_KEM_1024);
        for (Key key : new Key[] {keyPair.getPublic(), keyPair.getPrivate()}) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
                out.writeObject(key);
            }
            Key restored;
            try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
                restored = (Key) in.readObject();
            }
            // KeyRep resolves through KeyFactory.getInstance("ML-KEM"), which may pick another provider (SunJCE on
            // JDK 24+), so compare the standard encodings
            assertEquals(key.getAlgorithm(), restored.getAlgorithm());
            assertArrayEquals(key.getEncoded(), restored.getEncoded());
        }
    }

    // ---- Rejections -----------------------------------------------------------------------------------

    @Test
    public void fixedParameterFactoriesRejectOtherParameterSets() throws Exception {
        KeyPair keyPair = generate(ParameterSet.ML_KEM_768);
        KeyFactory keyFactory = KeyFactory.getInstance("ML-KEM-512", PROVIDER);
        assertThrows(InvalidKeySpecException.class, () -> keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic().getEncoded())));
        assertThrows(InvalidKeySpecException.class, () -> keyFactory.generatePrivate(new PKCS8EncodedKeySpec(keyPair.getPrivate().getEncoded())));
        assertThrows(InvalidKeyException.class, () -> keyFactory.translateKey(keyPair.getPublic()));
    }

    @Test
    public void inconsistentBothFormIsRejected() throws Exception {
        ParameterSet parameterSet = ParameterSet.ML_KEM_768;
        KeyPair a = generate(parameterSet);
        KeyPair b = generate(parameterSet);
        byte[] mismatched = ENCODER.encodePrivateKey(parameterSet, PrivateKeyFormat.BOTH, seedOf(a), ((MLKEMPrivateKey) b.getPrivate()).getBytes());
        InvalidKeySpecException e = assertThrows(InvalidKeySpecException.class,
                () -> KeyFactory.getInstance("ML-KEM", PROVIDER).generatePrivate(new PKCS8EncodedKeySpec(mismatched)));
        assertTrue(e.getMessage().contains("inconsistent"), e.getMessage());
    }

    @Test
    public void importedKeysAreValidated() throws Exception {
        ParameterSet parameterSet = ParameterSet.ML_KEM_768;
        KeyPair keyPair = generate(parameterSet);
        KeyFactory keyFactory = KeyFactory.getInstance("ML-KEM", PROVIDER);

        // Section 7.2 modulus check on public keys: first coefficient set to 4095
        byte[] ek = ((MLKEMPublicKey) keyPair.getPublic()).getBytes();
        ek[0] = (byte) 0xFF;
        ek[1] |= 0x0F;
        assertThrows(InvalidKeySpecException.class, () -> keyFactory.generatePublic(new MLKEMRawKeySpec(ek, parameterSet)));
        byte[] badX509 = ENCODER.encodePublicKey(parameterSet, ek);
        assertThrows(InvalidKeySpecException.class, () -> keyFactory.generatePublic(new X509EncodedKeySpec(badX509)));

        // Section 7.3 hash check on expanded private keys
        byte[] dk = ((MLKEMPrivateKey) keyPair.getPrivate()).getBytes();
        dk[768 * parameterSet.getK() + 32] ^= 0x01;
        assertThrows(InvalidKeySpecException.class, () -> keyFactory.generatePrivate(new MLKEMRawKeySpec(dk, parameterSet)));

        // Wrong-length raw keys, null raw keys, unsupported specs
        assertThrows(InvalidKeySpecException.class, () -> keyFactory.generatePublic(new MLKEMRawKeySpec(new byte[10], parameterSet)));
        assertThrows(InvalidKeySpecException.class, () -> keyFactory.generatePrivate(new MLKEMRawKeySpec(null, parameterSet)));
        assertThrows(InvalidKeySpecException.class, () -> keyFactory.generatePublic(new MLKEMRawKeySpec(ek, null)));
        assertThrows(InvalidKeySpecException.class, () -> keyFactory.generatePublic(new RSAPublicKeySpec(java.math.BigInteger.ONE, java.math.BigInteger.ONE)));
        assertThrows(InvalidKeySpecException.class, () -> keyFactory.generatePublic(null));
    }

    @Test
    public void privateKeysCompareInConstantTimeAndHideTheirHash() throws Exception {
        KeyPair a = generate(ParameterSet.ML_KEM_512);
        KeyPair b = generate(ParameterSet.ML_KEM_512);
        assertNotEquals(a.getPrivate(), b.getPrivate());
        assertEquals(a.getPrivate().hashCode(), b.getPrivate().hashCode()); // derived from the parameter set only
        assertFalse(a.getPrivate().toString().contains(HexFormat.of().formatHex(((MLKEMPrivateKey) a.getPrivate()).getBytes(), 0, 8)));
    }

    // ---- Encoder strictness ---------------------------------------------------------------------------

    @Test
    public void encoderRejectsMalformedDer() throws Exception {
        KeyPair keyPair = generate(ParameterSet.ML_KEM_768);
        byte[] spki = keyPair.getPublic().getEncoded();
        byte[] pkcs8 = keyPair.getPrivate().getEncoded();

        // Truncated and trailing data
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePublicKey(Arrays.copyOf(spki, spki.length - 1)));
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePublicKey(Arrays.copyOf(spki, spki.length + 1)));
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePrivateKey(Arrays.copyOf(pkcs8, pkcs8.length - 1)));

        // Algorithm identifier with parameters present (NULL), which RFC 9935 forbids
        byte[] withNullParams = HexFormat.of().parseHex(
                "30820334300d06096086480165030404010500" + "03820321" + "00" + "00".repeat(800));
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePublicKey(withNullParams));

        // Wrong OID (id-ecPublicKey 1.2.840.10045.2.1)
        byte[] wrongOid = spki.clone();
        byte[] ecOid = HexFormat.of().parseHex("2a8648ce3d0201");
        byte[] mlkemOidHeader = HexFormat.of().parseHex("0609608648016503040402");
        int at = indexOf(wrongOid, mlkemOidHeader);
        assertTrue(at > 0);
        byte[] replaced = new byte[wrongOid.length - 2];
        System.arraycopy(wrongOid, 0, replaced, 0, at);
        replaced[at] = 0x06;
        replaced[at + 1] = 0x07;
        System.arraycopy(ecOid, 0, replaced, at + 2, ecOid.length);
        System.arraycopy(wrongOid, at + mlkemOidHeader.length, replaced, at + 2 + ecOid.length, wrongOid.length - at - mlkemOidHeader.length);
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePublicKey(replaced));

        // Non-minimal length (0x81 0x05 instead of 0x05) and indefinite length (BER only)
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePublicKey(HexFormat.of().parseHex("30810500")));
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePublicKey(HexFormat.of().parseHex("30800000")));

        // Non-zero unused bits in the BIT STRING
        byte[] unusedBits = spki.clone();
        unusedBits[indexOf(unusedBits, HexFormat.of().parseHex("038204a100")) + 4] = 0x01;
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePublicKey(unusedBits));

        // Unsupported version
        byte[] badVersion = pkcs8.clone();
        badVersion[indexOf(badVersion, HexFormat.of().parseHex("020100"))+2] = 0x02;
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePrivateKey(badVersion));

        // Null inputs
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePublicKey(null));
        assertThrows(KeyEncodingException.class, () -> ENCODER.decodePrivateKey(null));
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
