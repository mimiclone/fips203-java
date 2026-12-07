package com.mimiclone.fips203.key.provider;

import com.mimiclone.ConstantTime;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.key.encode.DecodedPrivateKey;
import com.mimiclone.fips203.key.encode.DecodedPublicKey;
import com.mimiclone.fips203.key.encode.KeyEncoder;
import com.mimiclone.fips203.key.encode.KeyEncodingException;
import com.mimiclone.fips203.key.encode.mlkem.MLKEMKeyEncoder;
import com.mimiclone.fips203.key.gen.KeyPairGenerationException;
import com.mimiclone.fips203.key.gen.mlkem.MLKEMKeyPairGenerator;
import com.mimiclone.fips203.validate.InputValidationException;
import com.mimiclone.fips203.validate.mlkem.MLKEMInputValidator;
import com.mimiclone.secure.SecretSegment;
import com.mimiclone.secure.Wipe;

import java.lang.foreign.MemorySegment;
import java.security.*;


/**
 * The one place where {@link MLKEMPublicKey} and {@link MLKEMPrivateKey} instances are built. Every key is
 * validated before construction:
 * <ul>
 *   <li>Public keys pass the FIPS 203 Section 7.2 checks (length and modulus).</li>
 *   <li>Private keys from a seed are expanded with ML-KEM.KeyGen_internal, so they are consistent by
 *       construction.</li>
 *   <li>Private keys in expanded form pass the Section 7.3 checks (length and embedded hash).</li>
 *   <li>Private keys in the {@code both} form are expanded from the seed, and must match the supplied
 *       expanded key (RFC 9935 Section 8, private key consistency).</li>
 * </ul>
 * Used by the Mimiclone {@code KeyFactory}, {@code KeyPairGenerator} and {@code KEM} implementations. Methods
 * throw the JCA {@link InvalidKeyException}. Callers whose SPI contract names a different exception (such as
 * {@code InvalidKeySpecException}) translate it.
 */
public final class MLKEMKeys {

    private MLKEMKeys() {
    }

    // ---- Construction from raw material ---------------------------------------------------------------

    /**
     * Builds a public key from a raw encapsulation key, after the Section 7.2 checks.
     *
     * @param encapsulationKey the raw ek (copied)
     */
    public static MLKEMPublicKey publicKey(ParameterSet parameterSet, byte[] encapsulationKey) throws InvalidKeyException {
        requireParameterSet(parameterSet);
        if (encapsulationKey == null) {
            throw new InvalidKeyException("Encapsulation Key must not be null");
        }
        try {
            MLKEMInputValidator.create(parameterSet).checkEncapsulationKey(MemorySegment.ofArray(encapsulationKey));
        } catch (InputValidationException e) {
            throw new InvalidKeyException(e.getMessage());
        }
        return new MLKEMPublicKey(parameterSet, encapsulationKey.clone());
    }

    /**
     * Derives a key pair from a 64-byte seed d || z with ML-KEM.KeyGen_internal (FIPS 203 Algorithm 16). The
     * private key keeps a copy of the seed.
     *
     * @param seed the seed d || z (copied, not modified)
     */
    public static KeyPair keyPairFromSeed(ParameterSet parameterSet, byte[] seed) throws InvalidKeyException {
        if (seed == null) {
            throw new InvalidKeyException("Seed must be %d bytes".formatted(KeyEncoder.SEED_LENGTH));
        }
        return keyPairFromSeed(parameterSet, MemorySegment.ofArray(seed));
    }

    /**
     * Derives a key pair from a 64-byte seed d || z with ML-KEM.KeyGen_internal (FIPS 203 Algorithm 16). The
     * private key keeps a copy of the seed. Both the seed copy and the expanded key are held in native memory owned
     * by the private key; no heap copy of either is made.
     *
     * @param seed the seed d || z (copied, not modified)
     */
    public static KeyPair keyPairFromSeed(ParameterSet parameterSet, MemorySegment seed) throws InvalidKeyException {
        requireParameterSet(parameterSet);
        if (seed == null || seed.byteSize() != KeyEncoder.SEED_LENGTH) {
            throw new InvalidKeyException("Seed must be %d bytes".formatted(KeyEncoder.SEED_LENGTH));
        }

        com.mimiclone.fips203.key.KeyPair expanded = null;
        try {
            expanded = MLKEMKeyPairGenerator.create(parameterSet).generateKeyPair(seed.asSlice(0, 32), seed.asSlice(32, 32));
            MLKEMPublicKey publicKey = new MLKEMPublicKey(parameterSet, expanded.getEncapsulationKey().getBytes());
            MLKEMPrivateKey privateKey = new MLKEMPrivateKey(
                    parameterSet,
                    SecretSegment.copyOf(expanded.getDecapsulationKey().asReadOnlySegment()),  // native to native
                    SecretSegment.copyOf(seed));
            return new KeyPair(publicKey, privateKey);
        } catch (KeyPairGenerationException e) {
            throw new InvalidKeyException(e.getMessage());
        } finally {
            // The intermediate library keys: the private key holds its own copies
            if (expanded != null) {
                expanded.close();
            }
        }
    }

    /**
     * Builds a private key from a 64-byte seed d || z. The private key keeps a copy of the seed.
     */
    public static MLKEMPrivateKey privateKeyFromSeed(ParameterSet parameterSet, byte[] seed) throws InvalidKeyException {
        KeyPair keyPair = keyPairFromSeed(parameterSet, seed);
        ((MLKEMPublicKey) keyPair.getPublic()).destroy();
        return (MLKEMPrivateKey) keyPair.getPrivate();
    }

    /**
     * Builds a private key from an expanded decapsulation key, after the Section 7.3 checks. The key holds no
     * seed, so it encodes in the {@code expandedKey} form.
     *
     * @param expandedKey the decapsulation key dk (copied into native memory owned by the key)
     */
    public static MLKEMPrivateKey privateKeyFromExpanded(ParameterSet parameterSet, byte[] expandedKey) throws InvalidKeyException {
        requireParameterSet(parameterSet);
        if (expandedKey == null) {
            throw new InvalidKeyException("Decapsulation Key must not be null");
        }
        try {
            MLKEMInputValidator.create(parameterSet).checkDecapsulationKey(MemorySegment.ofArray(expandedKey));
        } catch (InputValidationException e) {
            throw new InvalidKeyException(e.getMessage());
        }
        return new MLKEMPrivateKey(parameterSet, SecretSegment.copyOf(expandedKey), null);
    }

    /**
     * Builds a private key from both a seed and an expanded key, which must be consistent. The expanded key is
     * re-derived from the seed and compared in constant time.
     */
    public static MLKEMPrivateKey privateKeyFromBoth(ParameterSet parameterSet, byte[] seed, byte[] expandedKey) throws InvalidKeyException {
        MLKEMPrivateKey fromSeed = privateKeyFromSeed(parameterSet, seed);
        MemorySegment derived = fromSeed.asReadOnlySegment();
        // Lengths are public; only the contents are compared in constant time
        if (expandedKey == null || expandedKey.length != derived.byteSize()
                || !ConstantTime.areEqual(derived, MemorySegment.ofArray(expandedKey))) {
            fromSeed.destroy();
            throw new InvalidKeyException("Seed and expanded key are inconsistent");
        }
        return fromSeed;
    }

    // ---- Construction from standard encodings ---------------------------------------------------------

    /** Decodes and validates an RFC 9935 X.509 SubjectPublicKeyInfo. */
    public static MLKEMPublicKey decodePublicKey(byte[] subjectPublicKeyInfo) throws InvalidKeyException {
        DecodedPublicKey decoded;
        try {
            decoded = MLKEMKeyEncoder.create().decodePublicKey(subjectPublicKeyInfo);
        } catch (KeyEncodingException e) {
            throw new InvalidKeyException(e.getMessage());
        }
        return publicKey(decoded.parameterSet(), decoded.encapsulationKey());
    }

    /** Decodes and validates an RFC 9935 PKCS #8 private key in any of the three CHOICE forms. */
    public static MLKEMPrivateKey decodePrivateKey(byte[] privateKeyInfo) throws InvalidKeyException {
        DecodedPrivateKey decoded;
        try {
            decoded = MLKEMKeyEncoder.create().decodePrivateKey(privateKeyInfo);
        } catch (KeyEncodingException e) {
            throw new InvalidKeyException(e.getMessage());
        }
        try {
            return switch (decoded.format()) {
                case SEED -> privateKeyFromSeed(decoded.parameterSet(), decoded.seed());
                case EXPANDED_KEY -> privateKeyFromExpanded(decoded.parameterSet(), decoded.expandedKey());
                case BOTH -> privateKeyFromBoth(decoded.parameterSet(), decoded.seed(), decoded.expandedKey());
            };
        } finally {
            // ZERO: the decoded copies (the key holds its own)
            Wipe.wipe(decoded.seed());
            Wipe.wipe(decoded.expandedKey());
        }
    }

    // ---- Translation of arbitrary JCA keys ------------------------------------------------------------

    /**
     * Returns {@code key} as an {@link MLKEMPublicKey}. Mimiclone keys are returned as they are. Any other ML-KEM
     * public key, for example one from SunJCE, is translated through its X.509 encoding.
     */
    public static MLKEMPublicKey toPublicKey(Key key) throws InvalidKeyException {
        if (key instanceof MLKEMPublicKey mlkemKey) {
            if (mlkemKey.isDestroyed()) {
                throw new InvalidKeyException("Encapsulation Key has been destroyed");
            }
            return mlkemKey;
        }
        if (!(key instanceof PublicKey) || !"X.509".equalsIgnoreCase(key.getFormat())) {
            throw new InvalidKeyException("Not an ML-KEM public key with an X.509 encoding: " + describe(key));
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null) {
            throw new InvalidKeyException("Public key does not provide an encoding: " + describe(key));
        }
        return decodePublicKey(encoded);
    }

    /**
     * Returns {@code key} as an {@link MLKEMPrivateKey}. Mimiclone keys are returned as they are. Any other ML-KEM
     * private key, for example one from SunJCE, is translated through its PKCS #8 encoding.
     */
    public static MLKEMPrivateKey toPrivateKey(Key key) throws InvalidKeyException {
        if (key instanceof MLKEMPrivateKey mlkemKey) {
            if (mlkemKey.isDestroyed()) {
                throw new InvalidKeyException("Decapsulation Key has been destroyed");
            }
            return mlkemKey;
        }
        if (!(key instanceof PrivateKey) || !"PKCS#8".equalsIgnoreCase(key.getFormat())) {
            throw new InvalidKeyException("Not an ML-KEM private key with a PKCS#8 encoding: " + describe(key));
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null) {
            throw new InvalidKeyException("Private key does not provide an encoding: " + describe(key));
        }
        try {
            return decodePrivateKey(encoded);
        } finally {
            Wipe.wipe(encoded);
        }
    }

    // ---- Helpers --------------------------------------------------------------------------------------

    /**
     * Checks that {@code actual} matches the parameter set a fixed-parameter service requires ({@code required}
     * null means any parameter set is accepted).
     */
    public static void requireParameterSet(ParameterSet required, ParameterSet actual) throws InvalidKeyException {
        if (required != null && required != actual) {
            throw new InvalidKeyException("Unsupported parameter set name: %s (expected %s)".formatted(
                    actual.getName(), required.getName()));
        }
    }

    private static void requireParameterSet(ParameterSet parameterSet) throws InvalidKeyException {
        if (parameterSet == null) {
            throw new InvalidKeyException("Parameter Set must not be null");
        }
    }

    private static String describe(Key key) {
        return key == null ? "null" : key.getClass().getName() + " (" + key.getAlgorithm() + ", " + key.getFormat() + ")";
    }
}
