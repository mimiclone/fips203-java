package com.mimiclone.fips203.key.provider;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.key.encode.KeyEncoder;

import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactorySpi;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import static com.mimiclone.CryptoUtils.zero;

/**
 * JCA {@code KeyFactory} for ML-KEM.
 * <p>
 * Supported key specs:
 * <ul>
 *   <li>{@link X509EncodedKeySpec}: RFC 9935 SubjectPublicKeyInfo (public keys).</li>
 *   <li>{@link PKCS8EncodedKeySpec}: RFC 9935 PKCS #8 in the {@code seed}, {@code expandedKey} or
 *       {@code both} form (private keys).</li>
 *   <li>{@link MLKEMRawKeySpec}: raw ek (public), or the raw 64-byte seed or expanded dk (private).</li>
 * </ul>
 * Every imported key is validated (see {@link MLKEMKeys}). An instance registered under a specific parameter
 * set name (e.g. {@code "ML-KEM-768"}) accepts only keys of that parameter set. The instance registered as
 * {@code "ML-KEM"} accepts all three.
 */
public final class MLKEMKeyFactoryProvider extends KeyFactorySpi {

    /** The parameter set this instance is restricted to, or null for the generic {@code "ML-KEM"} service. */
    private final ParameterSet requiredParameterSet;

    public MLKEMKeyFactoryProvider(ParameterSet requiredParameterSet) {
        this.requiredParameterSet = requiredParameterSet;
    }

    @Override
    protected PublicKey engineGeneratePublic(KeySpec keySpec) throws InvalidKeySpecException {
        try {
            MLKEMPublicKey key;
            if (keySpec instanceof X509EncodedKeySpec x509) {
                key = MLKEMKeys.decodePublicKey(x509.getEncoded());
            } else if (keySpec instanceof MLKEMRawKeySpec raw) {
                key = MLKEMKeys.publicKey(rawParameterSet(raw), raw.getEncoded());
            } else {
                throw new InvalidKeySpecException("Unsupported key spec for an ML-KEM public key: " + describe(keySpec));
            }
            MLKEMKeys.requireParameterSet(requiredParameterSet, key.getParameterSet());
            return key;
        } catch (InvalidKeyException e) {
            throw new InvalidKeySpecException(e.getMessage());
        }
    }

    @Override
    protected PrivateKey engineGeneratePrivate(KeySpec keySpec) throws InvalidKeySpecException {
        byte[] material = null;
        try {
            MLKEMPrivateKey key;
            if (keySpec instanceof PKCS8EncodedKeySpec pkcs8) {
                material = pkcs8.getEncoded();
                key = MLKEMKeys.decodePrivateKey(material);
            } else if (keySpec instanceof MLKEMRawKeySpec raw) {
                ParameterSet parameterSet = rawParameterSet(raw);
                material = raw.getEncoded();
                key = material.length == KeyEncoder.SEED_LENGTH
                        ? MLKEMKeys.privateKeyFromSeed(parameterSet, material)
                        : MLKEMKeys.privateKeyFromExpanded(parameterSet, material);
            } else {
                throw new InvalidKeySpecException("Unsupported key spec for an ML-KEM private key: " + describe(keySpec));
            }
            if (requiredParameterSet != null && key.getParameterSet() != requiredParameterSet) {
                key.destroy();
                MLKEMKeys.requireParameterSet(requiredParameterSet, key.getParameterSet());
            }
            return key;
        } catch (InvalidKeyException e) {
            throw new InvalidKeySpecException(e.getMessage());
        } finally {
            // ZERO: the copy of the encoded private key taken from the spec
            if (material != null) {
                zero(material);
            }
        }
    }

    @Override
    protected <T extends KeySpec> T engineGetKeySpec(Key key, Class<T> keySpec) throws InvalidKeySpecException {
        if (keySpec == null) {
            throw new InvalidKeySpecException("Key spec class must not be null");
        }
        try {
            if (key instanceof PublicKey) {
                MLKEMPublicKey publicKey = MLKEMKeys.toPublicKey(key);
                MLKEMKeys.requireParameterSet(requiredParameterSet, publicKey.getParameterSet());
                if (keySpec.isAssignableFrom(X509EncodedKeySpec.class)) {
                    return keySpec.cast(new X509EncodedKeySpec(publicKey.getEncoded()));
                }
                if (keySpec.isAssignableFrom(MLKEMRawKeySpec.class)) {
                    return keySpec.cast(new MLKEMRawKeySpec(publicKey.getBytes(), publicKey.getParameterSet()));
                }
            } else if (key instanceof PrivateKey) {
                MLKEMPrivateKey privateKey = MLKEMKeys.toPrivateKey(key);
                MLKEMKeys.requireParameterSet(requiredParameterSet, privateKey.getParameterSet());
                if (keySpec.isAssignableFrom(PKCS8EncodedKeySpec.class)) {
                    byte[] encoded = privateKey.getEncoded();
                    try {
                        return keySpec.cast(new PKCS8EncodedKeySpec(encoded));
                    } finally {
                        zero(encoded);
                    }
                }
                if (keySpec.isAssignableFrom(MLKEMRawKeySpec.class)) {
                    // The expanded key always exists; the seed only for seed-derived keys
                    byte[] expanded = privateKey.getBytes();
                    try {
                        return keySpec.cast(new MLKEMRawKeySpec(expanded, privateKey.getParameterSet()));
                    } finally {
                        zero(expanded);
                    }
                }
            } else {
                throw new InvalidKeySpecException("Not an ML-KEM key: " + (key == null ? "null" : key.getClass().getName()));
            }
        } catch (InvalidKeyException e) {
            throw new InvalidKeySpecException(e.getMessage());
        }
        throw new InvalidKeySpecException("Unsupported key spec for ML-KEM: " + keySpec.getName());
    }

    @Override
    protected Key engineTranslateKey(Key key) throws InvalidKeyException {
        if (key instanceof PublicKey) {
            MLKEMPublicKey publicKey = MLKEMKeys.toPublicKey(key);
            MLKEMKeys.requireParameterSet(requiredParameterSet, publicKey.getParameterSet());
            return publicKey;
        }
        if (key instanceof PrivateKey) {
            MLKEMPrivateKey privateKey = MLKEMKeys.toPrivateKey(key);
            MLKEMKeys.requireParameterSet(requiredParameterSet, privateKey.getParameterSet());
            return privateKey;
        }
        throw new InvalidKeyException("Not an ML-KEM key: " + (key == null ? "null" : key.getClass().getName()));
    }

    private ParameterSet rawParameterSet(MLKEMRawKeySpec raw) throws InvalidKeyException {
        ParameterSet parameterSet = raw.getParameterSet() != null ? raw.getParameterSet() : requiredParameterSet;
        if (parameterSet == null) {
            throw new InvalidKeyException("A raw ML-KEM key spec must name its parameter set");
        }
        return parameterSet;
    }

    private static String describe(KeySpec keySpec) {
        return keySpec == null ? "null" : keySpec.getClass().getName();
    }
}
