package com.mimiclone.fips203.key.provider;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.key.EncapsulationKey;
import com.mimiclone.fips203.key.encode.KeyEncodingException;
import com.mimiclone.fips203.key.encode.mlkem.MLKEMKeyEncoder;

import java.io.Serial;
import java.security.KeyRep;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;

/**
 * An ML-KEM encapsulation key as a JCA {@link PublicKey}.
 * <p>
 * It is also an {@link EncapsulationKey}, so it can be passed directly to
 * {@link com.mimiclone.fips203.FIPS203#encapsulate}. Instances are created by the Mimiclone
 * {@code KeyPairGenerator} and {@code KeyFactory} (see {@link MLKEMKeys}), which validate the key before
 * constructing it.
 * <p>
 * Like the JDK's ML-KEM keys, {@link #getAlgorithm()} returns {@code "ML-KEM"} for every parameter set.
 * {@link #getParams()} or {@link #getParameterSet()} identify the parameter set. {@link #getEncoded()}
 * returns the RFC 9935 X.509 SubjectPublicKeyInfo.
 */
public final class MLKEMPublicKey implements PublicKey, EncapsulationKey {

    @Serial
    private static final long serialVersionUID = 1L;

    /** The JCA algorithm name reported by ML-KEM keys. */
    public static final String ALGORITHM = "ML-KEM";

    private final ParameterSet parameterSet;
    private final byte[] encapsulationKey;
    private volatile boolean destroyed;

    /** Package-private: callers go through {@link MLKEMKeys}, which validates first. Takes ownership of {@code ek}. */
    MLKEMPublicKey(ParameterSet parameterSet, byte[] encapsulationKey) {
        this.parameterSet = parameterSet;
        this.encapsulationKey = encapsulationKey;
    }

    public ParameterSet getParameterSet() {
        return parameterSet;
    }

    /**
     * The parameter set as a {@link NamedParameterSpec} (e.g. {@code "ML-KEM-768"}). On JDK 22 and later this
     * implements {@code java.security.AsymmetricKey.getParams()}.
     */
    public NamedParameterSpec getParams() {
        return new NamedParameterSpec(parameterSet.getName());
    }

    @Override
    public String getAlgorithm() {
        return ALGORITHM;
    }

    @Override
    public String getFormat() {
        return "X.509";
    }

    /**
     * @return the RFC 9935 DER X.509 SubjectPublicKeyInfo encoding
     * @throws FIPS203Exception if the key has been destroyed
     */
    @Override
    public byte[] getEncoded() {
        checkNotDestroyed();
        try {
            return MLKEMKeyEncoder.create().encodePublicKey(parameterSet, encapsulationKey);
        } catch (KeyEncodingException e) {
            throw new FIPS203Exception(e.getMessage());
        }
    }

    /**
     * @return a copy of the raw FIPS 203 encapsulation key ek
     * @throws FIPS203Exception if the key has been destroyed
     */
    @Override
    public byte[] getBytes() {
        checkNotDestroyed();
        return encapsulationKey.clone();
    }

    @Override
    public void destroy() {
        Arrays.fill(encapsulationKey, (byte) 0);
        destroyed = true;
    }

    public boolean isDestroyed() {
        return destroyed;
    }

    private void checkNotDestroyed() {
        if (destroyed) {
            throw new FIPS203Exception("Encapsulation Key has been destroyed");
        }
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof MLKEMPublicKey that
                && parameterSet == that.parameterSet
                && Arrays.equals(encapsulationKey, that.encapsulationKey);
    }

    @Override
    public int hashCode() {
        return 31 * parameterSet.hashCode() + Arrays.hashCode(encapsulationKey);
    }

    @Override
    public String toString() {
        return "MLKEMPublicKey[" + parameterSet.getName() + "]";
    }

    /** Serializes as a standard {@link KeyRep} (X.509), resolved through {@code KeyFactory.getInstance("ML-KEM")}. */
    @Serial
    private Object writeReplace() {
        return new KeyRep(KeyRep.Type.PUBLIC, ALGORITHM, getFormat(), getEncoded());
    }
}
