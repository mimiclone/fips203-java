package com.mimiclone.fips203.key.provider;

import com.mimiclone.ConstantTime;
import com.mimiclone.secure.SecretSegment;

import javax.crypto.SecretKey;
import java.io.Serial;
import java.lang.foreign.MemorySegment;
import java.security.KeyRep;
import java.util.Locale;
import java.util.Objects;

/**
 * The {@link SecretKey} returned by the Mimiclone {@code KEM}: a shared secret (or the range of it the caller
 * asked for) labelled with the caller's algorithm name.
 * <p>
 * The key bytes are held in native memory owned by the key ({@link SecretSegment}), never on the Java heap.
 * {@link #getEncoded()} returns a new heap array, as the JCA requires; ciphers call it when they are initialised,
 * so pass the key straight to {@code Cipher.init} and destroy it afterwards. {@link #copyTo(MemorySegment)} and
 * {@link #asReadOnlySegment()} give access without a heap copy.
 * <p>
 * {@link #destroy()} wipes and frees the key; afterwards {@code getEncoded()} throws {@link IllegalStateException}.
 * Serialization writes a {@link KeyRep} in {@code RAW} form, which deserializes as a
 * {@link javax.crypto.spec.SecretKeySpec}.
 */
public final class MLKEMSecretKey implements SecretKey {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String algorithm;
    private final transient SecretSegment key;

    private MLKEMSecretKey(String algorithm, SecretSegment key) {
        this.algorithm = algorithm;
        this.key = key;
    }

    /**
     * A key holding a copy of {@code keyBytes}, labelled {@code algorithm}. The segment is not kept or modified.
     *
     * @throws NullPointerException     if an argument is null
     * @throws IllegalArgumentException if {@code algorithm} or {@code keyBytes} is empty
     */
    public static MLKEMSecretKey create(String algorithm, MemorySegment keyBytes) {
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(keyBytes, "keyBytes");
        if (algorithm.isEmpty() || keyBytes.byteSize() == 0) {
            throw new IllegalArgumentException("Algorithm and key must not be empty");
        }
        return new MLKEMSecretKey(algorithm, SecretSegment.copyOf(keyBytes));
    }

    @Override
    public String getAlgorithm() {
        return algorithm;
    }

    @Override
    public String getFormat() {
        return "RAW";
    }

    /**
     * A copy of the key bytes in a new heap array (the JCA's {@code RAW} encoding).
     *
     * @throws IllegalStateException if the key has been destroyed
     */
    @Override
    public byte[] getEncoded() {
        return key.toByteArray();
    }

    /** The length of the key in bytes. */
    public int length() {
        return (int) key.byteSize();
    }

    /**
     * Copies the key into {@code destination}, which must be exactly {@link #length()} bytes long.
     *
     * @throws IllegalArgumentException if {@code destination} is the wrong length
     * @throws IllegalStateException    if the key has been destroyed
     */
    public void copyTo(MemorySegment destination) {
        key.copyTo(destination);
    }

    /**
     * A read-only view of the key's native memory (no copy), valid until the key is destroyed.
     *
     * @throws IllegalStateException if the key has been destroyed
     */
    public MemorySegment asReadOnlySegment() {
        return key.readOnlyView();
    }

    /** Wipes and frees the key. Safe to call more than once, from any thread. */
    @Override
    public void destroy() {
        key.destroy();
    }

    @Override
    public boolean isDestroyed() {
        return key.isDestroyed();
    }

    /**
     * Equal to another live {@code MLKEMSecretKey} with the same algorithm (ignoring case) and the same bytes,
     * compared in constant time.
     */
    @Override
    public boolean equals(Object other) {
        if (!(other instanceof MLKEMSecretKey that) || !algorithm.equalsIgnoreCase(that.algorithm)) {
            return false;
        }
        try {
            return key.byteSize() == that.key.byteSize()
                    && ConstantTime.areEqual(key.readOnlyView(), that.key.readOnlyView());
        } catch (IllegalStateException e) {
            return false;  // one of the keys has been destroyed
        }
    }

    /** Depends only on the algorithm and length, so it reveals nothing about the key bytes. */
    @Override
    public int hashCode() {
        return 31 * algorithm.toLowerCase(Locale.ROOT).hashCode() + Long.hashCode(key.byteSize());
    }

    @Override
    public String toString() {
        return "MLKEMSecretKey[" + algorithm + ", " + key.byteSize() + " bytes" + (isDestroyed() ? ", destroyed" : "") + "]";
    }

    @Serial
    private Object writeReplace() {
        return new KeyRep(KeyRep.Type.SECRET, algorithm, getFormat(), getEncoded());
    }
}
