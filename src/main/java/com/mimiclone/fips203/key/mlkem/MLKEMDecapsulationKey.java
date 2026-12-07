package com.mimiclone.fips203.key.mlkem;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.key.DecapsulationKey;
import com.mimiclone.secure.SecretSegment;
import com.mimiclone.secure.SecureArena;

import java.lang.foreign.MemorySegment;

/**
 * An ML-KEM decapsulation key dk (FIPS 203 Section 7.1): {@code dkPKE || ek || H(ek) || z}.
 * <p>
 * The bytes are held in native memory owned by this object (a {@link SecretSegment}), never on the Java heap.
 * {@link #destroy()} wipes and frees them; it can be called from any thread, and more than once. If the key is never
 * destroyed, the memory is wiped and freed after the key becomes unreachable, but that can be much later, so destroy
 * keys explicitly.
 * <p>
 * After {@link #destroy()}, {@link #getBytes()} and {@link #copyTo(MemorySegment)} throw {@link FIPS203Exception}.
 * Before version 2.0.0, {@code getBytes()} returned an all-zero array instead.
 */
public final class MLKEMDecapsulationKey implements DecapsulationKey {

    private final SecretSegment secret;

    private MLKEMDecapsulationKey(SecretSegment secret) {
        this.secret = secret;
    }

    /**
     * Creates a key holding a copy of {@code keyBytes}. The array is not kept or modified; wipe it when you no longer
     * need it. Prefer {@link #create(MemorySegment)}, since a heap array may already have been copied by the garbage
     * collector.
     *
     * @throws FIPS203Exception if {@code keyBytes} is null
     */
    public static MLKEMDecapsulationKey create(byte[] keyBytes) throws FIPS203Exception {
        if (keyBytes == null) {
            throw new FIPS203Exception("Decapsulation Key must not be null");
        }
        return new MLKEMDecapsulationKey(SecretSegment.copyOf(keyBytes));
    }

    /**
     * Creates a key holding a copy of {@code keyBytes}. The segment is not kept or modified; wipe it when you no longer
     * need it.
     *
     * @throws FIPS203Exception if {@code keyBytes} is null
     */
    public static MLKEMDecapsulationKey create(MemorySegment keyBytes) throws FIPS203Exception {
        if (keyBytes == null) {
            throw new FIPS203Exception("Decapsulation Key must not be null");
        }
        return new MLKEMDecapsulationKey(SecretSegment.copyOf(keyBytes));
    }

    /**
     * Creates a key holding a copy of {@code keyBytes} in memory allocated from the caller's {@code arena}, for
     * callers that manage secrets in their own {@link SecureArena}. {@link #destroy()} wipes the key; closing the
     * arena wipes and frees it, after which the key counts as destroyed. If the arena is confined, the key can only be
     * used from the arena's thread.
     *
     * @throws FIPS203Exception if an argument is null or {@code arena} is closed
     */
    public static MLKEMDecapsulationKey create(MemorySegment keyBytes, SecureArena arena) throws FIPS203Exception {
        if (keyBytes == null) {
            throw new FIPS203Exception("Decapsulation Key must not be null");
        }
        if (arena == null) {
            throw new FIPS203Exception("Arena must not be null");
        }
        try {
            return new MLKEMDecapsulationKey(SecretSegment.copyOf(keyBytes, arena));
        } catch (IllegalStateException e) {
            throw new FIPS203Exception("Arena is closed");
        }
    }

    @Override
    public byte[] getBytes() throws FIPS203Exception {
        try {
            return secret.toByteArray();
        } catch (IllegalStateException e) {
            throw destroyedException();
        }
    }

    @Override
    public void copyTo(MemorySegment destination) throws FIPS203Exception {
        if (destination == null || destination.isReadOnly()) {
            throw new FIPS203Exception("Destination must be a writable segment");
        }
        if (destination.byteSize() != secret.byteSize()) {
            throw new FIPS203Exception("Destination must be %d bytes, was %d".formatted(secret.byteSize(), destination.byteSize()));
        }
        try {
            secret.copyTo(destination);
        } catch (IllegalStateException e) {
            throw destroyedException();
        }
    }

    /**
     * A read-only view of the key's own native memory (no copy), valid until the key is destroyed. A reader racing a
     * concurrent {@link #destroy()} can see zeros; use {@link #copyTo(MemorySegment)} when that matters.
     *
     * @throws FIPS203Exception if the key has been destroyed
     */
    @Override
    public MemorySegment asReadOnlySegment() throws FIPS203Exception {
        try {
            return secret.readOnlyView();
        } catch (IllegalStateException e) {
            throw destroyedException();
        }
    }

    @Override
    public int length() {
        return (int) secret.byteSize();
    }

    @Override
    public void destroy() {
        secret.destroy();
    }

    @Override
    public boolean isDestroyed() {
        return secret.isDestroyed();
    }

    @Override
    public String toString() {
        return "MLKEMDecapsulationKey[" + secret.byteSize() + " bytes" + (isDestroyed() ? ", destroyed" : "") + "]";
    }

    private static FIPS203Exception destroyedException() {
        return new FIPS203Exception("Decapsulation Key has been destroyed");
    }
}
