package com.mimiclone.fips203.key.mlkem;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.key.EncapsulationKey;

import java.lang.foreign.MemorySegment;
import java.util.Arrays;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * An ML-KEM encapsulation key ek (FIPS 203 Section 7.1). The key is public, so it is kept on the Java heap.
 */
public class MLKEMEncapsulationKey implements EncapsulationKey {

    private final byte[] keyBytes;
    private volatile boolean destroyed;

    private MLKEMEncapsulationKey(byte[] keyBytes) {
        this.keyBytes = keyBytes;
    }

    /**
     * Creates a key holding a copy of {@code keyBytes}.
     *
     * @throws FIPS203Exception if {@code keyBytes} is null
     */
    public static MLKEMEncapsulationKey create(byte[] keyBytes) throws FIPS203Exception {
        if (keyBytes == null) {
            throw new FIPS203Exception("Encapsulation Key must not be null");
        }
        return new MLKEMEncapsulationKey(keyBytes.clone());
    }

    /**
     * Creates a key holding a copy of {@code keyBytes}.
     *
     * @throws FIPS203Exception if {@code keyBytes} is null
     */
    public static MLKEMEncapsulationKey create(MemorySegment keyBytes) throws FIPS203Exception {
        if (keyBytes == null) {
            throw new FIPS203Exception("Encapsulation Key must not be null");
        }
        return new MLKEMEncapsulationKey(keyBytes.toArray(JAVA_BYTE));
    }

    @Override
    public byte[] getBytes() {
        return keyBytes.clone();
    }

    @Override
    public int length() {
        return keyBytes.length;
    }

    @Override
    public void copyTo(MemorySegment destination) throws FIPS203Exception {
        if (destination == null || destination.isReadOnly() || destination.byteSize() != keyBytes.length) {
            throw new FIPS203Exception("Destination must be a writable segment of %d bytes".formatted(keyBytes.length));
        }
        MemorySegment.copy(keyBytes, 0, destination, JAVA_BYTE, 0, keyBytes.length);
    }

    /** A read-only view of the key's own bytes (no copy). */
    @Override
    public MemorySegment asReadOnlySegment() {
        return MemorySegment.ofArray(keyBytes).asReadOnly();
    }

    /** Zeroes the key bytes. The key is public, so this is for tidiness rather than secrecy. */
    @Override
    public void destroy() {
        Arrays.fill(keyBytes, (byte) 0);
        destroyed = true;
    }

    @Override
    public boolean isDestroyed() {
        return destroyed;
    }
}
