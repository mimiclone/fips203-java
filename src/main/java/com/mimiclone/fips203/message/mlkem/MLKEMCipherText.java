package com.mimiclone.fips203.message.mlkem;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.message.CipherText;

import java.lang.foreign.MemorySegment;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/** An ML-KEM ciphertext c. Ciphertexts are public, so this one is kept on the Java heap. */
public class MLKEMCipherText implements CipherText {

    private final byte[] cipherText;

    private MLKEMCipherText(byte[] cipherText) {
        this.cipherText = cipherText;
    }

    /**
     * Creates a ciphertext holding a copy of {@code cipherText}.
     *
     * @throws FIPS203Exception if {@code cipherText} is null
     */
    public static MLKEMCipherText create(byte[] cipherText) throws FIPS203Exception {
        if (cipherText == null) {
            throw new FIPS203Exception("CipherText must not be null");
        }
        return new MLKEMCipherText(cipherText.clone());
    }

    /**
     * Creates a ciphertext holding a copy of {@code cipherText}.
     *
     * @throws FIPS203Exception if {@code cipherText} is null
     */
    public static MLKEMCipherText create(MemorySegment cipherText) throws FIPS203Exception {
        if (cipherText == null) {
            throw new FIPS203Exception("CipherText must not be null");
        }
        return new MLKEMCipherText(cipherText.toArray(JAVA_BYTE));
    }

    @Override
    public byte[] getBytes() {
        return cipherText.clone();
    }

    @Override
    public int length() {
        return cipherText.length;
    }

    @Override
    public void copyTo(MemorySegment destination) throws FIPS203Exception {
        if (destination == null || destination.isReadOnly() || destination.byteSize() != cipherText.length) {
            throw new FIPS203Exception("Destination must be a writable segment of %d bytes".formatted(cipherText.length));
        }
        MemorySegment.copy(cipherText, 0, destination, JAVA_BYTE, 0, cipherText.length);
    }

    /** A read-only view of the ciphertext's own bytes (no copy). */
    @Override
    public MemorySegment asReadOnlySegment() {
        return MemorySegment.ofArray(cipherText).asReadOnly();
    }

}
