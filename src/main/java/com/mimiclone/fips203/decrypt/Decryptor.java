package com.mimiclone.fips203.decrypt;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;

public interface Decryptor {

    /**
     * K-PKE.Decrypt (Algorithm 15): decrypts {@code cipherText} with {@code dkPKE}, writing the 32-byte message into
     * {@code message}.
     *
     * @param scratch where intermediate values are allocated; normally the caller's
     *                {@link com.mimiclone.secure.Workspace}, so that they are wiped with it
     */
    void decrypt(MemorySegment dkPKE, MemorySegment cipherText, MemorySegment message, SegmentAllocator scratch)
            throws DecryptionException;

}
