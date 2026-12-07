package com.mimiclone.fips203.encrypt;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;

public interface Encryptor {

    /**
     * K-PKE.Encrypt (Algorithm 14): encrypts the 32-byte {@code message} under {@code ekPKE} with the 32 bytes of
     * randomness {@code random}, writing the ciphertext into {@code cipherText}.
     *
     * @param scratch where intermediate values are allocated; normally the caller's
     *                {@link com.mimiclone.secure.Workspace}, so that they are wiped with it
     */
    void encrypt(MemorySegment ekPKE, MemorySegment message, MemorySegment random, MemorySegment cipherText,
                 SegmentAllocator scratch) throws EncryptionException;

}
