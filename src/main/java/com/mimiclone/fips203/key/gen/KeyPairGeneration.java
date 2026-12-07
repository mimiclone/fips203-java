package com.mimiclone.fips203.key.gen;

import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.secure.SecureArena;

import java.lang.foreign.MemorySegment;

public interface KeyPairGeneration {

    /**
     * ML-KEM.KeyGen_internal (Algorithm 16): derives a key pair from the 32-byte seeds {@code d} and {@code z}. The
     * caller keeps ownership of, and should wipe, the seeds.
     */
    default KeyPair generateKeyPair(MemorySegment d, MemorySegment z) throws KeyPairGenerationException {
        return generateKeyPair(d, z, null);
    }

    /**
     * As {@link #generateKeyPair(MemorySegment, MemorySegment)}, with the decapsulation key allocated from
     * {@code keyArena}, or in memory the key owns if {@code keyArena} is null.
     */
    KeyPair generateKeyPair(MemorySegment d, MemorySegment z, SecureArena keyArena) throws KeyPairGenerationException;

}
