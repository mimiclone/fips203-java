package com.mimiclone.fips203.encaps;

import com.mimiclone.fips203.key.EncapsulationKey;
import com.mimiclone.secure.SecureArena;

import java.lang.foreign.MemorySegment;

public interface Encapsulator {

    /**
     * ML-KEM.Encaps_internal (Algorithm 17): encapsulates a shared secret to {@code ek} using the 32 bytes of
     * randomness {@code entropy} (m). The caller keeps ownership of, and should wipe, {@code entropy}.
     */
    default Encapsulation encapsulate(EncapsulationKey ek, MemorySegment entropy) throws EncapsulationException {
        return encapsulate(ek, entropy, null);
    }

    /**
     * As {@link #encapsulate(EncapsulationKey, MemorySegment)}, with the shared secret key allocated from
     * {@code keyArena}, or in memory the key owns if {@code keyArena} is null.
     */
    Encapsulation encapsulate(EncapsulationKey ek, MemorySegment entropy, SecureArena keyArena) throws EncapsulationException;

}
