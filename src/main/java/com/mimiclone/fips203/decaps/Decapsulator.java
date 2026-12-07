package com.mimiclone.fips203.decaps;

import com.mimiclone.fips203.key.DecapsulationKey;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.message.CipherText;
import com.mimiclone.secure.SecureArena;

public interface Decapsulator {

    default SharedSecretKey decapsulate(DecapsulationKey key, CipherText cipherText) throws DecapsulationException {
        return decapsulate(key, cipherText, null);
    }

    /**
     * ML-KEM.Decaps_internal (Algorithm 18), with the shared secret key allocated from {@code keyArena}, or in memory
     * the key owns if {@code keyArena} is null.
     */
    SharedSecretKey decapsulate(DecapsulationKey key, CipherText cipherText, SecureArena keyArena) throws DecapsulationException;

}
