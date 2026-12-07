package com.mimiclone.fips203.encaps;

import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.message.CipherText;

/**
 * The result of encapsulation: a shared secret key and the ciphertext to send to the holder of the decapsulation key.
 * {@link #close()} destroys the shared secret key, so an encapsulation can be scoped with try-with-resources.
 */
public interface Encapsulation extends AutoCloseable {

    SharedSecretKey getSharedSecretKey();

    CipherText getCipherText();

    /** Destroys the shared secret key. The ciphertext is public and is left as it is. */
    @Override
    default void close() {
        getSharedSecretKey().destroy();
    }

}
