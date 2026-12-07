package com.mimiclone.fips203.key;

/**
 * An ML-KEM key pair. {@link #close()} destroys both keys, so a key pair can be scoped with try-with-resources.
 */
public interface KeyPair extends AutoCloseable {

    EncapsulationKey getEncapsulationKey();

    DecapsulationKey getDecapsulationKey();

    /** Destroys both keys. */
    @Override
    default void close() {
        try {
            getDecapsulationKey().destroy();
        } finally {
            getEncapsulationKey().destroy();
        }
    }

}
