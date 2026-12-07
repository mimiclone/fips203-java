package com.mimiclone.fips203.key.mlkem;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.key.DecapsulationKey;
import com.mimiclone.fips203.key.EncapsulationKey;
import com.mimiclone.fips203.key.KeyPair;

import java.lang.foreign.MemorySegment;

/** An ML-KEM key pair. {@link #close()} destroys both keys. */
public record MLKEMKeyPair(EncapsulationKey getEncapsulationKey,
                           DecapsulationKey getDecapsulationKey) implements KeyPair {

    /**
     * A key pair holding copies of {@code ek} and {@code dk}. Prefer {@link #fromSegments}, since a heap array holding
     * dk may already have been copied by the garbage collector.
     *
     * @throws FIPS203Exception if either argument is null
     */
    public static KeyPair fromBytes(byte[] ek, byte[] dk) throws FIPS203Exception {
        return new MLKEMKeyPair(MLKEMEncapsulationKey.create(ek), MLKEMDecapsulationKey.create(dk));
    }

    /**
     * A key pair holding copies of {@code ek} and {@code dk}. The decapsulation key is copied into native memory that
     * the key owns. The segments are not kept or modified; wipe {@code dk} when you no longer need it.
     *
     * @throws FIPS203Exception if either argument is null
     */
    public static KeyPair fromSegments(MemorySegment ek, MemorySegment dk) throws FIPS203Exception {
        return new MLKEMKeyPair(MLKEMEncapsulationKey.create(ek), MLKEMDecapsulationKey.create(dk));
    }
}
