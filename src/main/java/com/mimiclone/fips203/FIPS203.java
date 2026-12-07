package com.mimiclone.fips203;

import com.mimiclone.fips203.decaps.DecapsulationException;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.EncapsulationException;
import com.mimiclone.fips203.key.DecapsulationKey;
import com.mimiclone.fips203.key.EncapsulationKey;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.key.check.KeyPairCheckException;
import com.mimiclone.fips203.key.gen.KeyPairGenerationException;
import com.mimiclone.fips203.message.CipherText;
import com.mimiclone.secure.SecureArena;

import java.lang.foreign.MemorySegment;

/**
 * ML-KEM (FIPS 203): key generation, encapsulation, decapsulation and the key checks.
 * <p>
 * Secret values (decapsulation keys, shared secrets and every intermediate value) are kept in native memory that is
 * wiped before it is freed, never on the Java heap where the garbage collector could leave copies behind. Results are
 * owned by the returned key objects; destroy them (or use try-with-resources) when you are done.
 * <p>
 * The methods that take a {@link SecureArena} place the secret key they return in that arena instead, for callers who
 * manage the lifetime of their secrets themselves: closing the arena wipes and frees the key. The other methods are
 * unchanged from 1.x.
 */
public interface FIPS203 {

    /**
     * Convenience method to verify the ParameterSet of the underlying implementation.
     */
    ParameterSet getParameterSet();

    /**
     * Implementation of the KeyGen algorithm as specified in FIPS203
     */
    KeyPair generateKeyPair() throws KeyPairGenerationException;

    /**
     * Performs basic validation checks on a {@link KeyPair} as specified in FIPS203.
     */
    void checkKeyPair(KeyPair keyPair) throws KeyPairCheckException;

    /**
     * Implementation of Encapsulation Key Checking as specified in FIPS203
     */
    void checkEncapsulationKey(EncapsulationKey key) throws KeyPairCheckException;

    /**
     * Implementation of Decapsulation Key Checking as specified in FIPS203
     */
    void checkDecapsulationKey(DecapsulationKey key) throws KeyPairCheckException;

    /**
     * Implementation of the Encaps algorithm as specified in the FIPS203 Specification.
     * The {@link EncapsulationKey} is checked as FIPS 203 Section 7.2 requires (type check and modulus
     * check) before it is used.
     *
     * @param key An {@link EncapsulationKey} instance
     * @return An {@link Encapsulation} instance wrapping a {@link SharedSecretKey} and {@link CipherText}
     * @throws EncapsulationException if the encapsulation key fails a Section 7.2 check
     */
    Encapsulation encapsulate(EncapsulationKey key) throws EncapsulationException;

    /**
     * Implementation of the Decaps algorithm as specified in the FIPS203 Specification.
     * The inputs are checked as FIPS 203 Section 7.3 requires (ciphertext type check, decapsulation key
     * type check and hash check) before they are used. A ciphertext of the correct length that is
     * otherwise invalid is not rejected; it yields an implicit-rejection shared secret.
     *
     * @param key A {@link DecapsulationKey} instance
     * @param cipherText A {@link CipherText} instance
     * @return A {@link SharedSecretKey} instance
     * @throws DecapsulationException if the ciphertext has the wrong length or the decapsulation key fails
     *         a Section 7.3 check
     */
    SharedSecretKey decapsulate(DecapsulationKey key, CipherText cipherText) throws DecapsulationException;

    /**
     * As {@link #generateKeyPair()}, with the decapsulation key allocated from {@code arena}. Closing the arena wipes
     * and frees the key; {@link com.mimiclone.fips203.key.Key#destroy()} wipes it earlier. If the arena is confined, the
     * key can only be used from the arena's thread.
     *
     * @throws KeyPairGenerationException if {@code arena} is null or closed
     * @throws UnsupportedOperationException if the implementation does not support caller arenas (the default)
     */
    default KeyPair generateKeyPair(SecureArena arena) throws KeyPairGenerationException {
        throw new UnsupportedOperationException("Caller-supplied arenas are not supported by " + getClass().getName());
    }

    /**
     * Derives the key pair for a 64-byte seed {@code d || z} with ML-KEM.KeyGen_internal (FIPS 203 Algorithm 16). This
     * is the expansion FIPS 203 Section 7.1 allows for a stored seed, and the "seed" private key form of RFC 9935.
     * The seed is secret, and must have come from an approved random bit generator; it is not kept or modified.
     *
     * @throws KeyPairGenerationException if {@code seed} is null or not 64 bytes
     * @throws UnsupportedOperationException if the implementation does not support seeds (the default)
     */
    default KeyPair generateKeyPair(MemorySegment seed) throws KeyPairGenerationException {
        throw new UnsupportedOperationException("Key generation from a seed is not supported by " + getClass().getName());
    }

    /**
     * As {@link #encapsulate(EncapsulationKey)}, with the shared secret key allocated from {@code arena}. Closing the
     * arena wipes and frees the key. If the arena is confined, the key can only be used from the arena's thread.
     *
     * @throws EncapsulationException if {@code arena} is null or closed, or as {@link #encapsulate(EncapsulationKey)}
     * @throws UnsupportedOperationException if the implementation does not support caller arenas (the default)
     */
    default Encapsulation encapsulate(EncapsulationKey key, SecureArena arena) throws EncapsulationException {
        throw new UnsupportedOperationException("Caller-supplied arenas are not supported by " + getClass().getName());
    }

    /**
     * As {@link #decapsulate(DecapsulationKey, CipherText)}, with the shared secret key allocated from {@code arena}.
     * Closing the arena wipes and frees the key. If the arena is confined, the key can only be used from the arena's
     * thread.
     *
     * @throws DecapsulationException if {@code arena} is null or closed, or as
     *         {@link #decapsulate(DecapsulationKey, CipherText)}
     * @throws UnsupportedOperationException if the implementation does not support caller arenas (the default)
     */
    default SharedSecretKey decapsulate(DecapsulationKey key, CipherText cipherText, SecureArena arena)
            throws DecapsulationException {
        throw new UnsupportedOperationException("Caller-supplied arenas are not supported by " + getClass().getName());
    }

}
