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

}
