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
     * Implementation of the Encaps algorithm as specified in the FIPS203 Specification
     * Please note that this method does not perform any validation of the {@link EncapsulationKey}.
     * The {@link EncapsulationKey} can be validated by calling {@link #checkEncapsulationKey(EncapsulationKey)}
     *
     * @param key An {@link EncapsulationKey} instance
     * @return An {@link Encapsulation} instance wrapping a {@link SharedSecretKey} and {@link CipherText}
     */
    Encapsulation encapsulate(EncapsulationKey key) throws EncapsulationException;

    /**
     * Implementation of the Decaps algorithm as specified in the FIPS203 Specification
     *
     * @param key A {@link DecapsulationKey} instance
     * @param cipherText A {@link CipherText} instance
     * @return A {@link SharedSecretKey} instance
     * @throws DecapsulationException if either of the inputs are an incorrect length
     */
    SharedSecretKey decapsulate(DecapsulationKey key, CipherText cipherText) throws DecapsulationException;

}
