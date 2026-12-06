package com.mimiclone.fips203.validate;

/**
 * The input checks that FIPS 203 Section 7 says shall be performed before ML-KEM.Encaps (Section 7.2)
 * and ML-KEM.Decaps (Section 7.3).
 * <p>
 * Each method returns normally if the input passes, and throws {@link InputValidationException} with a
 * message describing the failed check otherwise.
 */
public interface InputValidator {

    /**
     * Section 7.2: encapsulation key type check and modulus check.
     */
    void checkEncapsulationKey(byte[] encapsulationKey) throws InputValidationException;

    /**
     * Section 7.3 steps 2 and 3: decapsulation key type check and hash check.
     */
    void checkDecapsulationKey(byte[] decapsulationKey) throws InputValidationException;

    /**
     * Section 7.3 step 1: ciphertext type check.
     */
    void checkCipherText(byte[] cipherText) throws InputValidationException;

}
