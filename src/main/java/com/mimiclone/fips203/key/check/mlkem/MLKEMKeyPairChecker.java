package com.mimiclone.fips203.key.check.mlkem;

import com.mimiclone.ConstantTime;
import com.mimiclone.CryptoUtils;
import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.decaps.DecapsulationException;
import com.mimiclone.fips203.decaps.Decapsulator;
import com.mimiclone.fips203.decaps.mlkem.MLKEMDecapsulator;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.EncapsulationException;
import com.mimiclone.fips203.encaps.Encapsulator;
import com.mimiclone.fips203.encaps.mlkem.MLKEMEncapsulator;
import com.mimiclone.fips203.key.DecapsulationKey;
import com.mimiclone.fips203.key.EncapsulationKey;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.key.check.KeyPairCheckException;
import com.mimiclone.fips203.key.check.KeyPairChecker;
import com.mimiclone.fips203.validate.InputValidationException;
import com.mimiclone.fips203.validate.InputValidator;
import com.mimiclone.fips203.validate.mlkem.MLKEMInputValidator;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.security.SecureRandom;

@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public final class MLKEMKeyPairChecker implements KeyPairChecker {

    private final ParameterSet parameterSet;

    private final SecureRandom secureRandom;

    private final Encapsulator encapsulator;

    private final Decapsulator decapsulator;

    private final InputValidator validator;

    public static MLKEMKeyPairChecker create(
            ParameterSet parameterSet,
            SecureRandom secureRandom
    ) throws KeyPairCheckException {
        if (secureRandom == null) {
            throw new KeyPairCheckException("SecureRandom must not be null");
        }
        try {
            return new MLKEMKeyPairChecker(
                    parameterSet,
                    secureRandom,
                    MLKEMEncapsulator.create(parameterSet),
                    MLKEMDecapsulator.create(parameterSet),
                    MLKEMInputValidator.create(parameterSet)
            );
        } catch (EncapsulationException | DecapsulationException | InputValidationException e) {
            throw new KeyPairCheckException(e.getMessage());
        }
    }

    /**
     * FIPS 203 Section 7.1 pairwise consistency check, after the individual Section 7.2 and 7.3 key checks.
     *
     * @throws KeyPairCheckException if the key pair is null, either key fails its check, the keys do not
     *         match, or a lower-level component fails
     */
    @Override
    public void checkKeyPair(KeyPair keyPair) throws KeyPairCheckException {

        if (keyPair == null) {
            throw new KeyPairCheckException("Key Pair must not be null");
        }

        // CHECK -> Encapsulation Key
        checkEncapsulationKey(keyPair.getEncapsulationKey());

        // CHECK -> Decapsulation Key
        checkDecapsulationKey(keyPair.getDecapsulationKey());

        // Generate 32 bytes of securely random entropy (call `m` in the spec)
        byte[] freshEntropy = new byte[32];
        secureRandom.nextBytes(freshEntropy);

        Encapsulation encapsulation = null;
        SharedSecretKey sharedSecretKey = null;
        byte[] encapsulatedSecret = null;
        byte[] decapsulatedSecret = null;
        boolean isMatchingFailure;

        try {

            // Perform the encapsulation
            encapsulation = encapsulator.encapsulate(keyPair.getEncapsulationKey(), freshEntropy);

            // Perform the decapsulation
            sharedSecretKey = decapsulator.decapsulate(keyPair.getDecapsulationKey(), encapsulation.getCipherText());

            // CHECK -> Input matches Output (constant time: both values are shared secrets)
            encapsulatedSecret = encapsulation.getSharedSecretKey().getBytes();
            decapsulatedSecret = sharedSecretKey.getBytes();
            isMatchingFailure = !ConstantTime.areEqual(encapsulatedSecret, decapsulatedSecret);

        } catch (EncapsulationException | DecapsulationException | FIPS203Exception e) {
            // Lower-level component failures (FIPS203Exception comes from ConstantTime)
            throw new KeyPairCheckException(e.getMessage());
        } finally {
            // ZERO -> Temporary values, whatever the outcome
            // (The ciphertext is public. The previous code zeroed a fresh getBytes() copy of it, which did nothing.)
            CryptoUtils.zero(freshEntropy);
            if (encapsulatedSecret != null) {
                CryptoUtils.zero(encapsulatedSecret);
            }
            if (decapsulatedSecret != null) {
                CryptoUtils.zero(decapsulatedSecret);
            }
            if (encapsulation != null) {
                encapsulation.getSharedSecretKey().destroy();
            }
            if (sharedSecretKey != null) {
                sharedSecretKey.destroy();
            }
        }

        // FAILURE -> Mismatched Keys
        if (isMatchingFailure) {
            throw new KeyPairCheckException("Encapsulation Key and Decapsulation Key do not match");
        }

    }

    /**
     * FIPS 203 Section 7.2 encapsulation key checks (type check and modulus check).
     *
     * @throws KeyPairCheckException if either check fails, including for a key of the wrong length (which
     *         previously threw {@link ArrayIndexOutOfBoundsException})
     */
    @Override
    public void checkEncapsulationKey(EncapsulationKey encapsulationKey) throws KeyPairCheckException {

        if (encapsulationKey == null) {
            throw new KeyPairCheckException("Encapsulation Key must not be null");
        }

        try {
            validator.checkEncapsulationKey(encapsulationKey.getBytes());
        } catch (InputValidationException e) {
            throw new KeyPairCheckException(e.getMessage());
        }

    }

    /**
     * FIPS 203 Section 7.3 decapsulation key checks (type check and hash check).
     *
     * @throws KeyPairCheckException if either check fails, including for a key of the wrong length (which
     *         previously threw {@link ArrayIndexOutOfBoundsException})
     */
    @Override
    public void checkDecapsulationKey(DecapsulationKey decapsulationKey) throws KeyPairCheckException {

        if (decapsulationKey == null) {
            throw new KeyPairCheckException("Decapsulation Key must not be null");
        }

        // Local copy of the secret key, zeroed after the check
        byte[] decapsKeyBytes = decapsulationKey.getBytes();
        try {
            validator.checkDecapsulationKey(decapsKeyBytes);
        } catch (InputValidationException e) {
            throw new KeyPairCheckException(e.getMessage());
        } finally {
            CryptoUtils.zero(decapsKeyBytes);
        }

    }
}
