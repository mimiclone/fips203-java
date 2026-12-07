package com.mimiclone.fips203.key.check.mlkem;

import com.mimiclone.ConstantTime;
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
import com.mimiclone.secure.SecureArena;
import com.mimiclone.secure.Wipe;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;
import java.security.SecureRandom;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public final class MLKEMKeyPairChecker implements KeyPairChecker {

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

        // Generate 32 bytes of securely random entropy (called `m` in the spec), in wiped native memory
        byte[] randomBytes = new byte[32];
        SecureArena arena = SecureArena.ofConfined();
        MemorySegment freshEntropy;
        try {
            secureRandom.nextBytes(randomBytes);
            freshEntropy = arena.allocateFrom(JAVA_BYTE, randomBytes);
        } catch (RuntimeException e) {
            arena.close();
            throw e;
        } finally {
            Wipe.wipe(randomBytes);
        }

        Encapsulation encapsulation = null;
        SharedSecretKey sharedSecretKey = null;
        boolean isMatchingFailure;

        try {

            // Perform the encapsulation
            encapsulation = encapsulator.encapsulate(keyPair.getEncapsulationKey(), freshEntropy);

            // Perform the decapsulation
            sharedSecretKey = decapsulator.decapsulate(keyPair.getDecapsulationKey(), encapsulation.getCipherText());

            // CHECK -> Input matches Output (constant time: both values are shared secrets), compared as copies in
            // the same wiped native memory as the entropy
            MemorySegment encapsulatedSecret = arena.allocate(encapsulation.getSharedSecretKey().length());
            MemorySegment decapsulatedSecret = arena.allocate(sharedSecretKey.length());
            encapsulation.getSharedSecretKey().copyTo(encapsulatedSecret);
            sharedSecretKey.copyTo(decapsulatedSecret);
            isMatchingFailure = !ConstantTime.areEqual(encapsulatedSecret, decapsulatedSecret);

        } catch (EncapsulationException | DecapsulationException | FIPS203Exception e) {
            // Lower-level component failures (FIPS203Exception comes from ConstantTime)
            throw new KeyPairCheckException(e.getMessage());
        } finally {
            // ZERO -> Temporary values, whatever the outcome
            // (The ciphertext is public. The previous code zeroed a fresh getBytes() copy of it, which did nothing.)
            arena.close();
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
            validator.checkEncapsulationKey(MemorySegment.ofArray(encapsulationKey.getBytes()));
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

        // Check a copy of the secret key held in wiped native memory
        try (SecureArena arena = SecureArena.ofConfined()) {
            MemorySegment decapsKey = arena.allocate(decapsulationKey.length());
            decapsulationKey.copyTo(decapsKey);
            validator.checkDecapsulationKey(decapsKey);
        } catch (InputValidationException | FIPS203Exception e) {
            // FIPS203Exception: the key has been destroyed
            throw new KeyPairCheckException(e.getMessage());
        }

    }
}
