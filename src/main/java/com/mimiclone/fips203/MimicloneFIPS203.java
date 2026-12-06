package com.mimiclone.fips203;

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
import com.mimiclone.fips203.key.check.mlkem.MLKEMKeyPairChecker;
import com.mimiclone.fips203.key.gen.KeyPairGeneration;
import com.mimiclone.fips203.key.gen.KeyPairGenerationException;
import com.mimiclone.fips203.key.gen.mlkem.MLKEMKeyPairGenerator;
import com.mimiclone.fips203.message.CipherText;
import com.mimiclone.fips203.validate.InputValidationException;
import com.mimiclone.fips203.validate.InputValidator;
import com.mimiclone.fips203.validate.mlkem.MLKEMInputValidator;

import java.security.DrbgParameters;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.SecureRandomParameters;

import static com.mimiclone.CryptoUtils.zero;

public class MimicloneFIPS203 implements FIPS203 {

    /**
     * Creates an ML-KEM instance for the given parameter set.
     *
     * @throws FIPS203Exception if {@code params} is null, or the platform cannot provide the required
     *         DRBG or hash algorithms
     */
    public static FIPS203 create(ParameterSet params) throws FIPS203Exception {
        if (params == null) {
            throw new FIPS203Exception("Parameter Set must not be null");
        }
        return new MimicloneFIPS203(params);
    }

    // Secure RBG algorithm set name
    private static final String SECURE_RBG_ALGO = "DRBG";

    // FIPS 203 Parameter Set assigned
    private final ParameterSet parameterSet;
    private final SecureRandom secureRandom;
    private final KeyPairChecker keyPairChecker;
    private final KeyPairGeneration keyPairGenerator;
    private final Encapsulator encapsulator;
    private final Decapsulator decapsulator;
    private final InputValidator inputValidator;

    private MimicloneFIPS203(ParameterSet parameterSet) {

        // Assign the chosen parameter set
        this.parameterSet = parameterSet;

        try {

            // Create secure random parameters
            SecureRandomParameters secureParams = DrbgParameters.instantiation(
                    parameterSet.getMinSecurityStrength(),
                    DrbgParameters.Capability.PR_AND_RESEED,
                    null
            );

            // Create sure random instance
            secureRandom = SecureRandom.getInstance(SECURE_RBG_ALGO, secureParams);

        } catch (NoSuchAlgorithmException e) {
            throw new FIPS203Exception(e.getMessage());
        }

        try {

            // Initialize the Key Pair Checker
            this.keyPairChecker = MLKEMKeyPairChecker.create(parameterSet, secureRandom);

            // Initialize the Key Pair Generator
            this.keyPairGenerator = MLKEMKeyPairGenerator.create(parameterSet);

            // Initialize the Encapsulator
            this.encapsulator = MLKEMEncapsulator.create(parameterSet);

            // Initialize the Decapsulator
            this.decapsulator = MLKEMDecapsulator.create(parameterSet);

            // Initialize the FIPS 203 Section 7 input validator used by encapsulate() and decapsulate()
            this.inputValidator = MLKEMInputValidator.create(parameterSet);

        } catch (KeyPairCheckException | KeyPairGenerationException | EncapsulationException
                 | DecapsulationException | InputValidationException e) {
            throw new FIPS203Exception(e.getMessage());
        }

    }

    @Override
    public ParameterSet getParameterSet() {
        return parameterSet;
    }

    /**
     * Implements Algorithm 19 (ML-KEM.KeyGen) of the FIPS203 Specification
     *
     * @return A FIPS203KeyPair instance.
     */
    @Override
    public KeyPair generateKeyPair() throws KeyPairGenerationException {

        // FIPS203:Algorithm19:Line1
        // Generate 'd', a value of 32 random bytes
        byte[] d = new byte[32];
        secureRandom.nextBytes(d);

        // FIPS203:Algorithm19:Line2
        // Generate 'z', a value of 32 random bytes
        byte[] z = new byte[32];
        secureRandom.nextBytes(z);

        // FIPS203:Algorithm19:Line3
        // The spec requires a null check here for d and z, but it isn't possible
        // for them to be null.  Checking would raise a compiler error

        // Invoke Key Generation
        KeyPair keyPair = keyPairGenerator.generateKeyPair(d, z);

        // ZERO: d
        zero(d);

        // ZERO: z
        zero(z);

        // Return wrapped KeyPair
        return keyPair;

    }

    /**
     * There is no named Algorithm in the FIPS203 specification, but sections 7.1, 7.2, 7.3
     * of the spec list a set of steps for pairwise and individual checking of the
     * Encapsulation Key and Decapsulation Key.
     *
     * @param keyPair A {@code KeyPair} instance
     * @throws KeyPairCheckException if the Encapsulation Key is the wrong length or uses
     *  values outside the modulus bounds, the Decapsulation Key is the wrong length or
     *  fails a hash check, or the two keys are pairwise inconsistent
     */
    @Override
    public void checkKeyPair(KeyPair keyPair) throws KeyPairCheckException {

        keyPairChecker.checkKeyPair(keyPair);

    }

    /**
     * There is no named Algorithm in the FIPS203 specification, but section 7.2
     * of the spec list a set of steps for individual checking of the Encapsulation Key.
     *
     * @param key An {@link EncapsulationKey} instance
     * @throws KeyPairCheckException if the Encapsulation Key is the wrong length or uses
     *  values outside the modulus bounds
     */
    @Override
    public void checkEncapsulationKey(EncapsulationKey key) throws KeyPairCheckException {

        keyPairChecker.checkEncapsulationKey(key);

    }

    /**
     * There is no named Algorithm in the FIPS203 specification, but section 7.3
     * of the spec list a set of steps for individual checking of the Decapsulation Key.
     *
     * @param key An {@link DecapsulationKey} instance
     * @throws KeyPairCheckException if the Decapsulation Key is the wrong length or does
     *  not pass a hashing test
     */
    @Override
    public void checkDecapsulationKey(DecapsulationKey key) throws KeyPairCheckException {

        keyPairChecker.checkDecapsulationKey(key);

    }

    /**
     * Implements Algorithm 20 (ML-KEM.Encaps) of the FIPS203 Specification.
     * <p>
     * Runs the encapsulation key checks that FIPS 203 Section 7.2 requires (type check and modulus check)
     * before encapsulating, then generates 32 bytes of entropy and passes them to the internal
     * implementation.
     *
     * @param key An {@code EncapsulationKey} instance.
     * @return An {@code Encapsulation} with the shared secret key and ciphertext
     * @throws EncapsulationException if {@code key} is null or fails a Section 7.2 check
     */
    @Override
    public Encapsulation encapsulate(EncapsulationKey key) throws EncapsulationException {

        // CHECK -> Encapsulation Key present
        if (key == null) {
            throw new EncapsulationException("Encapsulation Key must not be null");
        }

        // CHECK -> FIPS 203 Section 7.2: Encapsulation Key type check and modulus check
        try {
            inputValidator.checkEncapsulationKey(key.getBytes());
        } catch (InputValidationException e) {
            throw new EncapsulationException(e.getMessage());
        }

        // Generate 32 bytes of securely random entropy
        byte[] m = new byte[32];
        secureRandom.nextBytes(m);

        // The spec requires a null check here for m, but Java is designed such that this isn't possible.

        try {
            // Perform the encapsulation
            return encapsulator.encapsulate(key, m); // LAST USE: m
        } finally {
            // ZERO: m
            zero(m);
        }

    }

    /**
     * Implements Algorithm 21 (ML-KEM.Decaps) of the FIPS203 Specification.
     * <p>
     * Runs the input checks that FIPS 203 Section 7.3 requires (ciphertext type check, decapsulation key
     * type check and hash check) before decapsulating. No randomness is generated.
     * <p>
     * A ciphertext of the correct length is never rejected with an exception. If it is invalid, it goes
     * through implicit rejection and yields a pseudorandom shared secret, as Algorithm 18 specifies.
     *
     * @param key A {@code DecapsulationKey} instance
     * @param cipherText A {@code CipherText} instance
     * @return A {@code SharedSecretKey} instance
     * @throws DecapsulationException if either argument is null, the ciphertext has the wrong length, or the
     *         decapsulation key fails a Section 7.3 check
     */
    @Override
    public SharedSecretKey decapsulate(DecapsulationKey key, CipherText cipherText) throws DecapsulationException {

        // CHECK -> Inputs present
        if (key == null) {
            throw new DecapsulationException("Decapsulation Key must not be null");
        }
        if (cipherText == null) {
            throw new DecapsulationException("CipherText must not be null");
        }

        // CHECK -> FIPS 203 Section 7.3 step 1: CipherText type check
        try {
            inputValidator.checkCipherText(cipherText.getBytes());
        } catch (InputValidationException e) {
            throw new DecapsulationException(e.getMessage());
        }

        // CHECK -> FIPS 203 Section 7.3 steps 2 and 3: Decapsulation Key type check and hash check
        byte[] dk = key.getBytes();
        try {
            inputValidator.checkDecapsulationKey(dk);
        } catch (InputValidationException e) {
            throw new DecapsulationException(e.getMessage());
        } finally {
            // ZERO: local copy of the decapsulation key
            zero(dk);
        }

        // DECAPSULATE -> CipherText with Decapsulation Key
        return decapsulator.decapsulate(key, cipherText);

    }
}
