package com.mimiclone.fips203.provider;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.decaps.provider.MLKEMDecapsulatorProvider;
import com.mimiclone.fips203.encaps.provider.MLKEMEncapsulatorProvider;
import com.mimiclone.fips203.key.provider.MLKEMKeys;
import com.mimiclone.fips203.key.provider.MLKEMPrivateKey;
import com.mimiclone.fips203.key.provider.MLKEMPublicKey;

import javax.crypto.KEMSpi;
import java.security.DrbgParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

/**
 * JCA {@link KEMSpi} for ML-KEM.
 * <ul>
 *   <li>Keys may come from any provider. Non-Mimiclone ML-KEM keys, such as SunJCE's, are translated
 *       through their standard X.509 / PKCS #8 encodings.</li>
 *   <li>The FIPS 203 Section 7.2 (encapsulation key) and 7.3 (decapsulation key) checks run once, when the
 *       encapsulator or decapsulator is created. A failure throws {@link InvalidKeyException}.</li>
 *   <li>A service registered for a specific parameter set (e.g. {@code "ML-KEM-768"}) accepts only keys of
 *       that parameter set. The generic {@code "ML-KEM"} service accepts all three.</li>
 *   <li>ML-KEM takes no algorithm parameters, so a non-null {@code spec} is rejected, as the JDK does.</li>
 * </ul>
 * Immutable and thread-safe, as {@link KEMSpi} requires.
 */
public final class MLKEMProvider implements KEMSpi {

    private static final int DEFAULT_DRBG_STRENGTH = 256;

    /** The parameter set this instance is restricted to, or null for the generic {@code "ML-KEM"} service. */
    private final ParameterSet requiredParameterSet;

    public MLKEMProvider(ParameterSet requiredParameterSet) {
        this.requiredParameterSet = requiredParameterSet;
    }

    @Override
    public EncapsulatorSpi engineNewEncapsulator(PublicKey publicKey, AlgorithmParameterSpec spec, SecureRandom secureRandom)
            throws InvalidAlgorithmParameterException, InvalidKeyException {

        if (publicKey == null) {
            throw new InvalidKeyException("Public key must not be null");
        }
        checkNoParameters(spec);

        // Translates and validates (Section 7.2) any ML-KEM public key
        MLKEMPublicKey key = MLKEMKeys.toPublicKey(publicKey);
        MLKEMKeys.requireParameterSet(requiredParameterSet, key.getParameterSet());

        return new MLKEMEncapsulatorProvider(key, secureRandom != null ? secureRandom : defaultRandom());
    }

    @Override
    public DecapsulatorSpi engineNewDecapsulator(PrivateKey privateKey, AlgorithmParameterSpec spec)
            throws InvalidAlgorithmParameterException, InvalidKeyException {

        if (privateKey == null) {
            throw new InvalidKeyException("Private key must not be null");
        }
        checkNoParameters(spec);

        // Translates and validates (Section 7.3, or seed consistency) any ML-KEM private key
        MLKEMPrivateKey key = MLKEMKeys.toPrivateKey(privateKey);
        MLKEMKeys.requireParameterSet(requiredParameterSet, key.getParameterSet());

        return new MLKEMDecapsulatorProvider(key);
    }

    private static void checkNoParameters(AlgorithmParameterSpec spec) throws InvalidAlgorithmParameterException {
        if (spec != null) {
            throw new InvalidAlgorithmParameterException("The ML-KEM algorithm does not take any parameters");
        }
    }

    private static SecureRandom defaultRandom() {
        try {
            return SecureRandom.getInstance("DRBG", DrbgParameters.instantiation(
                    DEFAULT_DRBG_STRENGTH, DrbgParameters.Capability.PR_AND_RESEED, null));
        } catch (NoSuchAlgorithmException e) {
            throw new ProviderException("DRBG SecureRandom is not available: " + e.getMessage());
        }
    }
}
