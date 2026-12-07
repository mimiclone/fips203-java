package com.mimiclone.fips203.key.gen.provider;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.key.encode.KeyEncoder;
import com.mimiclone.fips203.key.provider.MLKEMKeys;
import com.mimiclone.secure.SecureArena;
import com.mimiclone.secure.Wipe;

import java.lang.foreign.MemorySegment;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.NamedParameterSpec;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * JCA {@code KeyPairGenerator} for ML-KEM (FIPS 203 Algorithm 19, ML-KEM.KeyGen).
 * <p>
 * Behavior follows the JDK's own ML-KEM implementation:
 * <ul>
 *   <li>The generic {@code "ML-KEM"} service defaults to ML-KEM-768. It can be switched with
 *       {@code initialize(new NamedParameterSpec("ML-KEM-512"))} (or 768 or 1024).</li>
 *   <li>A service registered for a specific parameter set accepts only that parameter set's name.</li>
 *   <li>{@code initialize(int keysize)} is not supported, because ML-KEM parameter sets are named, not
 *       sized.</li>
 * </ul>
 * Each key pair is derived from a fresh 64-byte seed d || z, taken from the caller's {@link SecureRandom} or,
 * if none was given, from a DRBG with prediction resistance at 256-bit strength (the same configuration
 * {@link com.mimiclone.fips203.MimicloneFIPS203} uses). The private key keeps the seed, so it encodes in the
 * compact RFC 9935 {@code seed} form.
 * <p>
 * As with any JCA {@code KeyPairGenerator}, an instance is not meant for concurrent use from several threads.
 */
public final class MLKEMKeyGenerationProvider extends KeyPairGeneratorSpi {

    private static final ParameterSet DEFAULT_PARAMETER_SET = ParameterSet.ML_KEM_768;
    private static final int DEFAULT_DRBG_STRENGTH = 256;

    /** The parameter set this instance is restricted to, or null for the generic {@code "ML-KEM"} service. */
    private final ParameterSet requiredParameterSet;

    private ParameterSet parameterSet;
    private SecureRandom random;

    public MLKEMKeyGenerationProvider(ParameterSet requiredParameterSet) {
        this.requiredParameterSet = requiredParameterSet;
        this.parameterSet = requiredParameterSet != null ? requiredParameterSet : DEFAULT_PARAMETER_SET;
    }

    /**
     * Not supported: ML-KEM parameter sets are selected by name.
     *
     * @throws InvalidParameterException always (the exception {@code KeyPairGeneratorSpi} specifies)
     */
    @Override
    public void initialize(int keysize, SecureRandom random) {
        throw new InvalidParameterException("keysize not supported; use a NamedParameterSpec such as \"ML-KEM-768\"");
    }

    /**
     * Selects the parameter set with a {@link NamedParameterSpec} ({@code "ML-KEM-512"}, {@code "ML-KEM-768"} or
     * {@code "ML-KEM-1024"}).
     *
     * @param random the randomness source for key generation, or null to use the default DRBG
     */
    @Override
    public void initialize(AlgorithmParameterSpec params, SecureRandom random) throws InvalidAlgorithmParameterException {
        if (!(params instanceof NamedParameterSpec named)) {
            throw new InvalidAlgorithmParameterException("Unsupported AlgorithmParameterSpec: " +
                    (params == null ? "null" : params.getClass().getName()) + " (use a NamedParameterSpec)");
        }
        ParameterSet requested = ParameterSet.fromName(named.getName())
                .orElseThrow(() -> new InvalidAlgorithmParameterException("Unsupported parameter set name: " + named.getName()));
        if (requiredParameterSet != null && requested != requiredParameterSet) {
            throw new InvalidAlgorithmParameterException("Unsupported parameter set name: " + named.getName());
        }
        this.parameterSet = requested;
        this.random = random;
    }

    @Override
    public KeyPair generateKeyPair() {
        // FIPS203:Algorithm19:Lines1-2 -> d and z, 32 random bytes each (as one 64-byte seed d || z). SecureRandom
        // can only fill a heap array, so the seed is moved into wiped native memory at once and the array is wiped.
        byte[] randomBytes = new byte[KeyEncoder.SEED_LENGTH];
        try (SecureArena arena = SecureArena.ofConfined()) {
            MemorySegment seed;
            try {
                randomSource().nextBytes(randomBytes);
                seed = arena.allocateFrom(JAVA_BYTE, randomBytes);
            } finally {
                Wipe.wipe(randomBytes);
            }
            return MLKEMKeys.keyPairFromSeed(parameterSet, seed);
        } catch (InvalidKeyException e) {
            // Not reachable for a correctly sized seed; report as a provider failure
            throw new ProviderException("ML-KEM key generation failed: " + e.getMessage());
        }
    }

    private SecureRandom randomSource() {
        if (random == null) {
            try {
                random = SecureRandom.getInstance("DRBG", DrbgParameters.instantiation(
                        DEFAULT_DRBG_STRENGTH, DrbgParameters.Capability.PR_AND_RESEED, null));
            } catch (NoSuchAlgorithmException e) {
                throw new ProviderException("DRBG SecureRandom is not available: " + e.getMessage());
            }
        }
        return random;
    }
}
