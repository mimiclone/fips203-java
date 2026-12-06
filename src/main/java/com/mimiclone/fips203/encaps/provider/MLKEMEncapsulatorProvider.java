package com.mimiclone.fips203.encaps.provider;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.EncapsulationException;
import com.mimiclone.fips203.encaps.Encapsulator;
import com.mimiclone.fips203.encaps.mlkem.MLKEMEncapsulator;
import com.mimiclone.fips203.key.provider.MLKEMPublicKey;

import javax.crypto.KEM;
import javax.crypto.KEMSpi;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.ProviderException;
import java.security.SecureRandom;

import static com.mimiclone.CryptoUtils.zero;

/**
 * JCA {@link KEMSpi.EncapsulatorSpi} for ML-KEM (FIPS 203 Algorithm 20, ML-KEM.Encaps).
 * <p>
 * Created by {@link com.mimiclone.fips203.provider.MLKEMProvider#engineNewEncapsulator}, which has already
 * run the Section 7.2 checks on the key. Immutable and safe for concurrent use, as {@link KEMSpi} requires,
 * provided the supplied {@link SecureRandom} is.
 * <p>
 * Argument errors throw the exceptions the {@link KEMSpi.EncapsulatorSpi#engineEncapsulate} contract
 * specifies ({@link IndexOutOfBoundsException}, {@link NullPointerException},
 * {@link UnsupportedOperationException}). Unexpected internal failures throw {@link ProviderException}.
 */
public final class MLKEMEncapsulatorProvider implements KEMSpi.EncapsulatorSpi {

    private static final int SHARED_SECRET_LENGTH = 32;

    private final MLKEMPublicKey publicKey;
    private final SecureRandom random;
    private final Encapsulator encapsulator;

    public MLKEMEncapsulatorProvider(MLKEMPublicKey publicKey, SecureRandom random) {
        this.publicKey = publicKey;
        this.random = random;
        try {
            this.encapsulator = MLKEMEncapsulator.create(publicKey.getParameterSet());
        } catch (EncapsulationException e) {
            throw new ProviderException(e.getMessage());
        }
    }

    @Override
    public KEM.Encapsulated engineEncapsulate(int from, int to, String algorithm) {

        // Argument checks required by the KEMSpi contract
        if (from < 0 || from > to || to > SHARED_SECRET_LENGTH) {
            throw new IndexOutOfBoundsException("Invalid range [%d, %d) for a %d-byte shared secret".formatted(
                    from, to, SHARED_SECRET_LENGTH));
        }
        if (algorithm == null) {
            throw new NullPointerException("Secret key algorithm must not be null");
        }
        if (from == to || algorithm.isEmpty()) {
            throw new UnsupportedOperationException("An empty key or empty algorithm name is not supported");
        }

        // FIPS203:Algorithm20:Line1 -> m, 32 random bytes
        byte[] m = new byte[32];
        byte[] sharedSecret = null;
        Encapsulation encapsulation = null;
        try {
            random.nextBytes(m);
            encapsulation = encapsulator.encapsulate(publicKey, m);
            sharedSecret = encapsulation.getSharedSecretKey().getBytes();
            SecretKey key = new SecretKeySpec(sharedSecret, from, to - from, algorithm);
            return new KEM.Encapsulated(key, encapsulation.getCipherText().getBytes(), null);
        } catch (EncapsulationException | FIPS203Exception e) {
            // FIPS203Exception: the public key was destroyed after the encapsulator was created
            throw new ProviderException("ML-KEM encapsulation failed: " + e.getMessage());
        } finally {
            // ZERO: m, the shared secret copy and the library's shared secret key
            zero(m);
            if (sharedSecret != null) {
                zero(sharedSecret);
            }
            if (encapsulation != null) {
                encapsulation.getSharedSecretKey().destroy();
            }
        }
    }

    @Override
    public int engineSecretSize() {
        return SHARED_SECRET_LENGTH;
    }

    @Override
    public int engineEncapsulationSize() {
        return publicKey.getParameterSet().getCiphertextLength();
    }
}
