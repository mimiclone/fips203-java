package com.mimiclone.fips203.decaps.provider;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.decaps.DecapsulationException;
import com.mimiclone.fips203.decaps.Decapsulator;
import com.mimiclone.fips203.decaps.mlkem.MLKEMDecapsulator;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.key.provider.MLKEMPrivateKey;
import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;

import javax.crypto.DecapsulateException;
import javax.crypto.KEMSpi;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.ProviderException;

import static com.mimiclone.CryptoUtils.zero;

/**
 * JCA {@link KEMSpi.DecapsulatorSpi} for ML-KEM (FIPS 203 Algorithm 21, ML-KEM.Decaps).
 * <p>
 * Created by {@link com.mimiclone.fips203.provider.MLKEMProvider#engineNewDecapsulator}, which has already
 * run the Section 7.3 checks on the key. Immutable and safe for concurrent use, as {@link KEMSpi} requires.
 * The private key is referenced, not copied, so destroying the key also disables this decapsulator.
 * <p>
 * A ciphertext of the wrong length throws {@link DecapsulateException}. A ciphertext of the right length that
 * is invalid yields the implicit-rejection key, as FIPS 203 specifies. Argument errors throw the exceptions the
 * {@link KEMSpi.DecapsulatorSpi#engineDecapsulate} contract specifies.
 */
public final class MLKEMDecapsulatorProvider implements KEMSpi.DecapsulatorSpi {

    private static final int SHARED_SECRET_LENGTH = 32;

    private final MLKEMPrivateKey privateKey;
    private final Decapsulator decapsulator;

    public MLKEMDecapsulatorProvider(MLKEMPrivateKey privateKey) {
        this.privateKey = privateKey;
        try {
            this.decapsulator = MLKEMDecapsulator.create(privateKey.getParameterSet());
        } catch (DecapsulationException e) {
            throw new ProviderException(e.getMessage());
        }
    }

    @Override
    public SecretKey engineDecapsulate(byte[] encapsulation, int from, int to, String algorithm) throws DecapsulateException {

        // Argument checks required by the KEMSpi contract
        if (encapsulation == null) {
            throw new NullPointerException("Encapsulation must not be null");
        }
        if (algorithm == null) {
            throw new NullPointerException("Secret key algorithm must not be null");
        }
        if (from < 0 || from > to || to > SHARED_SECRET_LENGTH) {
            throw new IndexOutOfBoundsException("Invalid range [%d, %d) for a %d-byte shared secret".formatted(
                    from, to, SHARED_SECRET_LENGTH));
        }
        if (from == to || algorithm.isEmpty()) {
            throw new UnsupportedOperationException("An empty key or empty algorithm name is not supported");
        }

        // FIPS 203 Section 7.3, ciphertext type check
        if (encapsulation.length != privateKey.getParameterSet().getCiphertextLength()) {
            throw new DecapsulateException("Invalid key encapsulation message length: expected %d bytes, was %d".formatted(
                    privateKey.getParameterSet().getCiphertextLength(), encapsulation.length));
        }

        SharedSecretKey sharedSecretKey = null;
        byte[] sharedSecret = null;
        try {
            sharedSecretKey = decapsulator.decapsulate(privateKey, MLKEMCipherText.create(encapsulation));
            sharedSecret = sharedSecretKey.getBytes();
            return new SecretKeySpec(sharedSecret, from, to - from, algorithm);
        } catch (DecapsulationException e) {
            throw new DecapsulateException("ML-KEM decapsulation failed: " + e.getMessage());
        } catch (FIPS203Exception e) {
            // The private key was destroyed after the decapsulator was created
            throw new ProviderException("ML-KEM decapsulation failed: " + e.getMessage());
        } finally {
            // ZERO: the shared secret copy and the library's shared secret key
            if (sharedSecret != null) {
                zero(sharedSecret);
            }
            if (sharedSecretKey != null) {
                sharedSecretKey.destroy();
            }
        }
    }

    @Override
    public int engineSecretSize() {
        return SHARED_SECRET_LENGTH;
    }

    @Override
    public int engineEncapsulationSize() {
        return privateKey.getParameterSet().getCiphertextLength();
    }
}
