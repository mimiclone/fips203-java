package com.mimiclone.fips203.encaps.provider;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.EncapsulationException;
import com.mimiclone.fips203.encaps.Encapsulator;
import com.mimiclone.fips203.encaps.mlkem.MLKEMEncapsulator;
import com.mimiclone.fips203.key.provider.MLKEMPublicKey;
import com.mimiclone.fips203.key.provider.MLKEMSecretKey;
import com.mimiclone.secure.SecureArena;
import com.mimiclone.secure.Wipe;

import javax.crypto.KEM;
import javax.crypto.KEMSpi;
import javax.crypto.SecretKey;
import java.lang.foreign.MemorySegment;
import java.security.ProviderException;
import java.security.SecureRandom;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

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
        Encapsulation encapsulation = null;
        try (SecureArena arena = SecureArena.ofConfined()) {
            MemorySegment mSegment;
            try {
                random.nextBytes(m);
                mSegment = arena.allocateFrom(JAVA_BYTE, m);
            } finally {
                Wipe.wipe(m);
            }
            encapsulation = encapsulator.encapsulate(publicKey, mSegment);

            // The requested range of the shared secret, copied native to native into the returned key
            SecretKey key = MLKEMSecretKey.create(algorithm,
                    encapsulation.getSharedSecretKey().asReadOnlySegment().asSlice(from, to - from));
            return new KEM.Encapsulated(key, encapsulation.getCipherText().getBytes(), null);
        } catch (EncapsulationException | FIPS203Exception e) {
            // FIPS203Exception: the public key was destroyed after the encapsulator was created
            throw new ProviderException("ML-KEM encapsulation failed: " + e.getMessage());
        } finally {
            // The library's shared secret key: the returned SecretKey holds its own copy of the range
            if (encapsulation != null) {
                encapsulation.close();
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
