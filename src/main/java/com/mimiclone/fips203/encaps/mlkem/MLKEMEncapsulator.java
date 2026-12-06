package com.mimiclone.fips203.encaps.mlkem;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.EncapsulationException;
import com.mimiclone.fips203.encrypt.EncryptionException;
import com.mimiclone.fips203.encrypt.Encryptor;
import com.mimiclone.fips203.encrypt.kpke.KPKEEncryptor;
import com.mimiclone.fips203.hash.Hash;
import com.mimiclone.fips203.hash.HashException;
import com.mimiclone.fips203.hash.mlkem.MLKEMHash;
import com.mimiclone.fips203.key.EncapsulationKey;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.nio.ByteBuffer;

@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public class MLKEMEncapsulator implements com.mimiclone.fips203.encaps.Encapsulator {

    private final Hash hash;
    private final Encryptor encryptor;

    public static MLKEMEncapsulator create(ParameterSet parameterSet) throws EncapsulationException {
        try {
            return new MLKEMEncapsulator(
                    MLKEMHash.create(parameterSet),
                    KPKEEncryptor.create(parameterSet)
            );
        } catch (HashException | EncryptionException e) {
            throw new EncapsulationException(e.getMessage());
        }
    }

    /**
     * Implements Algorithm 17 (ML-KEM.Encaps_internal) of the FIPS203 Standard.
     * This is the internal algorithm: it does not perform the Section 7.2 input checks, which
     * {@link com.mimiclone.fips203.MimicloneFIPS203#encapsulate} runs before calling it.
     *
     * @param ek The encapsulation key
     * @param entropy 32 bytes of randomness (m)
     * @return The shared secret key and ciphertext
     * @throws EncapsulationException if an argument is null or the wrong length, or a lower-level component fails
     */
    @Override
    public Encapsulation encapsulate(EncapsulationKey ek, byte[] entropy) throws EncapsulationException {

        // Validate inputs (lengths are public)
        if (ek == null) {
            throw new EncapsulationException("Encapsulation Key must not be null");
        }
        if (entropy == null || entropy.length != 32) {
            throw new EncapsulationException("Entropy must be 32 bytes");
        }

        try {
            return encapsulateValidated(ek, entropy);
        } catch (HashException | EncryptionException e) {
            throw new EncapsulationException(e.getMessage());
        }
    }

    private Encapsulation encapsulateValidated(EncapsulationKey ek, byte[] entropy) {

        // Derive encapsulation key hash
        byte[] ekHash = hash.hHash(ek.getBytes());

        // Concatenate entropy and encapsulation key hash
        byte[] entropyAndKeyHash = ByteBuffer.allocate(64).put(entropy).put(ekHash).array();

        // Generate the shared secret and randomness
        byte[] sharedSecretAndRandom = hash.gHash(entropyAndKeyHash);

        // Split out the shared secret and randomness
        ByteBuffer sharedSecretAndRandomBuffer = ByteBuffer.wrap(sharedSecretAndRandom);

        // Split out shared secret
        byte[] sharedSecretBytes = new byte[32];
        sharedSecretAndRandomBuffer.get(sharedSecretBytes);

        // Split out random
        byte[] random = new byte[32];
        sharedSecretAndRandomBuffer.get(random);

        // Generate cipherText bytes
        byte[] cipherTextBytes = encryptor.encrypt(ek.getBytes(), entropy, random);

        return MLKEMEncapsulation.build(sharedSecretBytes, cipherTextBytes);
    }

}
