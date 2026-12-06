package com.mimiclone.fips203.decaps.mlkem;

import com.mimiclone.ConstantTime;
import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.decaps.DecapsulationException;
import com.mimiclone.fips203.decrypt.DecryptionException;
import com.mimiclone.fips203.decrypt.Decryptor;
import com.mimiclone.fips203.decrypt.kpke.KPKEDecryptor;
import com.mimiclone.fips203.encrypt.EncryptionException;
import com.mimiclone.fips203.encrypt.Encryptor;
import com.mimiclone.fips203.encrypt.kpke.KPKEEncryptor;
import com.mimiclone.fips203.hash.Hash;
import com.mimiclone.fips203.hash.HashException;
import com.mimiclone.fips203.hash.mlkem.MLKEMHash;
import com.mimiclone.fips203.key.DecapsulationKey;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.key.mlkem.MLKEMSharedSecretKey;
import com.mimiclone.fips203.message.CipherText;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import static com.mimiclone.CryptoUtils.zero;

@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public class MLKEMDecapsulator implements com.mimiclone.fips203.decaps.Decapsulator {

    private final ParameterSet parameterSet;

    private final Hash hash;
    private final Encryptor encryptor;
    private final Decryptor decryptor;

    public static MLKEMDecapsulator create(ParameterSet parameterSet) throws DecapsulationException {
        try {
            return new MLKEMDecapsulator(
                    parameterSet,
                    MLKEMHash.create(parameterSet),
                    KPKEEncryptor.create(parameterSet),
                    KPKEDecryptor.create(parameterSet)
            );
        } catch (HashException | EncryptionException | DecryptionException e) {
            throw new DecapsulationException(e.getMessage());
        }
    }

    /**
     * Implements Algorithm 18 (ML-KEM.Decaps_internal) of the FIPS203 Specification.
     * <p>
     * The re-encryption check (Line 9) and the choice between K' and K-bar are done without
     * data-dependent branches or early exits. The same work is done, in the same order, whether the
     * ciphertext is valid or not, so timing does not reveal which shared secret was returned. If it
     * did, an attacker could learn whether a chosen ciphertext re-encrypts correctly, which is the
     * oracle that chosen-ciphertext key-recovery attacks against ML-KEM rely on.
     * <p>
     * This is the internal algorithm: it checks argument presence and lengths, but does not perform the
     * Section 7.3 hash check, which {@link com.mimiclone.fips203.MimicloneFIPS203#decapsulate} runs before
     * calling it.
     *
     * @throws DecapsulationException if an argument is null or the wrong length, or a lower-level component fails
     */
    @Override
    public SharedSecretKey decapsulate(DecapsulationKey key, CipherText cipherText) throws DecapsulationException {

        // Validate inputs (presence only here; the lengths are checked on the local copies below)
        if (key == null) {
            throw new DecapsulationException("Decapsulation Key must not be null");
        }
        if (cipherText == null) {
            throw new DecapsulationException("CipherText must not be null");
        }

        int k = parameterSet.getK();

        // Secret intermediates, zeroed in the finally block whatever the outcome
        byte[] dk = null;
        byte[] dkPKE = null;
        byte[] h = null;
        byte[] z = null;
        byte[] mPrime = null;
        byte[] gInput = null;
        byte[] kPrimeAndRPrime = null;
        byte[] kPrime = null;
        byte[] rPrime = null;
        byte[] jInput = null;
        byte[] kBar = null;
        byte[] cPrime = null;

        try {

            // Copy of the decapsulation key: dk = dkPKE || ekPKE || h || z
            dk = key.getBytes();
            if (dk == null || dk.length != parameterSet.getDecapsulationKeyLength()) {
                throw new DecapsulationException("Decapsulation Key must be %d bytes".formatted(parameterSet.getDecapsulationKeyLength()));
            }

            // FIPS203:Algorithm18:Line1 -> dkPKE <- dk[0 : 384k]
            dkPKE = new byte[384 * k];
            System.arraycopy(dk, 0, dkPKE, 0, dkPKE.length);

            // FIPS203:Algorithm18:Line2 -> ekPKE <- dk[384k : 768k + 32] (public)
            byte[] ekPKE = new byte[384 * k + 32];
            System.arraycopy(dk, 384 * k, ekPKE, 0, ekPKE.length);

            // FIPS203:Algorithm18:Line3 -> h <- dk[768k + 32 : 768k + 64]
            h = new byte[32];
            System.arraycopy(dk, 768 * k + 32, h, 0, 32);

            // FIPS203:Algorithm18:Line4 -> z <- dk[768k + 64 : 768k + 96]
            z = new byte[32];
            System.arraycopy(dk, 768 * k + 64, z, 0, 32);

            // Ciphertext copy (public)
            byte[] c = cipherText.getBytes();
            if (c == null || c.length != parameterSet.getCiphertextLength()) {
                throw new DecapsulationException("CipherText must be %d bytes".formatted(parameterSet.getCiphertextLength()));
            }

            // FIPS203:Algorithm18:Line5 -> m' <- K-PKE.Decrypt(dkPKE, c)
            mPrime = decryptor.decrypt(dkPKE, c);

            // FIPS203:Algorithm18:Line6 -> (K', r') <- G(m' || h)
            gInput = new byte[mPrime.length + h.length];
            System.arraycopy(mPrime, 0, gInput, 0, mPrime.length);
            System.arraycopy(h, 0, gInput, mPrime.length, h.length);
            kPrimeAndRPrime = hash.gHash(gInput);
            kPrime = new byte[32];
            rPrime = new byte[32];
            System.arraycopy(kPrimeAndRPrime, 0, kPrime, 0, 32);
            System.arraycopy(kPrimeAndRPrime, 32, rPrime, 0, 32);

            // FIPS203:Algorithm18:Line7 -> K-bar <- J(z || c)
            // Always computed, so the valid and invalid paths do identical work.
            jInput = new byte[z.length + c.length];
            System.arraycopy(z, 0, jInput, 0, z.length);
            System.arraycopy(c, 0, jInput, z.length, c.length);
            kBar = hash.jHash(jInput);

            // FIPS203:Algorithm18:Line8 -> c' <- K-PKE.Encrypt(ekPKE, m', r')
            cPrime = encryptor.encrypt(ekPKE, mPrime, rPrime);

            // FIPS203:Algorithm18:Lines9-11 -> if c != c' then K' <- K-bar
            // Constant time: mask is 0 when c == c' and all ones otherwise, and the select is branch-free.
            int rejectMask = ConstantTime.notEqualMask(c, cPrime);
            byte[] sharedSecret = new byte[32];
            ConstantTime.select(rejectMask, kPrime, kBar, sharedSecret);

            // FIPS203:Algorithm18:Line12 -> return K'
            // MLKEMSharedSecretKey takes ownership of sharedSecret (it is not copied).
            return MLKEMSharedSecretKey.create(sharedSecret);

        } catch (HashException | EncryptionException | DecryptionException | FIPS203Exception e) {
            // Lower-level component failures (FIPS203Exception comes from ConstantTime)
            throw new DecapsulationException(e.getMessage());
        } finally {
            // ZERO: every secret intermediate, on both the accept and reject paths and on exceptions
            zeroIfPresent(dk);
            zeroIfPresent(dkPKE);
            zeroIfPresent(h);
            zeroIfPresent(z);
            zeroIfPresent(mPrime);
            zeroIfPresent(gInput);
            zeroIfPresent(kPrimeAndRPrime);
            zeroIfPresent(kPrime);
            zeroIfPresent(rPrime);
            zeroIfPresent(jInput);
            zeroIfPresent(kBar);
            // c' is a deterministic function of m' and r', so treat it as secret as well
            zeroIfPresent(cPrime);
        }
    }

    private static void zeroIfPresent(byte[] bytes) {
        if (bytes != null) {
            zero(bytes);
        }
    }
}
