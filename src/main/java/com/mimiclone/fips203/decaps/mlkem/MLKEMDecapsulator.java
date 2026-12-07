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
import com.mimiclone.secure.SecureArena;
import com.mimiclone.secure.Workspace;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;

import static com.mimiclone.fips203.poly.Polynomials.operationWorkspaceBytes;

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
     * Every secret intermediate (the copy of dk, m', K', r', K-bar, c' and everything K-PKE derives from them) is a
     * slice of one {@link Workspace}, which is wiped and freed before this method returns or throws.
     * <p>
     * This is the internal algorithm: it checks argument presence and lengths, but does not perform the
     * Section 7.3 hash check, which {@link com.mimiclone.fips203.MimicloneFIPS203#decapsulate} runs before
     * calling it.
     *
     * @throws DecapsulationException if an argument is null or the wrong length, or a lower-level component fails
     */
    @Override
    public SharedSecretKey decapsulate(DecapsulationKey key, CipherText cipherText, SecureArena keyArena)
            throws DecapsulationException {

        // Validate inputs (presence only here; the lengths are checked below)
        if (key == null) {
            throw new DecapsulationException("Decapsulation Key must not be null");
        }
        if (cipherText == null) {
            throw new DecapsulationException("CipherText must not be null");
        }

        // The ciphertext is public
        byte[] c = cipherText.getBytes();
        if (c == null || c.length != parameterSet.getCiphertextLength()) {
            throw new DecapsulationException("CipherText must be %d bytes".formatted(parameterSet.getCiphertextLength()));
        }

        try (Workspace workspace = Workspace.open(operationWorkspaceBytes(parameterSet.getK()))) {

            // Copy dk into the workspace. For this library's keys this is a native-to-native copy; other
            // implementations go through the Key.copyTo default, which wipes its temporary heap copy.
            if (key.length() != parameterSet.getDecapsulationKeyLength()) {
                throw new DecapsulationException("Decapsulation Key must be %d bytes".formatted(parameterSet.getDecapsulationKeyLength()));
            }
            MemorySegment dk = workspace.allocate(parameterSet.getDecapsulationKeyLength());
            key.copyTo(dk);

            return decapsulateValidated(dk, MemorySegment.ofArray(c), workspace, keyArena);

        } catch (HashException | EncryptionException | DecryptionException | FIPS203Exception e) {
            // Lower-level component failures (FIPS203Exception comes from ConstantTime, a destroyed key or a closed
            // keyArena)
            throw new DecapsulationException(e.getMessage());
        }
    }

    private SharedSecretKey decapsulateValidated(MemorySegment dk, MemorySegment c, Workspace workspace,
                                                 SecureArena keyArena) {

        int k = parameterSet.getK();

        // Lines 1-4: dkPKE, ekPKE (public), h and z, as slices of dk = dkPKE || ekPKE || h || z
        MemorySegment dkPKE = dk.asSlice(0, 384L * k);
        MemorySegment ekPKE = dk.asSlice(384L * k, 384L * k + 32);
        MemorySegment h = dk.asSlice(768L * k + 32, 32);
        MemorySegment z = dk.asSlice(768L * k + 64, 32);

        // Line 5: m' <- K-PKE.Decrypt(dkPKE, c)
        MemorySegment mPrime = workspace.allocate(32);
        decryptor.decrypt(dkPKE, c, mPrime, workspace);

        // Line 6: (K', r') <- G(m' || h)
        MemorySegment kPrimeAndRPrime = workspace.allocate(64);
        hash.gHash(kPrimeAndRPrime, mPrime, h);
        MemorySegment kPrime = kPrimeAndRPrime.asSlice(0, 32);
        MemorySegment rPrime = kPrimeAndRPrime.asSlice(32, 32);

        // Line 7: K-bar <- J(z || c). Always computed, so the valid and invalid paths do identical work.
        MemorySegment kBar = workspace.allocate(32);
        hash.jHash(kBar, z, c);

        // Line 8: c' <- K-PKE.Encrypt(ekPKE, m', r')
        MemorySegment cPrime = workspace.allocate(parameterSet.getCiphertextLength());
        encryptor.encrypt(ekPKE, mPrime, rPrime, cPrime, workspace);

        // Lines 9-11: if c != c' then K' <- K-bar
        // Constant time: mask is 0 when c == c' and all ones otherwise, and the select is branch-free.
        int rejectMask = ConstantTime.notEqualMask(c, cPrime);
        MemorySegment sharedSecret = workspace.allocate(32);
        ConstantTime.select(rejectMask, kPrime, kBar, sharedSecret);

        // Line 12: return K'. The shared secret key copies it into its own native memory.
        return keyArena == null
                ? MLKEMSharedSecretKey.create(sharedSecret)
                : MLKEMSharedSecretKey.create(sharedSecret, keyArena);
    }
}
