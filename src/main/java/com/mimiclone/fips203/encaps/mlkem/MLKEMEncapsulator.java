package com.mimiclone.fips203.encaps.mlkem;

import com.mimiclone.fips203.FIPS203Exception;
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
import com.mimiclone.fips203.key.mlkem.MLKEMSharedSecretKey;
import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;
import com.mimiclone.secure.SecureArena;
import com.mimiclone.secure.Workspace;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;

import static com.mimiclone.fips203.poly.Polynomials.hasBytes;
import static com.mimiclone.fips203.poly.Polynomials.operationWorkspaceBytes;

/**
 * ML-KEM encapsulation (FIPS 203 Algorithm 17).
 * <p>
 * The secret intermediates (H(ek), the pair (K, r) and everything K-PKE.Encrypt derives from r) live in one
 * {@link Workspace} that is wiped and freed before {@link #encapsulate} returns.
 */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public class MLKEMEncapsulator implements com.mimiclone.fips203.encaps.Encapsulator {

    private final ParameterSet parameterSet;
    private final Hash hash;
    private final Encryptor encryptor;

    public static MLKEMEncapsulator create(ParameterSet parameterSet) throws EncapsulationException {
        try {
            return new MLKEMEncapsulator(
                    parameterSet,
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
     * @param keyArena where to allocate the shared secret key, or null for memory the key owns
     * @return The shared secret key and ciphertext
     * @throws EncapsulationException if an argument is null or the wrong length, or a lower-level component fails
     */
    @Override
    public Encapsulation encapsulate(EncapsulationKey ek, MemorySegment entropy, SecureArena keyArena)
            throws EncapsulationException {

        // Validate inputs (lengths are public)
        if (ek == null) {
            throw new EncapsulationException("Encapsulation Key must not be null");
        }
        if (!hasBytes(entropy, 32)) {
            throw new EncapsulationException("Entropy must be 32 bytes");
        }

        try (Workspace workspace = Workspace.open(operationWorkspaceBytes(parameterSet.getK()))) {
            return encapsulateValidated(ek, entropy, workspace, keyArena);
        } catch (HashException | EncryptionException | FIPS203Exception e) {
            // FIPS203Exception: keyArena was closed
            throw new EncapsulationException(e.getMessage());
        }
    }

    private Encapsulation encapsulateValidated(EncapsulationKey ek, MemorySegment m, Workspace workspace,
                                               SecureArena keyArena) {

        // ek and the ciphertext are public, so they can stay on the heap
        MemorySegment ekBytes = MemorySegment.ofArray(ek.getBytes());
        byte[] cipherText = new byte[parameterSet.getCiphertextLength()];

        // Line 1: (K, r) <- G(m || H(ek))
        MemorySegment ekHash = workspace.allocate(32);
        hash.hHash(ekBytes, ekHash);
        MemorySegment sharedSecretAndRandom = workspace.allocate(64);
        hash.gHash(sharedSecretAndRandom, m, ekHash);

        // Line 2: c <- K-PKE.Encrypt(ek, m, r)
        encryptor.encrypt(ekBytes, m, sharedSecretAndRandom.asSlice(32, 32), MemorySegment.ofArray(cipherText), workspace);

        // Line 3: return (K, c). The shared secret key copies K into its own native memory.
        MemorySegment k = sharedSecretAndRandom.asSlice(0, 32);
        return new MLKEMEncapsulation(
                keyArena == null ? MLKEMSharedSecretKey.create(k) : MLKEMSharedSecretKey.create(k, keyArena),
                MLKEMCipherText.create(cipherText));
    }

}
