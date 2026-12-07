package com.mimiclone.fips203.validate.mlkem;

import com.mimiclone.ConstantTime;
import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.codec.Codec;
import com.mimiclone.fips203.codec.CodecException;
import com.mimiclone.fips203.codec.mlkem.MLKEMCodec;
import com.mimiclone.fips203.hash.Hash;
import com.mimiclone.fips203.hash.HashException;
import com.mimiclone.fips203.hash.mlkem.MLKEMHash;
import com.mimiclone.fips203.poly.Polynomials;
import com.mimiclone.fips203.validate.InputValidationException;
import com.mimiclone.fips203.validate.InputValidator;
import com.mimiclone.secure.Workspace;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;

/**
 * ML-KEM implementation of the FIPS 203 Section 7.2 and 7.3 input checks.
 * <p>
 * {@link com.mimiclone.fips203.MimicloneFIPS203} runs these on every call to {@code encapsulate} and
 * {@code decapsulate}. {@link com.mimiclone.fips203.key.check.mlkem.MLKEMKeyPairChecker} uses them for
 * its explicit key checks. Both translate {@link InputValidationException} into their own exception type.
 * <p>
 * Every check is against a fixed property of the key or the ciphertext length, and none depends on secret
 * key material in a way an attacker can vary. So rejecting does not create a decapsulation oracle.
 * Ciphertexts of the correct length are never rejected; they go through implicit rejection in
 * Algorithm 18 instead.
 * <p>
 * This class is stateless and thread-safe. It does not keep or modify the segments passed to it.
 */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public final class MLKEMInputValidator implements InputValidator {

    private final ParameterSet parameterSet;
    private final Codec codec;
    private final Hash hash;

    public static MLKEMInputValidator create(ParameterSet parameterSet) throws InputValidationException {
        try {
            return new MLKEMInputValidator(parameterSet, MLKEMCodec.create(parameterSet.getQ()), MLKEMHash.create(parameterSet));
        } catch (HashException e) {
            throw new InputValidationException(e.getMessage());
        }
    }

    /**
     * Section 7.2, encapsulation key check.
     * <ol>
     *   <li>Type check: {@code ek} is {@code 384k + 32} bytes.</li>
     *   <li>Modulus check: {@code ByteEncode_12(ByteDecode_12(ek[0 : 384k])) == ek[0 : 384k]}, i.e. every
     *       12-bit coefficient of t-hat is already reduced mod q.</li>
     * </ol>
     * The encapsulation key is public, so this check need not be constant time.
     */
    @Override
    public void checkEncapsulationKey(MemorySegment ek) throws InputValidationException {

        // Type check
        if (ek == null) {
            throw new InputValidationException("Encapsulation Key must not be null");
        }
        if (ek.byteSize() != parameterSet.getEncapsulationKeyLength()) {
            throw new InputValidationException("Encapsulation Key has incorrect Length");
        }

        // Modulus check, one 384-byte polynomial at a time (ek is public, so this need not be constant time)
        try (Workspace workspace = Workspace.open(Polynomials.BYTES + 384)) {
            MemorySegment polynomial = Polynomials.allocate(workspace, 1);
            MemorySegment reEncoded = workspace.allocate(384);
            for (int i = 0; i < parameterSet.getK(); i++) {
                MemorySegment polyBytes = ek.asSlice(384L * i, 384);
                codec.byteDecode(12, polyBytes, polynomial);
                codec.byteEncode(12, polynomial, reEncoded);
                if (MemorySegment.mismatch(reEncoded, 0, 384, polyBytes, 0, 384) != -1) {
                    throw new InputValidationException(
                            "Encapsulation Key failed the modulus check (coefficient not reduced mod q)");
                }
            }
        } catch (CodecException e) {
            throw new InputValidationException(e.getMessage());
        }
    }

    /**
     * Section 7.3, decapsulation key checks (steps 2 and 3).
     * <ol>
     *   <li>Type check: {@code dk} is {@code 768k + 96} bytes.</li>
     *   <li>Hash check: {@code H(dk[384k : 768k + 32]) == dk[768k + 32 : 768k + 64]}, i.e. the embedded hash
     *       of the encapsulation key matches the embedded encapsulation key.</li>
     * </ol>
     * Only the public parts of {@code dk} (the embedded ek and its hash) are read. The comparison is
     * constant time anyway.
     */
    @Override
    public void checkDecapsulationKey(MemorySegment dk) throws InputValidationException {

        // Type check
        if (dk == null) {
            throw new InputValidationException("Decapsulation Key must not be null");
        }
        if (dk.byteSize() != parameterSet.getDecapsulationKeyLength()) {
            throw new InputValidationException("Decapsulation Key has incorrect Length");
        }

        // Hash check: H(dk[384k : 768k + 32]) == dk[768k + 32 : 768k + 64]
        int k = parameterSet.getK();
        MemorySegment embeddedEk = dk.asSlice(384L * k, 384L * k + 32);
        MemorySegment embeddedHash = dk.asSlice(768L * k + 32, 32);

        boolean hashMatches;
        try (Workspace workspace = Workspace.open(32)) {
            MemorySegment computedHash = workspace.allocate(32);
            hash.hHash(embeddedEk, computedHash);
            hashMatches = ConstantTime.areEqual(computedHash, embeddedHash);
        } catch (HashException | FIPS203Exception e) {
            throw new InputValidationException(e.getMessage());
        }

        if (!hashMatches) {
            throw new InputValidationException(
                    "Decapsulation Key failed the hash check (embedded H(ek) does not match)");
        }
    }

    /**
     * Section 7.3, ciphertext type check (step 1): {@code c} is {@code 32(du * k + dv)} bytes.
     */
    @Override
    public void checkCipherText(MemorySegment c) throws InputValidationException {

        if (c == null) {
            throw new InputValidationException("CipherText must not be null");
        }
        if (c.byteSize() != parameterSet.getCiphertextLength()) {
            throw new InputValidationException("CipherText has incorrect Length");
        }
    }
}
