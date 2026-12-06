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
import com.mimiclone.fips203.validate.InputValidationException;
import com.mimiclone.fips203.validate.InputValidator;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.util.Arrays;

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
 * This class is stateless and thread-safe. It does not keep or modify the arrays passed to it.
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
    public void checkEncapsulationKey(byte[] ek) throws InputValidationException {

        if (ek == null) {
            throw new InputValidationException("Encapsulation Key must not be null");
        }

        if (ek.length != parameterSet.getEncapsulationKeyLength()) {
            throw new InputValidationException("Encapsulation Key has incorrect Length");
        }

        for (int i = 0; i < parameterSet.getK(); i++) {
            byte[] polyBytes = Arrays.copyOfRange(ek, 384 * i, 384 * (i + 1));
            byte[] reEncoded;
            try {
                reEncoded = codec.byteEncode(12, codec.byteDecode(12, polyBytes));
            } catch (CodecException e) {
                throw new InputValidationException(e.getMessage());
            }
            if (!Arrays.equals(reEncoded, polyBytes)) {
                throw new InputValidationException(
                        "Encapsulation Key failed the modulus check (coefficient not reduced mod q)");
            }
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
    public void checkDecapsulationKey(byte[] dk) throws InputValidationException {

        if (dk == null) {
            throw new InputValidationException("Decapsulation Key must not be null");
        }

        if (dk.length != parameterSet.getDecapsulationKeyLength()) {
            throw new InputValidationException("Decapsulation Key has incorrect Length");
        }

        int k = parameterSet.getK();
        byte[] embeddedEk = Arrays.copyOfRange(dk, 384 * k, 768 * k + 32);
        byte[] embeddedHash = Arrays.copyOfRange(dk, 768 * k + 32, 768 * k + 64);

        boolean hashMatches;
        try {
            hashMatches = ConstantTime.areEqual(hash.hHash(embeddedEk), embeddedHash);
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
    public void checkCipherText(byte[] c) throws InputValidationException {

        if (c == null) {
            throw new InputValidationException("CipherText must not be null");
        }

        if (c.length != parameterSet.getCiphertextLength()) {
            throw new InputValidationException("CipherText has incorrect Length");
        }

    }
}
