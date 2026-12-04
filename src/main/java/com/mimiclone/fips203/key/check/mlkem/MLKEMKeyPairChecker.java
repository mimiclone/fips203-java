package com.mimiclone.fips203.key.check.mlkem;

import com.mimiclone.CryptoUtils;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.codec.Codec;
import com.mimiclone.fips203.codec.MLKEMCodec;
import com.mimiclone.fips203.decaps.Decapsulator;
import com.mimiclone.fips203.decaps.mlkem.MLKEMDecapsulator;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.Encapsulator;
import com.mimiclone.fips203.encaps.mlkem.MLKEMEncapsulator;
import com.mimiclone.fips203.hash.Hash;
import com.mimiclone.fips203.hash.MLKEMHash;
import com.mimiclone.fips203.key.DecapsulationKey;
import com.mimiclone.fips203.key.EncapsulationKey;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.key.check.KeyPairCheckException;
import com.mimiclone.fips203.key.check.KeyPairChecker;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.security.SecureRandom;
import java.util.Arrays;

@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public final class MLKEMKeyPairChecker implements KeyPairChecker {

    private final ParameterSet parameterSet;

    private final SecureRandom secureRandom;

    private final Encapsulator encapsulator;

    private final Decapsulator decapsulator;

    final Codec codec;

    final Hash hash;

    public static MLKEMKeyPairChecker create(
            ParameterSet parameterSet,
            SecureRandom secureRandom
    ) {
        return new MLKEMKeyPairChecker(
                parameterSet,
                secureRandom,
                MLKEMEncapsulator.create(parameterSet),
                MLKEMDecapsulator.create(parameterSet),
                MLKEMCodec.create(parameterSet),
                MLKEMHash.create(parameterSet)
        );
    }

    @Override
    public void checkKeyPair(KeyPair keyPair) throws KeyPairCheckException {

        // CHECK -> Encapsulation Key
        checkEncapsulationKey(keyPair.getEncapsulationKey());

        // CHECK -> Decapsulation Key
        checkDecapsulationKey(keyPair.getDecapsulationKey());

        // Generate 32 bytes of securely random entropy (call `m` in the spec)
        byte[] freshEntropy = new byte[32];
        secureRandom.nextBytes(freshEntropy);

        // Perform the encapsulation
        Encapsulation encapsulation = encapsulator.encapsulate(
                keyPair.getEncapsulationKey(),
                freshEntropy
        );

        // Perform the decapsulation
        SharedSecretKey sharedSecretKey = decapsulator.decapsulate(
                keyPair.getDecapsulationKey(),
                encapsulation.getCipherText()
        );

        // CHECK -> Input matches Output
        boolean isMatchingFailure = !Arrays.equals(
                encapsulation.getSharedSecretKey().getBytes(),
                sharedSecretKey.getBytes()
        );

        // ZERO -> Temporary values
        CryptoUtils.zero(freshEntropy);
        CryptoUtils.zero(encapsulation.getCipherText().getBytes());
        encapsulation.getSharedSecretKey().destroy();
        sharedSecretKey.destroy();

        // FAILURE -> Mismatched Keys
        if (isMatchingFailure) {
            throw new KeyPairCheckException("Encapsulation Key and Decapsulation Key do not match");
        }

    }

    @Override
    public void checkEncapsulationKey(EncapsulationKey encapsulationKey) throws KeyPairCheckException {

        // Make local copy
        byte[] encapsKeyBytes = encapsulationKey.getBytes();

        // CHECK -> Encapsulation Key Length
        boolean isLengthFailure = encapsKeyBytes.length != parameterSet.getEncapsulationKeyLength();

        // Perform modulus test
        boolean isModulusFailure = false;
        for (int i = 0; i < parameterSet.getK(); i++) {
            byte[] polyBytes = Arrays.copyOfRange(encapsKeyBytes, 384 * i, 384 * (i + 1));
            byte[] testBytes = codec.byteEncode(12, codec.byteDecode(12, polyBytes));
            if (!Arrays.equals(testBytes, polyBytes)) {
                isModulusFailure = true;
            }
        }

        // ZERO -> Temporary values
        CryptoUtils.zero(encapsKeyBytes);

        // FAILURE -> Encapsulation Key Length
        if (isLengthFailure) {
            throw new KeyPairCheckException("Encapsulation Key has incorrect Length");
        }

        // FAILURE -> Encapsulation Key Modulus
        if (isModulusFailure) {
            throw new KeyPairCheckException("Encapsulation Key has incorrect Modulus");
        }

    }

    @Override
    public void checkDecapsulationKey(DecapsulationKey decapsulationKey) throws KeyPairCheckException {

        // Make local copy
        byte[] decapsKeyBytes = decapsulationKey.getBytes();

        // CHECK -> Decapsulation Key Length
        boolean isDecapsKeyLengthFailure = decapsKeyBytes.length != parameterSet.getDecapsulationKeyLength();

        // Perform hash test
        int rangeStart = 384 * parameterSet.getK();
        int rangeEnd = 768 * parameterSet.getK() + 32;
        int rangeLength = rangeEnd - rangeStart;
        byte[] inputSliceBytes = new byte[rangeLength];
        byte[] expectedSliceBytes = new byte[32];
        System.arraycopy(decapsKeyBytes, rangeStart, inputSliceBytes, 0, rangeLength);
        System.arraycopy(decapsKeyBytes, rangeEnd, expectedSliceBytes, 0, 32);
        byte[] testBytes = hash.hHash(inputSliceBytes);

        // CHECK -> Decapsulation Key Hash
        boolean isDecapsKeyHashFailure = !Arrays.equals(expectedSliceBytes, testBytes);

        // ZERO -> Temporary value
        CryptoUtils.zero(decapsKeyBytes);

        // FAILURE -> Decapsulation Key Length
        if (isDecapsKeyLengthFailure) {
            throw new KeyPairCheckException("Decapsulation Key has incorrect Length");
        }

        // FAILURE -> Decapsulation Key Hash
        if (isDecapsKeyHashFailure) {
            throw new KeyPairCheckException("Decapsulation Hash has incorrect Length");
        }

    }
}
