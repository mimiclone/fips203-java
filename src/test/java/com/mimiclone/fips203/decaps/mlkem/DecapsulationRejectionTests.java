package com.mimiclone.fips203.decaps.mlkem;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.decaps.Decapsulator;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.mlkem.MLKEMEncapsulator;
import com.mimiclone.fips203.hash.mlkem.MLKEMHash;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.gen.mlkem.MLKEMKeyPairGenerator;
import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.foreign.MemorySegment;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Checks the implicit-rejection behavior of Algorithm 18 at every ciphertext byte position.
 * <p>
 * Flipping any single bit of a valid ciphertext must make decapsulation return
 * K-bar = J(z || c) and not K. This would catch a comparison that only looked at part of the
 * ciphertext, or a select that mixed bits from K and K-bar.
 */
public class DecapsulationRejectionTests {

    private static byte[] seeded(int seed) {
        byte[] out = new byte[32];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (seed * 29 + i * 13 + 5);
        }
        return out;
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void everyTamperedPositionReturnsImplicitRejectionKey(ParameterSet params) {

        byte[] z = seeded(2);
        KeyPair keyPair = MLKEMKeyPairGenerator.create(params).generateKeyPair(MemorySegment.ofArray(seeded(1)), MemorySegment.ofArray(z));
        Encapsulation encapsulation = MLKEMEncapsulator.create(params)
                .encapsulate(keyPair.getEncapsulationKey(), MemorySegment.ofArray(seeded(3)));

        byte[] c = encapsulation.getCipherText().getBytes();
        byte[] k = encapsulation.getSharedSecretKey().getBytes();

        Decapsulator decapsulator = MLKEMDecapsulator.create(params);
        MLKEMHash hash = MLKEMHash.create(params);

        // Valid ciphertext: K is returned
        assertArrayEquals(k, decapsulator.decapsulate(keyPair.getDecapsulationKey(), encapsulation.getCipherText()).getBytes());

        for (int i = 0; i < c.length; i++) {
            byte[] tampered = c.clone();
            tampered[i] ^= (byte) (1 << (i & 7));

            byte[] jInput = new byte[z.length + tampered.length];
            System.arraycopy(z, 0, jInput, 0, z.length);
            System.arraycopy(tampered, 0, jInput, z.length, tampered.length);
            MemorySegment expectedKBarSegment = MemorySegment.ofArray(new byte[32]);
            hash.jHash(expectedKBarSegment, MemorySegment.ofArray(jInput));
            byte[] expectedKBar = expectedKBarSegment.toArray(java.lang.foreign.ValueLayout.JAVA_BYTE);

            byte[] actual = decapsulator.decapsulate(keyPair.getDecapsulationKey(), MLKEMCipherText.create(tampered)).getBytes();

            assertArrayEquals(expectedKBar, actual, "Tampered byte " + i + " did not yield K-bar");
            assertFalse(Arrays.equals(k, actual), "Tampered byte " + i + " yielded the real K");
        }
    }
}
