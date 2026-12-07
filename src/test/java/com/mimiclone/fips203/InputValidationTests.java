package com.mimiclone.fips203;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mimiclone.fips203.decaps.DecapsulationException;
import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.EncapsulationException;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.check.KeyPairCheckException;
import com.mimiclone.fips203.key.mlkem.MLKEMDecapsulationKey;
import com.mimiclone.fips203.key.mlkem.MLKEMEncapsulationKey;
import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;
import com.mimiclone.fips203.validate.InputValidationException;
import com.mimiclone.fips203.validate.InputValidator;
import com.mimiclone.fips203.validate.mlkem.MLKEMInputValidator;
import com.mimiclone.harness.TestCase;
import com.mimiclone.harness.TestGroup;
import com.mimiclone.harness.TestPrompt;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.InputStream;
import java.lang.foreign.MemorySegment;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the input checks in FIPS 203 Section 7.2 (Encaps) and 7.3 (Decaps): the validator itself,
 * their enforcement in {@link MimicloneFIPS203#encapsulate} and {@link MimicloneFIPS203#decapsulate}, and
 * the NIST ACVP key-check vectors run through the public API.
 */
public class InputValidationTests {

    private static final int Q = 3329;

    /** Sets 12-bit coefficient {@code index} (0-based across all of t-hat) in {@code ek} to {@code value}. */
    private static byte[] withCoefficient(byte[] ek, int index, int value) {
        byte[] out = ek.clone();
        int bitOffset = index * 12;
        for (int b = 0; b < 12; b++) {
            int bit = bitOffset + b;
            int mask = 1 << (bit & 7);
            if (((value >> b) & 1) == 1) {
                out[bit >> 3] |= (byte) mask;
            } else {
                out[bit >> 3] &= (byte) ~mask;
            }
        }
        return out;
    }

    /** A heap segment over {@code bytes} (or null), for passing test arrays to the validator. */
    private static MemorySegment segment(byte[] bytes) {
        return bytes == null ? null : MemorySegment.ofArray(bytes);
    }

    /** Asserts that {@code check} throws {@link InputValidationException} with a message containing {@code expected}. */
    private static void assertRejected(String expected, org.junit.jupiter.api.function.Executable check, String label) {
        InputValidationException e = assertThrows(InputValidationException.class, check, label);
        assertTrue(e.getMessage().contains(expected), () -> label + ": unexpected message '" + e.getMessage() + "'");
    }

    // ---- Validator ------------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void validatorAcceptsGeneratedKeysAndCiphertexts(ParameterSet params) {
        FIPS203 fips203 = MimicloneFIPS203.create(params);
        InputValidator validator = MLKEMInputValidator.create(params);
        KeyPair keyPair = fips203.generateKeyPair();
        byte[] c = fips203.encapsulate(keyPair.getEncapsulationKey()).getCipherText().getBytes();

        assertDoesNotThrow(() -> validator.checkEncapsulationKey(segment(keyPair.getEncapsulationKey().getBytes())));
        assertDoesNotThrow(() -> validator.checkDecapsulationKey(segment(keyPair.getDecapsulationKey().getBytes())));
        assertDoesNotThrow(() -> validator.checkCipherText(segment(c)));
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void modulusCheckRejectsAnyUnreducedCoefficient(ParameterSet params) {
        InputValidator validator = MLKEMInputValidator.create(params);
        byte[] ek = MimicloneFIPS203.create(params).generateKeyPair().getEncapsulationKey().getBytes();
        int coefficients = 256 * params.getK();

        // First, last, and a polynomial boundary, each with the smallest and largest unreduced values
        int[] positions = {0, 1, 255, 256, coefficients - 2, coefficients - 1};
        for (int position : positions) {
            for (int value : new int[] {Q, Q + 1, 4095}) {
                byte[] unreduced = withCoefficient(ek, position, value);
                assertRejected("modulus check", () -> validator.checkEncapsulationKey(segment(unreduced)),
                        "coefficient %d = %d".formatted(position, value));
            }
            // q - 1 is reduced and must be accepted
            byte[] reduced = withCoefficient(ek, position, Q - 1);
            assertDoesNotThrow(() -> validator.checkEncapsulationKey(segment(reduced)));
        }
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void modulusCheckDoesNotCoverRho(ParameterSet params) {
        // rho (the last 32 bytes of ek) is an arbitrary seed and is not subject to the modulus check
        InputValidator validator = MLKEMInputValidator.create(params);
        byte[] ek = MimicloneFIPS203.create(params).generateKeyPair().getEncapsulationKey().getBytes();
        Arrays.fill(ek, ek.length - 32, ek.length, (byte) 0xFF);
        assertDoesNotThrow(() -> validator.checkEncapsulationKey(segment(ek)));
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void hashCheckRejectsMismatchedEmbeddedKeyOrHash(ParameterSet params) {
        InputValidator validator = MLKEMInputValidator.create(params);
        byte[] dk = MimicloneFIPS203.create(params).generateKeyPair().getDecapsulationKey().getBytes();
        int k = params.getK();

        byte[] badHash = dk.clone();
        badHash[768 * k + 32 + 31] ^= 0x01;   // last byte of the embedded H(ek)
        assertRejected("hash check", () -> validator.checkDecapsulationKey(segment(badHash)), "modified H(ek)");

        byte[] badEmbeddedEk = dk.clone();
        badEmbeddedEk[384 * k] ^= (byte) 0x80; // first byte of the embedded ek
        assertRejected("hash check", () -> validator.checkDecapsulationKey(segment(badEmbeddedEk)), "modified embedded ek");
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void lengthChecksRejectWrongSizesAndNull(ParameterSet params) {
        InputValidator validator = MLKEMInputValidator.create(params);

        for (int delta : new int[] {-1, 1}) {
            byte[] ek = new byte[params.getEncapsulationKeyLength() + delta];
            byte[] dk = new byte[params.getDecapsulationKeyLength() + delta];
            byte[] c = new byte[params.getCiphertextLength() + delta];
            assertRejected("incorrect Length", () -> validator.checkEncapsulationKey(segment(ek)), "ek length " + ek.length);
            assertRejected("incorrect Length", () -> validator.checkDecapsulationKey(segment(dk)), "dk length " + dk.length);
            assertRejected("incorrect Length", () -> validator.checkCipherText(segment(c)), "c length " + c.length);
        }
        assertRejected("incorrect Length", () -> validator.checkEncapsulationKey(segment(new byte[0])), "empty ek");
        assertRejected("must not be null", () -> validator.checkEncapsulationKey(segment(null)), "null ek");
        assertRejected("must not be null", () -> validator.checkDecapsulationKey(segment(null)), "null dk");
        assertRejected("must not be null", () -> validator.checkCipherText(segment(null)), "null c");
    }

    // ---- Enforcement in the public API ----------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void encapsulateEnforcesSection72(ParameterSet params) {
        FIPS203 fips203 = MimicloneFIPS203.create(params);
        byte[] ek = fips203.generateKeyPair().getEncapsulationKey().getBytes();

        EncapsulationException modulus = assertThrows(EncapsulationException.class,
                () -> fips203.encapsulate(MLKEMEncapsulationKey.create(withCoefficient(ek, 0, 4095))));
        assertTrue(modulus.getMessage().contains("modulus check"), modulus.getMessage());

        assertThrows(EncapsulationException.class,
                () -> fips203.encapsulate(MLKEMEncapsulationKey.create(Arrays.copyOf(ek, ek.length - 1))));
        assertThrows(EncapsulationException.class, () -> fips203.encapsulate(null));
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void decapsulateEnforcesSection73(ParameterSet params) {
        FIPS203 fips203 = MimicloneFIPS203.create(params);
        KeyPair keyPair = fips203.generateKeyPair();
        Encapsulation encapsulation = fips203.encapsulate(keyPair.getEncapsulationKey());
        byte[] dk = keyPair.getDecapsulationKey().getBytes();
        byte[] c = encapsulation.getCipherText().getBytes();

        // Hash check
        byte[] badHash = dk.clone();
        badHash[768 * params.getK() + 32] ^= 0x01;
        DecapsulationException hash = assertThrows(DecapsulationException.class,
                () -> fips203.decapsulate(MLKEMDecapsulationKey.create(badHash), encapsulation.getCipherText()));
        assertTrue(hash.getMessage().contains("hash check"), hash.getMessage());

        // Type checks
        assertThrows(DecapsulationException.class,
                () -> fips203.decapsulate(MLKEMDecapsulationKey.create(Arrays.copyOf(dk, dk.length + 1)), encapsulation.getCipherText()));
        assertThrows(DecapsulationException.class,
                () -> fips203.decapsulate(keyPair.getDecapsulationKey(), MLKEMCipherText.create(Arrays.copyOf(c, c.length - 1))));

        // Nulls
        assertThrows(DecapsulationException.class, () -> fips203.decapsulate(null, encapsulation.getCipherText()));
        assertThrows(DecapsulationException.class, () -> fips203.decapsulate(keyPair.getDecapsulationKey(), null));

        // A tampered ciphertext of the right length is NOT an input-check failure: implicit rejection applies
        byte[] tampered = c.clone();
        tampered[0] ^= 0x01;
        byte[] rejected = assertDoesNotThrow(
                () -> fips203.decapsulate(keyPair.getDecapsulationKey(), MLKEMCipherText.create(tampered)).getBytes());
        assertFalse(Arrays.equals(encapsulation.getSharedSecretKey().getBytes(), rejected));

        // And a valid ciphertext still round-trips
        assertArrayEquals(encapsulation.getSharedSecretKey().getBytes(),
                fips203.decapsulate(keyPair.getDecapsulationKey(), encapsulation.getCipherText()).getBytes());
    }

    @Test
    public void keysFromAnotherParameterSetAreRejected() {
        FIPS203 mlKem512 = MimicloneFIPS203.create(ParameterSet.ML_KEM_512);
        FIPS203 mlKem768 = MimicloneFIPS203.create(ParameterSet.ML_KEM_768);
        KeyPair keyPair768 = mlKem768.generateKeyPair();
        Encapsulation encapsulation768 = mlKem768.encapsulate(keyPair768.getEncapsulationKey());

        assertThrows(EncapsulationException.class, () -> mlKem512.encapsulate(keyPair768.getEncapsulationKey()));
        assertThrows(DecapsulationException.class,
                () -> mlKem512.decapsulate(keyPair768.getDecapsulationKey(), encapsulation768.getCipherText()));
    }

    @Test
    public void keyCheckerRejectsMalformedKeysInsteadOfCrashing() {
        // These previously threw ArrayIndexOutOfBoundsException
        FIPS203 fips203 = MimicloneFIPS203.create(ParameterSet.ML_KEM_768);
        assertThrows(KeyPairCheckException.class, () -> fips203.checkEncapsulationKey(MLKEMEncapsulationKey.create(new byte[10])));
        assertThrows(KeyPairCheckException.class, () -> fips203.checkDecapsulationKey(MLKEMDecapsulationKey.create(new byte[10])));
        assertThrows(KeyPairCheckException.class, () -> fips203.checkEncapsulationKey(null));
        assertThrows(KeyPairCheckException.class, () -> fips203.checkDecapsulationKey(null));
    }

    // ---- NIST ACVP key-check vectors through the public API -------------------------------------------

    @Test
    public void acvpKeyCheckVectorsAreEnforcedByEncapsulateAndDecapsulate() throws Exception {

        TestPrompt prompt;
        try (InputStream in = InputValidationTests.class.getResourceAsStream(
                "/com/mimiclone/fips203/key/check/mlkem/internalProjection.json")) {
            assertNotNull(in, "ACVP key-check vectors not found");
            prompt = new ObjectMapper().readValue(in, TestPrompt.class);
        }

        int checked = 0;
        int expectedFailures = 0;

        for (TestGroup group : prompt.getTestGroups()) {
            ParameterSet params = Arrays.stream(ParameterSet.values())
                    .filter(p -> p.getName().equals(group.getParameterSet()))
                    .findFirst().orElseThrow();
            FIPS203 fips203 = MimicloneFIPS203.create(params);

            if (!group.getFunction().endsWith("KeyCheck")) {
                continue;   // this file also holds encapsulation/decapsulation groups; see the next test
            }

            for (TestCase testCase : group.getTests()) {
                byte[] ek = HexFormat.of().parseHex((String) testCase.getValues().get("ek"));
                byte[] dk = HexFormat.of().parseHex((String) testCase.getValues().get("dk"));
                boolean shouldPass = (boolean) testCase.getValues().get("testPassed");
                String label = "%s tcId %d (%s)".formatted(group.getFunction(), testCase.getTcId(), testCase.getValues().get("reason"));

                boolean passed;
                switch (group.getFunction()) {
                    case "encapsulationKeyCheck" -> {
                        try {
                            fips203.encapsulate(MLKEMEncapsulationKey.create(ek));
                            passed = true;
                        } catch (EncapsulationException e) {
                            passed = false;
                        }
                    }
                    case "decapsulationKeyCheck" -> {
                        try {
                            // Any ciphertext of the correct length: only the key checks are under test
                            fips203.decapsulate(MLKEMDecapsulationKey.create(dk),
                                    MLKEMCipherText.create(new byte[params.getCiphertextLength()]));
                            passed = true;
                        } catch (DecapsulationException e) {
                            passed = false;
                        }
                    }
                    default -> throw new AssertionError("Unexpected ACVP function " + group.getFunction());
                }

                assertEquals(shouldPass, passed, label);
                checked++;
                if (!shouldPass) {
                    expectedFailures++;
                }
            }
        }

        assertEquals(60, checked, "expected all 60 ACVP key-check cases");
        assertTrue(expectedFailures > 0, "ACVP vectors should include invalid keys");
    }

    @Test
    public void acvpDecapsulationVectorsPassTheInputChecksThroughThePublicApi() throws Exception {

        // Every NIST decapsulation vector (valid and "modified ciphertext") must pass the Section 7.3
        // checks and give the expected K through MimicloneFIPS203.decapsulate, input checks included.
        TestPrompt prompt;
        try (InputStream in = InputValidationTests.class.getResourceAsStream(
                "/com/mimiclone/fips203/decaps/mlkem/internalProjection.json")) {
            assertNotNull(in, "ACVP decapsulation vectors not found");
            prompt = new ObjectMapper().readValue(in, TestPrompt.class);
        }

        int checked = 0;
        for (TestGroup group : prompt.getTestGroups()) {
            if (!"decapsulation".equals(group.getFunction())) {
                continue;
            }
            ParameterSet params = Arrays.stream(ParameterSet.values())
                    .filter(p -> p.getName().equals(group.getParameterSet()))
                    .findFirst().orElseThrow();
            FIPS203 fips203 = MimicloneFIPS203.create(params);

            for (TestCase testCase : group.getTests()) {
                byte[] dk = HexFormat.of().parseHex((String) testCase.getValues().get("dk"));
                byte[] c = HexFormat.of().parseHex((String) testCase.getValues().get("c"));
                byte[] expectedK = HexFormat.of().parseHex((String) testCase.getValues().get("k"));

                byte[] actualK = fips203.decapsulate(MLKEMDecapsulationKey.create(dk), MLKEMCipherText.create(c)).getBytes();
                assertArrayEquals(expectedK, actualK, "tcId " + testCase.getTcId() + " (" + testCase.getValues().get("reason") + ")");
                checked++;
            }
        }

        assertEquals(60, checked, "expected all 60 ACVP decapsulation cases");
    }
}
