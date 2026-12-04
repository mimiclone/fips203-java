package com.mimiclone.fips203.key.check.mlkem;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.check.KeyPairCheckException;
import com.mimiclone.fips203.key.mlkem.MLKEMKeyPair;
import com.mimiclone.harness.TestCase;
import com.mimiclone.harness.TestGroup;
import com.mimiclone.harness.TestPrompt;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.security.DrbgParameters;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Objects;

import static org.junit.jupiter.api.Assertions.fail;

public class MLKEMKeyCheckerTests {

    // Secure RBG algorithm set name
    private static final String SECURE_RBG_ALGO = "DRBG";

    private TestPrompt prompt;

    private TestPrompt loadTestPrompt(String fromResource) throws IOException {

        // Create an ObjectMapper instance
        var objectMapper = new ObjectMapper();

        // Load the JSON test prompts
        try (InputStream inputStream = MLKEMKeyCheckerTests.class.getResourceAsStream(fromResource)) {
            if (inputStream == null) {
                throw new IOException("Could not find " + fromResource);
            }

            // Deserialize JSON into POJO
            return objectMapper.readValue(inputStream, TestPrompt.class);
        }
    }

    private SecureRandom initSecureRandom(ParameterSet parameterSet) throws NoSuchAlgorithmException {

        // Create sure random instance
        return SecureRandom.getInstance(
                SECURE_RBG_ALGO,
                DrbgParameters.instantiation(
                        parameterSet.getMinSecurityStrength(),
                        DrbgParameters.Capability.PR_AND_RESEED,
                        null
                )
        );

    }

    @BeforeEach
    public void setUpTest() throws IOException {

        prompt = loadTestPrompt("internalProjection.json");

    }

    private void execTestCase(ParameterSet params, TestCase testCase, String function) {

        // Init secure random based on parameter set
        SecureRandom secureRandom = null;
        try {
            secureRandom = initSecureRandom(params);
        } catch (NoSuchAlgorithmException e) {
            fail("DRBG Algorithm not found on platform");
        }

        // Create keygen under test
        MLKEMKeyPairChecker mlKemKeyCheck = MLKEMKeyPairChecker.create(params, secureRandom);

        // Print header
        System.out.printf("%n[Test Case %d] using %s Parameter Set", testCase.getTcId(), params.getName());

        // Inputs
        byte[] providedEK = HexFormat.of().parseHex((String) testCase.getValues().get("ek"));
        byte[] providedDK = HexFormat.of().parseHex((String) testCase.getValues().get("dk"));

        // Create KeyPair from bytes
        KeyPair keyPair = MLKEMKeyPair.fromBytes(providedEK, providedDK);

        boolean isExpectedToPass = (boolean) testCase.getValues().get("testPassed");

        if ("encapsulationKeyCheck".equals(function)) {

            try {

                // Run the key check
                mlKemKeyCheck.checkEncapsulationKey(keyPair.getEncapsulationKey());

                if (!isExpectedToPass) {
                    fail("Encapsulation Key Check did not throw expected exception");
                }

            } catch (KeyPairCheckException kpce) {

                System.out.printf("KeyPairCheckException -> %s", kpce.getMessage());

                if (isExpectedToPass) {
                    fail("Encapsulation Key Check threw unexpected exception");
                }

            }

        } else if ("decapsulationKeyCheck".equals(function)) {

            try {

                // Run the key check
                mlKemKeyCheck.checkDecapsulationKey(keyPair.getDecapsulationKey());

                if (!isExpectedToPass) {
                    fail("Encapsulation Key Check did not throw expected exception");
                }

            } catch (KeyPairCheckException kpce) {

                if (isExpectedToPass) {
                    fail("Encapsulation Key Check threw unexpected exception");
                }

            }

        } else {
            fail("Unexpected function type: " + function);
        }

    }

    @Test
    public void mlKem512KeyCheckTest() {

        ParameterSet params = ParameterSet.ML_KEM_512;

        for (TestGroup testGroup: prompt.getTestGroups()) {
            if ( Objects.equals(testGroup.getParameterSet(), params.getName())
                    && ( Objects.equals(testGroup.getFunction(), "encapsulationKeyCheck")
                      || Objects.equals(testGroup.getFunction(), "decapsulationKeyCheck"))
            ) {
                System.out.printf("Group %d using %s Parameter Set:%n", testGroup.getTgId(), params.getName());
                for (TestCase testCase: testGroup.getTests()) {
                    execTestCase(params, testCase, testGroup.getFunction());
                }
            }
        }

    }

    @Test
    public void mlKem768KeyCheckTest() {

        ParameterSet params = ParameterSet.ML_KEM_768;

        for (TestGroup testGroup: prompt.getTestGroups()) {
            if ( Objects.equals(testGroup.getParameterSet(), params.getName())
                    && ( Objects.equals(testGroup.getFunction(), "encapsulationKeyCheck")
                    || Objects.equals(testGroup.getFunction(), "decapsulationKeyCheck"))
            ) {
                System.out.printf("Group %d using %s Parameter Set:%n", testGroup.getTgId(), params.getName());
                for (TestCase testCase: testGroup.getTests()) {
                    execTestCase(params, testCase, testGroup.getFunction());
                }
            }
        }

    }

    @Test
    public void mlKem1024KeyCheckTest() {

        ParameterSet params = ParameterSet.ML_KEM_1024;

        for (TestGroup testGroup: prompt.getTestGroups()) {
            if ( Objects.equals(testGroup.getParameterSet(), params.getName())
                    && ( Objects.equals(testGroup.getFunction(), "encapsulationKeyCheck")
                    || Objects.equals(testGroup.getFunction(), "decapsulationKeyCheck"))
            ) {
                System.out.printf("Group %d using %s Parameter Set:%n", testGroup.getTgId(), params.getName());
                for (TestCase testCase: testGroup.getTests()) {
                    execTestCase(params, testCase, testGroup.getFunction());
                }
            }
        }

    }

}
