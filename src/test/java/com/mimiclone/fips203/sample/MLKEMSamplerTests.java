package com.mimiclone.fips203.sample;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.ReferenceMLKEM;
import com.mimiclone.fips203.sample.mlkem.MLKEMSampler;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/** Compares the constant-time SamplePolyCBD with {@link ReferenceMLKEM#samplePolyCBD}. */
public class MLKEMSamplerTests {

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void samplePolyCbdMatchesReference(ParameterSet params) {

        Sampler sampler = MLKEMSampler.create(params);
        Random random = new Random(params.ordinal() + 1);

        for (int trial = 0; trial < 500; trial++) {
            byte[] eta1Input = new byte[64 * params.getEta1()];
            byte[] eta2Input = new byte[64 * params.getEta2()];
            random.nextBytes(eta1Input);
            random.nextBytes(eta2Input);

            // Include the extremes (all-zero and all-one bits) in the first trials
            if (trial == 0) {
                Arrays.fill(eta1Input, (byte) 0);
                Arrays.fill(eta2Input, (byte) 0xFF);
            } else if (trial == 1) {
                Arrays.fill(eta1Input, (byte) 0xFF);
                Arrays.fill(eta2Input, (byte) 0);
            }

            assertArrayEquals(ReferenceMLKEM.samplePolyCBD(params.getEta1(), eta1Input), sampler.samplePolyCBDEta1(eta1Input));
            assertArrayEquals(ReferenceMLKEM.samplePolyCBD(params.getEta2(), eta2Input), sampler.samplePolyCBDEta2(eta2Input));
        }
    }
}
