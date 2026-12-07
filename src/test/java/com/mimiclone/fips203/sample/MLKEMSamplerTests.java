package com.mimiclone.fips203.sample;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.ReferenceMLKEM;
import com.mimiclone.fips203.SegmentTestSupport;
import com.mimiclone.fips203.sample.mlkem.MLKEMSampler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Arrays;
import java.util.Random;

import static com.mimiclone.fips203.SegmentTestSupport.ints;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Compares SamplePolyCBD and SampleNTT with their line-by-line versions in {@link ReferenceMLKEM}. */
public class MLKEMSamplerTests {


    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    public void samplePolyCbdMatchesReference(ParameterSet params) {
        Sampler sampler = MLKEMSampler.create(params);
        Random random = new Random(100 + params.ordinal());
        try (Arena arena = Arena.ofConfined()) {
            for (int trial = 0; trial < 500; trial++) {
                byte[] eta1Input = new byte[64 * params.getEta1()];
                byte[] eta2Input = new byte[64 * params.getEta2()];
                random.nextBytes(eta1Input);
                random.nextBytes(eta2Input);
                if (trial == 0) {
                    Arrays.fill(eta1Input, (byte) 0xFF);
                }

                MemorySegment out = arena.allocate(1024);
                sampler.samplePolyCBDEta1(SegmentTestSupport.bytes(arena, eta1Input), out);
                assertArrayEquals(ReferenceMLKEM.samplePolyCBD(params.getEta1(), eta1Input), ints(out));
                sampler.samplePolyCBDEta2(SegmentTestSupport.bytes(arena, eta2Input), out);
                assertArrayEquals(ReferenceMLKEM.samplePolyCBD(params.getEta2(), eta2Input), ints(out));
            }
        }
    }

    @Test
    public void sampleNttMatchesReference() {
        Sampler sampler = MLKEMSampler.create(ParameterSet.ML_KEM_768);
        Random random = new Random(7);
        try (Arena arena = Arena.ofConfined()) {
            for (int trial = 0; trial < 300; trial++) {
                byte[] rho = new byte[32];
                random.nextBytes(rho);
                int j = random.nextInt(4);
                int i = random.nextInt(4);
                MemorySegment out = arena.allocate(1024);
                sampler.sampleNTT(SegmentTestSupport.bytes(arena, rho), (byte) j, (byte) i, out);
                assertArrayEquals(ReferenceMLKEM.sampleNTT(rho, j, i), ints(out), "trial " + trial);
            }
        }
    }

    @Test
    public void invalidArgumentsAreRejected() {
        Sampler sampler = MLKEMSampler.create(ParameterSet.ML_KEM_512);
        try (Arena arena = Arena.ofConfined()) {
            assertThrows(SamplerException.class, () -> sampler.sampleNTT(arena.allocate(31), (byte) 0, (byte) 0, arena.allocate(1024)));
            assertThrows(SamplerException.class, () -> sampler.sampleNTT(arena.allocate(32), (byte) 0, (byte) 0, arena.allocate(1000)));
            assertThrows(SamplerException.class, () -> sampler.samplePolyCBDEta1(arena.allocate(128), arena.allocate(1024)));
            assertThrows(SamplerException.class, () -> sampler.samplePolyCBDEta2(arena.allocate(128), null));
        }
    }
}
