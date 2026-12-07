package com.mimiclone.fips203.sample;

import java.lang.foreign.MemorySegment;

public interface Sampler {

    /**
     * SampleNTT (Algorithm 7): writes the NTT-domain polynomial sampled from SHAKE128(seed || a || b) into
     * {@code polynomial}. {@code seed} is the 32-byte public seed rho.
     */
    void sampleNTT(MemorySegment seed, byte a, byte b, MemorySegment polynomial) throws SamplerException;

    /** SamplePolyCBD (Algorithm 8) with eta = eta1, from {@code 64 * eta1} bytes of PRF output. */
    void samplePolyCBDEta1(MemorySegment input, MemorySegment polynomial) throws SamplerException;

    /** SamplePolyCBD (Algorithm 8) with eta = eta2, from {@code 64 * eta2} bytes of PRF output. */
    void samplePolyCBDEta2(MemorySegment input, MemorySegment polynomial) throws SamplerException;

}
