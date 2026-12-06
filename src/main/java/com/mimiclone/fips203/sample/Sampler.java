package com.mimiclone.fips203.sample;

public interface Sampler {

    int[] sampleNTT(byte[] seed, byte a, byte b) throws SamplerException;

    int[] samplePolyCBDEta1(byte[] input) throws SamplerException;

    int[] samplePolyCBDEta2(byte[] input) throws SamplerException;

}
