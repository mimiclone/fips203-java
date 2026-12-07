package com.mimiclone.fips203.sponge.keccak;

/**
 * The Keccak-based functions used by ML-KEM (FIPS 203 Section 4.1), with their sponge parameters from FIPS 202.
 * <p>
 * The rate is {@code r = 1600 - c} bits, where the capacity {@code c} is twice the security strength. The padding byte
 * combines the domain-separation suffix (SHA3: {@code 01}, SHAKE: {@code 1111}) with the first bit of pad10*1, least
 * significant bit first.
 */
public enum KeccakFunction {

    /** SHA3-256: c = 512, r = 1088 bits, 32-byte digest. ML-KEM's H. */
    SHA3_256(136, (byte) 0x06, 32),

    /** SHA3-512: c = 1024, r = 576 bits, 64-byte digest. ML-KEM's G. */
    SHA3_512(72, (byte) 0x06, 64),

    /** SHAKE128: c = 256, r = 1344 bits, any output length. ML-KEM's XOF (SampleNTT). */
    SHAKE128(168, (byte) 0x1F, -1),

    /** SHAKE256: c = 512, r = 1088 bits, any output length. ML-KEM's J and PRF. */
    SHAKE256(136, (byte) 0x1F, -1);

    private final int rateBytes;
    private final byte paddingByte;
    private final int digestLength;

    KeccakFunction(int rateBytes, byte paddingByte, int digestLength) {
        this.rateBytes = rateBytes;
        this.paddingByte = paddingByte;
        this.digestLength = digestLength;
    }

    /** The rate r, in bytes. */
    public int getRateBytes() {
        return rateBytes;
    }

    /** The digest length in bytes for SHA3 functions, or {@code -1} for the extendable-output SHAKE functions. */
    public int getDigestLength() {
        return digestLength;
    }

    byte getPaddingByte() {
        return paddingByte;
    }
}
