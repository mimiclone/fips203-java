package com.mimiclone.fips203.codec;

import java.lang.foreign.MemorySegment;

public interface Codec {





    /**
     * ByteEncode_d (Algorithm 5): packs the 256 coefficients of {@code polynomial} into {@code output}, which must be
     * {@code 32 * d} bytes.
     */
    void byteEncode(int d, MemorySegment polynomial, MemorySegment output) throws CodecException;

    /**
     * ByteDecode_d (Algorithm 6): unpacks {@code 32 * d} bytes of {@code input} into the 256 coefficients of
     * {@code polynomial}, reducing mod q when d = 12.
     */
    void byteDecode(int d, MemorySegment input, MemorySegment polynomial) throws CodecException;

    /** Compress_d, in place, on every coefficient of {@code polynomial}. */
    void compress(int d, MemorySegment polynomial) throws CodecException;

    /** Decompress_d, in place, on every coefficient of {@code polynomial}. */
    void decompress(int d, MemorySegment polynomial) throws CodecException;

}
