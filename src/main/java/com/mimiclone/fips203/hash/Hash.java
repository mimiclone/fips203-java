package com.mimiclone.fips203.hash;

import java.lang.foreign.MemorySegment;

public interface Hash {

    /** PRF_eta1(s, b): writes {@code 64 * eta1} bytes of SHAKE256(s || b) into {@code output}. */
    void prfEta1(MemorySegment s, byte b, MemorySegment output) throws HashException;

    /** PRF_eta2(s, b): writes {@code 64 * eta2} bytes of SHAKE256(s || b) into {@code output}. */
    void prfEta2(MemorySegment s, byte b, MemorySegment output) throws HashException;

    /** G: writes the 64-byte SHA3-512 of the concatenated {@code inputs} into {@code output}. */
    void gHash(MemorySegment output, MemorySegment... inputs) throws HashException;

    /** H: writes the 32-byte SHA3-256 of {@code input} into {@code output}. */
    void hHash(MemorySegment input, MemorySegment output) throws HashException;

    /** J: writes 32 bytes of SHAKE256 of the concatenated {@code inputs} into {@code output}. */
    void jHash(MemorySegment output, MemorySegment... inputs) throws HashException;

}
