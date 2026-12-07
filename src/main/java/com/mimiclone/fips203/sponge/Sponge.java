package com.mimiclone.fips203.sponge;

import java.lang.foreign.MemorySegment;

/**
 * A sponge construction (FIPS 202 Section 4): absorb input of any length, then squeeze output of any length.
 * <p>
 * Call the {@code absorb} methods any number of times, then the {@code squeeze} methods any number of times. The
 * first squeeze finishes the input; absorbing after that is an error. {@link #close()} wipes the sponge's state, and
 * the sponge cannot be used afterwards. Always close a sponge that has absorbed secret data, preferably with
 * try-with-resources.
 * <p>
 * Implementations are not thread-safe.
 */
public interface Sponge extends AutoCloseable {

    /** Absorbs all of {@code input}. */
    void absorb(byte[] input) throws SpongeException;

    /** Absorbs {@code length} bytes of {@code input}, starting at {@code offset}. */
    void absorb(byte[] input, int offset, int length) throws SpongeException;

    /** Absorbs all of {@code input}. */
    void absorb(MemorySegment input) throws SpongeException;

    /** Fills {@code output} with the next squeezed bytes. */
    void squeeze(byte[] output) throws SpongeException;

    /** Writes the next {@code length} squeezed bytes into {@code output}, starting at {@code offset}. */
    void squeeze(byte[] output, int offset, int length) throws SpongeException;

    /** Fills {@code output} with the next squeezed bytes. */
    void squeeze(MemorySegment output) throws SpongeException;

    /** Wipes the sponge's state. Further use throws {@link SpongeException}. Calling it again does nothing. */
    @Override
    void close();

}
