package com.mimiclone.fips203.sponge.keccak;

import com.mimiclone.fips203.sponge.Sponge;
import com.mimiclone.fips203.sponge.SpongeException;
import com.mimiclone.secure.SecureArena;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

/**
 * A byte-oriented Keccak sponge (FIPS 202 Section 4) for the four functions ML-KEM uses: SHA3-256, SHA3-512,
 * SHAKE128 and SHAKE256 (see {@link KeccakFunction}).
 * <p>
 * FIPS 203 only ever applies these functions to whole bytes, so this sponge has no bit-string interface. The
 * domain-separation suffix and the first bit of the {@code pad10*1} padding are combined into one byte ({@code 0x06}
 * for SHA3, {@code 0x1F} for SHAKE), and the final padding bit is {@code 0x80} in the last byte of the block.
 * <p>
 * The 200-byte state lives in native memory:
 * <ul>
 *   <li>{@link #create(KeccakFunction)} allocates it from a confined {@link SecureArena} that the sponge owns.
 *       {@link #close()} wipes and frees it. The sponge can only be used from the thread that created it.</li>
 *   <li>{@link #create(KeccakFunction, Arena)} allocates it from the caller's arena, for callers that keep all of an
 *       operation's working memory in one arena. {@link #close()} wipes the state; the arena's owner frees it.</li>
 * </ul>
 * For SHA3-256 and SHA3-512, squeeze exactly {@link KeccakFunction#getDigestLength()} bytes in total; squeezing more
 * produces bytes that are not part of the digest.
 * <p>
 * Not thread-safe.
 */
public final class KeccakSponge implements Sponge {

    private enum Phase { ABSORBING, SQUEEZING, CLOSED }

    private final KeccakState state;
    private final SecureArena ownedArena; // null when the caller supplied the arena
    private final int rateBytes;
    private final byte paddingByte;

    /** Next byte position within the current block (the rate part of the state). */
    private int position;
    private Phase phase = Phase.ABSORBING;

    private KeccakSponge(KeccakFunction function, Arena arena, SecureArena ownedArena) {
        this.state = new KeccakState(arena);
        this.ownedArena = ownedArena;
        this.rateBytes = function.getRateBytes();
        this.paddingByte = function.getPaddingByte();
    }

    /**
     * Creates a sponge whose state is in a confined {@link SecureArena} owned by the sponge.
     *
     * @throws SpongeException if {@code function} is null
     */
    public static KeccakSponge create(KeccakFunction function) throws SpongeException {
        checkFunction(function);
        SecureArena arena = SecureArena.ofConfined();
        return new KeccakSponge(function, arena, arena);
    }

    /**
     * Creates a sponge whose state is allocated from {@code arena}. {@link #close()} wipes the state but does not
     * free it; that happens when {@code arena} is closed.
     *
     * @throws SpongeException if an argument is null, or {@code arena} is closed
     */
    public static KeccakSponge create(KeccakFunction function, Arena arena) throws SpongeException {
        checkFunction(function);
        if (arena == null) {
            throw new SpongeException("Arena must not be null");
        }
        try {
            return new KeccakSponge(function, arena, null);
        } catch (IllegalStateException e) {
            throw new SpongeException("Arena is closed");
        }
    }

    private static void checkFunction(KeccakFunction function) {
        if (function == null) {
            throw new SpongeException("Keccak function must not be null");
        }
    }

    @Override
    public void absorb(byte[] input) throws SpongeException {
        checkArray(input, "Input");
        absorb(MemorySegment.ofArray(input));
    }

    @Override
    public void absorb(byte[] input, int offset, int length) throws SpongeException {
        checkArray(input, "Input");
        checkRange(input.length, offset, length);
        absorb(MemorySegment.ofArray(input).asSlice(offset, length));
    }

    @Override
    public void absorb(MemorySegment input) throws SpongeException {
        if (input == null) {
            throw new SpongeException("Input must not be null");
        }
        if (phase != Phase.ABSORBING) {
            throw new SpongeException(phase == Phase.CLOSED
                    ? "Sponge has been closed"
                    : "Cannot absorb after squeezing has started");
        }

        long offset = 0;
        long remaining = input.byteSize();
        while (remaining > 0) {
            int chunk = (int) Math.min(remaining, rateBytes - position);
            state.xorBytes(position, input, offset, chunk);
            position += chunk;
            offset += chunk;
            remaining -= chunk;
            if (position == rateBytes) {
                state.permute();
                position = 0;
            }
        }
    }

    @Override
    public void squeeze(byte[] output) throws SpongeException {
        checkArray(output, "Output");
        squeeze(MemorySegment.ofArray(output));
    }

    @Override
    public void squeeze(byte[] output, int offset, int length) throws SpongeException {
        checkArray(output, "Output");
        checkRange(output.length, offset, length);
        squeeze(MemorySegment.ofArray(output).asSlice(offset, length));
    }

    @Override
    public void squeeze(MemorySegment output) throws SpongeException {
        if (output == null) {
            throw new SpongeException("Output must not be null");
        }
        if (output.isReadOnly()) {
            throw new SpongeException("Output must not be read-only");
        }
        if (phase == Phase.CLOSED) {
            throw new SpongeException("Sponge has been closed");
        }
        if (phase == Phase.ABSORBING) {
            pad();
        }

        long offset = 0;
        long remaining = output.byteSize();
        while (remaining > 0) {
            if (position == rateBytes) {
                state.permute();
                position = 0;
            }
            int chunk = (int) Math.min(remaining, rateBytes - position);
            state.getBytes(position, output, offset, chunk);
            position += chunk;
            offset += chunk;
            remaining -= chunk;
        }
    }

    /**
     * Applies the domain suffix and pad10*1 to the final (possibly empty) block, then permutes. If the suffix byte
     * and the final {@code 0x80} fall in the same byte they are combined, as the specification requires.
     */
    private void pad() {
        state.xorByte(position, paddingByte);
        state.xorByte(rateBytes - 1, (byte) 0x80);
        state.permute();
        position = 0;
        phase = Phase.SQUEEZING;
    }

    /**
     * Wipes the state, and frees it if the sponge owns its arena. Further use throws {@link SpongeException}.
     * Calling it again does nothing.
     */
    @Override
    public void close() {
        if (phase == Phase.CLOSED) {
            return;
        }
        phase = Phase.CLOSED;
        position = 0;
        if (ownedArena != null) {
            ownedArena.close();   // wipes, then frees
        } else if (state.isAlive()) {
            state.clear();        // the caller's arena frees it later
        }
        // else: the caller already closed its arena, so the memory has been released and there is nothing to wipe
    }

    private static void checkArray(byte[] array, String name) {
        if (array == null) {
            throw new SpongeException(name + " must not be null");
        }
    }

    private static void checkRange(int arrayLength, int offset, int length) {
        if (offset < 0 || length < 0 || length > arrayLength - offset) {
            throw new SpongeException("Range [%d, %d + %d) is out of bounds for length %d"
                    .formatted(offset, offset, length, arrayLength));
        }
    }

    /** {@code true} if the state is all zeros. For tests; only valid while the state is allocated. */
    boolean isStateZero() {
        return state.isZero();
    }

    /** {@code true} while the state's memory is allocated. For tests. */
    boolean isStateAllocated() {
        return state.isAlive();
    }
}
