package com.mimiclone.fips203;

import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.encaps.mlkem.MLKEMEncapsulator;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.message.CipherText;
import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;
import com.mimiclone.fips203.sponge.Sponge;
import com.mimiclone.fips203.sponge.keccak.KeccakFunction;
import com.mimiclone.fips203.sponge.keccak.KeccakSponge;
import com.mimiclone.secure.SecureArena;
import com.sun.management.HotSpotDiagnosticMXBean;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.management.ManagementFactory;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.*;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end check that ML-KEM secrets never reach the Java heap.
 * <p>
 * The test derives its secrets (the key generation seed d || z and the encapsulation randomness m) in native memory,
 * runs key generation, encapsulation, decapsulation and implicit rejection through the {@code MemorySegment} API, and
 * then writes a heap dump that includes unreachable objects not yet collected ({@code live = false}). Only after the
 * dump does it copy the secrets to arrays and search the dump file for them: d, z, m, the start of dkPKE (the encoded
 * secret vector s-hat), the shared secret K, and the implicit-rejection key K-bar. None may appear.
 * <p>
 * HPROF stores the contents of every byte array verbatim, so any {@code byte[]} that ever held one of these values and
 * has not since been overwritten by the garbage collector would be found. A positive control then deliberately makes a
 * heap copy with {@link SharedSecretKey#getBytes()} and checks that a second dump does contain it, which shows the
 * search works.
 * <p>
 * Scope: values held in {@code int[]} (polynomial coefficients) are not searched for, and the JCA provider is not
 * covered, because the JCA API itself requires heap copies of keys.
 */
public class HeapResidueTests {

    private static final ParameterSet PARAMS = ParameterSet.ML_KEM_768;

    @Test
    public void noSecretReachesTheHeap(@TempDir Path tempDir) throws Exception {
        FIPS203 fips203 = MimicloneFIPS203.create(PARAMS);
        int k = PARAMS.getK();

        try (SecureArena secrets = SecureArena.ofConfined()) {

            // ---- Secrets, derived in native memory only ----
            MemorySegment seed = secrets.allocate(64);
            MemorySegment m = secrets.allocate(32);
            shake256Into("FIPS203 heap residue test: seed " + System.nanoTime(), seed);
            shake256Into("FIPS203 heap residue test: m " + System.nanoTime(), m);

            // ---- Operations through the MemorySegment API ----
            KeyPair keyPair = fips203.generateKeyPair(seed);
            Encapsulation encapsulation = MLKEMEncapsulator.create(PARAMS)
                    .encapsulate(keyPair.getEncapsulationKey(), m, secrets);
            SharedSecretKey decapsulated = fips203.decapsulate(
                    keyPair.getDecapsulationKey(), encapsulation.getCipherText(), secrets);

            // The ciphertext is public; tamper with a copy to exercise implicit rejection
            MemorySegment tampered = Arena.ofAuto().allocate(PARAMS.getCiphertextLength());
            encapsulation.getCipherText().copyTo(tampered);
            tampered.set(JAVA_BYTE, 0, (byte) (tampered.get(JAVA_BYTE, 0) ^ 1));
            CipherText tamperedCipherText = MLKEMCipherText.create(tampered);
            SharedSecretKey rejected = fips203.decapsulate(keyPair.getDecapsulationKey(), tamperedCipherText, secrets);

            // Correctness, compared in native memory
            assertTrue(com.mimiclone.ConstantTime.areEqual(
                    encapsulation.getSharedSecretKey().asReadOnlySegment(), decapsulated.asReadOnlySegment()));

            // ---- Dump, then search ----
            Path dump = tempDir.resolve("residue.hprof");
            dumpHeap(dump);

            Map<String, byte[]> needles = new LinkedHashMap<>();
            needles.put("d", seed.asSlice(0, 32).toArray(JAVA_BYTE));
            needles.put("z", seed.asSlice(32, 32).toArray(JAVA_BYTE));
            needles.put("m", m.toArray(JAVA_BYTE));
            needles.put("dkPKE[0:64]", keyPair.getDecapsulationKey().asReadOnlySegment().asSlice(0, 64).toArray(JAVA_BYTE));
            needles.put("dkPKE[384k-64:384k]", keyPair.getDecapsulationKey().asReadOnlySegment()
                    .asSlice(384L * k - 64, 64).toArray(JAVA_BYTE));
            needles.put("K", decapsulated.asReadOnlySegment().toArray(JAVA_BYTE));
            needles.put("K-bar", rejected.asReadOnlySegment().toArray(JAVA_BYTE));

            List<String> found = search(dump, needles);
            assertEquals(List.of(), found, "secrets found in the heap dump");
            Files.delete(dump);

            // ---- Positive control: a deliberate heap copy must be found ----
            byte[] heapCopy = decapsulated.getBytes();
            Path controlDump = tempDir.resolve("control.hprof");
            dumpHeap(controlDump);
            List<String> controlFound = search(controlDump, Map.of("K (deliberate heap copy)", needles.get("K")));
            assertEquals(List.of("K (deliberate heap copy)"), controlFound, "the search should find a real heap copy");
            assertNotEquals(0, heapCopy.length);
            Files.delete(controlDump);
        }
    }

    /** SHAKE256 of a public label, squeezed straight into native memory. */
    private static void shake256Into(String label, MemorySegment out) {
        try (Sponge sponge = KeccakSponge.create(KeccakFunction.SHAKE256)) {
            sponge.absorb(label.getBytes(StandardCharsets.UTF_8));
            sponge.squeeze(out);
        }
    }

    private static void dumpHeap(Path file) throws IOException {
        HotSpotDiagnosticMXBean bean = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
        bean.dumpHeap(file.toString(), false);   // false: include unreachable objects that have not been collected
    }

    /**
     * The names of the needles that occur anywhere in {@code file}. Each needle is located by its first eight bytes,
     * read as a long at every offset of the memory-mapped file, then confirmed in full.
     */
    private static List<String> search(Path file, Map<String, byte[]> needles) throws IOException {
        ValueLayout.OfLong word = ValueLayout.JAVA_LONG_UNALIGNED;
        Map<Long, List<Map.Entry<String, byte[]>>> byPrefix = new HashMap<>();
        for (Map.Entry<String, byte[]> needle : needles.entrySet()) {
            long prefix = MemorySegment.ofArray(needle.getValue()).get(word, 0);
            byPrefix.computeIfAbsent(prefix, _ -> new ArrayList<>()).add(needle);
        }

        List<String> found = new ArrayList<>();
        try (Arena arena = Arena.ofConfined();
             FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
            MemorySegment haystack = channel.map(FileChannel.MapMode.READ_ONLY, 0, channel.size(), arena);
            long limit = haystack.byteSize() - Long.BYTES;
            for (long offset = 0; offset <= limit; offset++) {
                List<Map.Entry<String, byte[]>> candidates = byPrefix.get(haystack.get(word, offset));
                if (candidates == null) {
                    continue;
                }
                for (Map.Entry<String, byte[]> candidate : candidates) {
                    byte[] value = candidate.getValue();
                    if (offset + value.length <= haystack.byteSize()
                            && MemorySegment.mismatch(haystack, offset, offset + value.length,
                                                      MemorySegment.ofArray(value), 0, value.length) == -1
                            && !found.contains(candidate.getKey())) {
                        found.add(candidate.getKey());
                    }
                }
            }
        }
        return found;
    }
}
