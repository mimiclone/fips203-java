package com.mimiclone.fips203.provider;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.harness.TestCase;
import com.mimiclone.harness.TestPrompt;

import java.io.IOException;
import java.io.InputStream;
import java.io.Serial;
import java.io.UncheckedIOException;
import java.security.SecureRandom;
import java.security.Security;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HexFormat;

/** Shared helpers for the JCA provider tests. */
final class ProviderTestSupport {

    static final String PROVIDER = MimicloneSecurityProvider.PROVIDER_NAME;

    private ProviderTestSupport() {
    }

    /** Installs the Mimiclone provider once (installing twice is a no-op). */
    static void install() {
        if (Security.getProvider(PROVIDER) == null) {
            MimicloneSecurityProvider.install();
        }
    }

    /** Whether the running JDK's SunJCE provider implements ML-KEM (JDK 24+). */
    static boolean sunJceHasMlKem() {
        var sunJce = Security.getProvider("SunJCE");
        return sunJce != null && sunJce.getService("KEM", "ML-KEM") != null;
    }

    static TestPrompt loadPrompt(String resource) {
        try (InputStream in = ProviderTestSupport.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("Missing test resource " + resource);
            }
            return new ObjectMapper().readValue(in, TestPrompt.class);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static ParameterSet parameterSet(String name) {
        return ParameterSet.fromName(name).orElseThrow();
    }

    static byte[] hex(TestCase testCase, String field) {
        return HexFormat.of().parseHex((String) testCase.getValues().get(field));
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /**
     * A SecureRandom that returns preset byte strings, one per {@code nextBytes} call, so the JCA services can
     * be driven with the deterministic inputs of the NIST ACVP vectors (d || z for KeyGen, m for Encaps).
     */
    static final class FixedSecureRandom extends SecureRandom {

        @Serial
        private static final long serialVersionUID = 1L;

        private final Deque<byte[]> outputs = new ArrayDeque<>();

        FixedSecureRandom(byte[]... outputs) {
            for (byte[] output : outputs) {
                this.outputs.add(output.clone());
            }
        }

        @Override
        public void nextBytes(byte[] bytes) {
            byte[] next = outputs.poll();
            if (next == null || next.length != bytes.length) {
                throw new IllegalStateException("Unexpected nextBytes(%d) request".formatted(bytes.length));
            }
            System.arraycopy(next, 0, bytes, 0, bytes.length);
        }
    }
}
