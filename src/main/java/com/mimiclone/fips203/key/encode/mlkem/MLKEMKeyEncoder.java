package com.mimiclone.fips203.key.encode.mlkem;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.key.encode.DecodedPrivateKey;
import com.mimiclone.fips203.key.encode.DecodedPublicKey;
import com.mimiclone.fips203.key.encode.KeyEncoder;
import com.mimiclone.fips203.key.encode.KeyEncodingException;
import com.mimiclone.fips203.key.encode.PrivateKeyFormat;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

import static com.mimiclone.CryptoUtils.zero;

/**
 * DER implementation of the RFC 9935 key formats.
 * <pre>
 *   SubjectPublicKeyInfo ::= SEQUENCE {
 *       algorithm         SEQUENCE { id-alg-ml-kem-*  -- parameters MUST be absent -- },
 *       subjectPublicKey  BIT STRING  -- raw ek, no further wrapping
 *   }
 *
 *   OneAsymmetricKey ::= SEQUENCE {
 *       version              INTEGER { v1(0), v2(1) },
 *       privateKeyAlgorithm  SEQUENCE { id-alg-ml-kem-* },
 *       privateKey           OCTET STRING  -- contains ML-KEM-PrivateKey,
 *       attributes       [0] IMPLICIT Attributes OPTIONAL,
 *       publicKey        [1] IMPLICIT BIT STRING OPTIONAL  -- v2 only
 *   }
 *
 *   ML-KEM-PrivateKey ::= CHOICE {
 *       seed         [0] OCTET STRING (SIZE (64)),
 *       expandedKey      OCTET STRING,
 *       both             SEQUENCE { seed OCTET STRING (SIZE (64)), expandedKey OCTET STRING }
 *   }
 * </pre>
 * Decoding is strict DER: definite, minimal lengths, no trailing data, and no algorithm parameters. The
 * optional {@code attributes} and {@code publicKey} fields of OneAsymmetricKey are accepted and ignored.
 * <p>
 * Encodings are written into exactly-sized arrays, and intermediate arrays holding private key material
 * are zeroed, so no stray copies are left behind in growable buffers.
 */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public final class MLKEMKeyEncoder implements KeyEncoder {

    private static final int TAG_INTEGER = 0x02;
    private static final int TAG_BIT_STRING = 0x03;
    private static final int TAG_OCTET_STRING = 0x04;
    private static final int TAG_OID = 0x06;
    private static final int TAG_SEQUENCE = 0x30;
    private static final int TAG_CONTEXT_0_PRIMITIVE = 0x80;   // seed [0] IMPLICIT OCTET STRING
    private static final int TAG_CONTEXT_0_CONSTRUCTED = 0xA0; // attributes [0] IMPLICIT SET OF
    private static final int TAG_CONTEXT_1_PRIMITIVE = 0x81;   // publicKey [1] IMPLICIT BIT STRING

    public static MLKEMKeyEncoder create() {
        return new MLKEMKeyEncoder();
    }

    // ---- Encoding -------------------------------------------------------------------------------------

    @Override
    public byte[] encodePublicKey(ParameterSet parameterSet, byte[] encapsulationKey) throws KeyEncodingException {

        if (parameterSet == null) {
            throw new KeyEncodingException("Parameter Set must not be null");
        }
        if (encapsulationKey == null || encapsulationKey.length != parameterSet.getEncapsulationKeyLength()) {
            throw new KeyEncodingException("Encapsulation Key must be %d bytes for %s".formatted(
                    parameterSet.getEncapsulationKeyLength(), parameterSet.getName()));
        }

        // BIT STRING content: one "unused bits" byte (0) followed by ek
        byte[] bitStringContent = new byte[encapsulationKey.length + 1];
        System.arraycopy(encapsulationKey, 0, bitStringContent, 1, encapsulationKey.length);

        return tlv(TAG_SEQUENCE, algorithmIdentifier(parameterSet), tlv(TAG_BIT_STRING, bitStringContent));
    }

    @Override
    public byte[] encodePrivateKey(ParameterSet parameterSet, PrivateKeyFormat format, byte[] seed, byte[] expandedKey)
            throws KeyEncodingException {

        if (parameterSet == null) {
            throw new KeyEncodingException("Parameter Set must not be null");
        }
        if (format == null) {
            throw new KeyEncodingException("Private key format must not be null");
        }
        boolean needsSeed = format != PrivateKeyFormat.EXPANDED_KEY;
        boolean needsExpanded = format != PrivateKeyFormat.SEED;
        if (needsSeed && (seed == null || seed.length != SEED_LENGTH)) {
            throw new KeyEncodingException("Seed must be %d bytes".formatted(SEED_LENGTH));
        }
        if (needsExpanded && (expandedKey == null || expandedKey.length != parameterSet.getDecapsulationKeyLength())) {
            throw new KeyEncodingException("Expanded key must be %d bytes for %s".formatted(
                    parameterSet.getDecapsulationKeyLength(), parameterSet.getName()));
        }

        byte[] seedTlv = null;
        byte[] expandedTlv = null;
        byte[] choice = null;
        byte[] privateKeyOctetString = null;
        try {
            choice = switch (format) {
                case SEED -> tlv(TAG_CONTEXT_0_PRIMITIVE, seed);
                case EXPANDED_KEY -> tlv(TAG_OCTET_STRING, expandedKey);
                case BOTH -> {
                    seedTlv = tlv(TAG_OCTET_STRING, seed);
                    expandedTlv = tlv(TAG_OCTET_STRING, expandedKey);
                    yield tlv(TAG_SEQUENCE, seedTlv, expandedTlv);
                }
            };
            privateKeyOctetString = tlv(TAG_OCTET_STRING, choice);

            byte[] version = {TAG_INTEGER, 0x01, 0x00};
            return tlv(TAG_SEQUENCE, version, algorithmIdentifier(parameterSet), privateKeyOctetString);
        } finally {
            // ZERO: intermediate copies of private key material
            zeroIfPresent(seedTlv);
            zeroIfPresent(expandedTlv);
            zeroIfPresent(choice);
            zeroIfPresent(privateKeyOctetString);
        }
    }

    private static byte[] algorithmIdentifier(ParameterSet parameterSet) {
        return tlv(TAG_SEQUENCE, tlv(TAG_OID, encodeOid(parameterSet.getObjectIdentifier())));
    }

    /** Builds a DER TLV whose value is the concatenation of {@code parts}, in an exactly-sized array. */
    private static byte[] tlv(int tag, byte[]... parts) {
        int contentLength = 0;
        for (byte[] part : parts) {
            contentLength += part.length;
        }
        byte[] header = header(tag, contentLength);
        byte[] out = new byte[header.length + contentLength];
        System.arraycopy(header, 0, out, 0, header.length);
        int offset = header.length;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    private static byte[] header(int tag, int length) {
        if (length < 0x80) {
            return new byte[] {(byte) tag, (byte) length};
        } else if (length <= 0xFF) {
            return new byte[] {(byte) tag, (byte) 0x81, (byte) length};
        } else if (length <= 0xFFFF) {
            return new byte[] {(byte) tag, (byte) 0x82, (byte) (length >>> 8), (byte) length};
        }
        throw new KeyEncodingException("DER length %d is too large".formatted(length));
    }

    /** Encodes a dotted OID string as DER OBJECT IDENTIFIER content bytes. */
    private static byte[] encodeOid(String dotted) {
        String[] arcs = dotted.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeBase128(out, Long.parseLong(arcs[0]) * 40 + Long.parseLong(arcs[1]));
        for (int i = 2; i < arcs.length; i++) {
            writeBase128(out, Long.parseLong(arcs[i]));
        }
        return out.toByteArray();
    }

    private static void writeBase128(ByteArrayOutputStream out, long value) {
        int groups = 1;
        for (long v = value >>> 7; v != 0; v >>>= 7) {
            groups++;
        }
        for (int g = groups - 1; g >= 0; g--) {
            int septet = (int) ((value >>> (7 * g)) & 0x7F);
            out.write(g == 0 ? septet : (septet | 0x80));
        }
    }

    private static String decodeOid(byte[] content) {
        if (content.length == 0) {
            throw new KeyEncodingException("Empty object identifier");
        }
        StringBuilder sb = new StringBuilder();
        long value = 0;
        boolean first = true;
        for (int i = 0; i < content.length; i++) {
            int b = content[i] & 0xFF;
            if (value == 0 && b == 0x80) {
                throw new KeyEncodingException("Non-minimal object identifier encoding");
            }
            value = (value << 7) | (b & 0x7F);
            if (value > (Long.MAX_VALUE >>> 7)) {
                throw new KeyEncodingException("Object identifier arc too large");
            }
            if ((b & 0x80) == 0) {
                if (first) {
                    long top = Math.min(value / 40, 2);
                    sb.append(top).append('.').append(value - top * 40);
                    first = false;
                } else {
                    sb.append('.').append(value);
                }
                value = 0;
            } else if (i == content.length - 1) {
                throw new KeyEncodingException("Truncated object identifier");
            }
        }
        return sb.toString();
    }

    private static void zeroIfPresent(byte[] bytes) {
        if (bytes != null) {
            zero(bytes);
        }
    }

    // ---- Decoding -------------------------------------------------------------------------------------

    @Override
    public DecodedPublicKey decodePublicKey(byte[] subjectPublicKeyInfo) throws KeyEncodingException {

        if (subjectPublicKeyInfo == null) {
            throw new KeyEncodingException("SubjectPublicKeyInfo must not be null");
        }

        DerReader outer = new DerReader(subjectPublicKeyInfo);
        DerReader spki = outer.readConstructed(TAG_SEQUENCE);
        outer.expectEnd();

        ParameterSet parameterSet = readAlgorithmIdentifier(spki);

        byte[] bitString = spki.readPrimitive(TAG_BIT_STRING);
        spki.expectEnd();
        if (bitString.length == 0 || bitString[0] != 0) {
            throw new KeyEncodingException("subjectPublicKey BIT STRING must have no unused bits");
        }

        byte[] ek = Arrays.copyOfRange(bitString, 1, bitString.length);
        if (ek.length != parameterSet.getEncapsulationKeyLength()) {
            throw new KeyEncodingException("Encapsulation Key must be %d bytes for %s, was %d".formatted(
                    parameterSet.getEncapsulationKeyLength(), parameterSet.getName(), ek.length));
        }

        return new DecodedPublicKey(parameterSet, ek);
    }

    @Override
    public DecodedPrivateKey decodePrivateKey(byte[] privateKeyInfo) throws KeyEncodingException {

        if (privateKeyInfo == null) {
            throw new KeyEncodingException("PrivateKeyInfo must not be null");
        }

        byte[] privateKeyField = null;
        byte[] seedBytes = null;
        try {
            DerReader outer = new DerReader(privateKeyInfo);
            DerReader info = outer.readConstructed(TAG_SEQUENCE);
            outer.expectEnd();

            // version: v1(0) for PKCS #8 PrivateKeyInfo, v2(1) for OneAsymmetricKey
            byte[] version = info.readPrimitive(TAG_INTEGER);
            if (version.length != 1 || (version[0] != 0 && version[0] != 1)) {
                throw new KeyEncodingException("Unsupported private key version");
            }

            ParameterSet parameterSet = readAlgorithmIdentifier(info);

            privateKeyField = info.readPrimitive(TAG_OCTET_STRING);

            // Optional trailing fields: [0] attributes, then [1] publicKey (v2 only); accepted and ignored
            if (info.hasMore() && info.peekTag() == TAG_CONTEXT_0_CONSTRUCTED) {
                info.readConstructed(TAG_CONTEXT_0_CONSTRUCTED);
            }
            if (info.hasMore() && info.peekTag() == TAG_CONTEXT_1_PRIMITIVE) {
                if (version[0] != 1) {
                    throw new KeyEncodingException("publicKey field requires OneAsymmetricKey version 2");
                }
                info.readPrimitive(TAG_CONTEXT_1_PRIMITIVE);
            }
            info.expectEnd();

            // ML-KEM-PrivateKey CHOICE
            DerReader choice = new DerReader(privateKeyField);
            int tag = choice.peekTag();
            DecodedPrivateKey decoded;
            if (tag == TAG_CONTEXT_0_PRIMITIVE) {
                seedBytes = choice.readPrimitive(TAG_CONTEXT_0_PRIMITIVE);
                checkSeed(seedBytes);
                decoded = new DecodedPrivateKey(parameterSet, PrivateKeyFormat.SEED, seedBytes, null);
            } else if (tag == TAG_OCTET_STRING) {
                byte[] expanded = choice.readPrimitive(TAG_OCTET_STRING);
                checkExpanded(parameterSet, expanded);
                decoded = new DecodedPrivateKey(parameterSet, PrivateKeyFormat.EXPANDED_KEY, null, expanded);
            } else if (tag == TAG_SEQUENCE) {
                DerReader both = choice.readConstructed(TAG_SEQUENCE);
                seedBytes = both.readPrimitive(TAG_OCTET_STRING);
                checkSeed(seedBytes);
                byte[] expanded = both.readPrimitive(TAG_OCTET_STRING);
                checkExpanded(parameterSet, expanded);
                both.expectEnd();
                decoded = new DecodedPrivateKey(parameterSet, PrivateKeyFormat.BOTH, seedBytes, expanded);
            } else {
                throw new KeyEncodingException("Unrecognised ML-KEM private key format");
            }
            choice.expectEnd();
            seedBytes = null; // ownership passed to the result
            return decoded;
        } finally {
            // ZERO: the raw privateKey field and, on failure, a partially decoded seed
            zeroIfPresent(privateKeyField);
            zeroIfPresent(seedBytes);
        }
    }

    private static void checkSeed(byte[] seed) {
        if (seed.length != SEED_LENGTH) {
            throw new KeyEncodingException("Seed must be %d bytes".formatted(SEED_LENGTH));
        }
    }

    private static void checkExpanded(ParameterSet parameterSet, byte[] expanded) {
        if (expanded.length != parameterSet.getDecapsulationKeyLength()) {
            throw new KeyEncodingException("Expanded key must be %d bytes for %s".formatted(
                    parameterSet.getDecapsulationKeyLength(), parameterSet.getName()));
        }
    }

    private static ParameterSet readAlgorithmIdentifier(DerReader parent) {
        DerReader algorithm = parent.readConstructed(TAG_SEQUENCE);
        String oid = decodeOid(algorithm.readPrimitive(TAG_OID));
        // RFC 9935: the parameters field MUST be absent
        if (algorithm.hasMore()) {
            throw new KeyEncodingException("ML-KEM algorithm identifier parameters must be absent");
        }
        return ParameterSet.fromObjectIdentifier(oid)
                .orElseThrow(() -> new KeyEncodingException("Not an ML-KEM algorithm identifier: " + oid));
    }

    /** Minimal strict-DER reader over a byte range. */
    private static final class DerReader {

        private final byte[] data;
        private int pos;
        private final int end;

        DerReader(byte[] data) {
            this(data, 0, data.length);
        }

        private DerReader(byte[] data, int start, int end) {
            this.data = data;
            this.pos = start;
            this.end = end;
        }

        boolean hasMore() {
            return pos < end;
        }

        int peekTag() {
            if (!hasMore()) {
                throw new KeyEncodingException("Unexpected end of DER data");
            }
            return data[pos] & 0xFF;
        }

        void expectEnd() {
            if (hasMore()) {
                throw new KeyEncodingException("Unexpected trailing DER data");
            }
        }

        /** Reads a TLV with the given tag and returns its value as a new array. */
        byte[] readPrimitive(int tag) {
            int length = readHeader(tag);
            byte[] value = Arrays.copyOfRange(data, pos, pos + length);
            pos += length;
            return value;
        }

        /** Reads a constructed TLV with the given tag and returns a reader over its contents. */
        DerReader readConstructed(int tag) {
            int length = readHeader(tag);
            DerReader inner = new DerReader(data, pos, pos + length);
            pos += length;
            return inner;
        }

        private int readHeader(int expectedTag) {
            int tag = peekTag();
            if (tag != expectedTag) {
                throw new KeyEncodingException("Expected DER tag 0x%02X but found 0x%02X".formatted(expectedTag, tag));
            }
            pos++;
            if (!hasMore()) {
                throw new KeyEncodingException("Truncated DER length");
            }
            int first = data[pos++] & 0xFF;
            int length;
            if (first < 0x80) {
                length = first;
            } else if (first == 0x81) {
                length = readLengthBytes(1);
                if (length < 0x80) {
                    throw new KeyEncodingException("Non-minimal DER length");
                }
            } else if (first == 0x82) {
                length = readLengthBytes(2);
                if (length <= 0xFF) {
                    throw new KeyEncodingException("Non-minimal DER length");
                }
            } else {
                // 0x80 is BER indefinite length (not DER); anything longer is far beyond any ML-KEM key
                throw new KeyEncodingException("Unsupported DER length encoding");
            }
            if (length > end - pos) {
                throw new KeyEncodingException("DER length exceeds available data");
            }
            return length;
        }

        private int readLengthBytes(int count) {
            if (end - pos < count) {
                throw new KeyEncodingException("Truncated DER length");
            }
            int length = 0;
            for (int i = 0; i < count; i++) {
                length = (length << 8) | (data[pos++] & 0xFF);
            }
            return length;
        }
    }
}
