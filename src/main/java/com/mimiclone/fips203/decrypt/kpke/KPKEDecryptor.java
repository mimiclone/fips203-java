package com.mimiclone.fips203.decrypt.kpke;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.codec.Codec;
import com.mimiclone.fips203.codec.CodecException;
import com.mimiclone.fips203.codec.mlkem.MLKEMCodec;
import com.mimiclone.fips203.decrypt.DecryptionException;
import com.mimiclone.fips203.decrypt.Decryptor;
import com.mimiclone.fips203.transform.Transformer;
import com.mimiclone.fips203.transform.TransformerException;
import com.mimiclone.fips203.transform.mlkem.MLKEMTransformer;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;

import static com.mimiclone.fips203.poly.Polynomials.*;

@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public class KPKEDecryptor implements Decryptor {

    private final ParameterSet parameterSet;
    private final Codec codec;
    private final Transformer ntt;

    public static KPKEDecryptor create(ParameterSet parameterSet) {
        return new KPKEDecryptor(
                parameterSet,
                MLKEMCodec.create(parameterSet.getQ()),
                MLKEMTransformer.create(parameterSet)
        );
    }

    /**
     * Implements Algorithm 15 (K-PKE.Decrypt) of the FIPS203 Standard.
     *
     * @param dkPKE      {@code 384k} bytes: the decryption key
     * @param cipherText {@code 32(du*k + dv)} bytes
     * @param message    32 bytes, written with the decrypted message
     * @param scratch    where the intermediate polynomials are allocated
     * @throws DecryptionException if an argument is null or the wrong length, or a lower-level component fails
     */
    @Override
    public void decrypt(MemorySegment dkPKE, MemorySegment cipherText, MemorySegment message, SegmentAllocator scratch)
            throws DecryptionException {

        int k = parameterSet.getK();

        // Validate inputs (lengths are public)
        if (!hasBytes(dkPKE, 384L * k)) {
            throw new DecryptionException("Decryption key must be %d bytes".formatted(384 * k));
        }
        if (!hasBytes(cipherText, parameterSet.getCiphertextLength())) {
            throw new DecryptionException("CipherText must be %d bytes".formatted(parameterSet.getCiphertextLength()));
        }
        if (!hasBytes(message, 32) || message.isReadOnly()) {
            throw new DecryptionException("Message output must be a writable 32-byte segment");
        }
        if (scratch == null) {
            throw new DecryptionException("Scratch allocator must not be null");
        }

        try {
            decryptValidated(dkPKE, cipherText, message, scratch);
        } catch (CodecException | TransformerException e) {
            throw new DecryptionException(e.getMessage());
        }
    }

    private void decryptValidated(MemorySegment dkPKE, MemorySegment cipherText, MemorySegment message,
                                  SegmentAllocator scratch) {

        int k = parameterSet.getK();
        int du = parameterSet.getDu();
        int dv = parameterSet.getDv();

        // Lines 1, 3: u' <- Decompress_du(ByteDecode_du(c1)), c1 = c[0 : 32 du k]
        MemorySegment uPrime = allocate(scratch, k);
        for (int i = 0; i < k; i++) {
            MemorySegment ui = element(uPrime, i);
            codec.byteDecode(du, cipherText.asSlice(32L * du * i, 32L * du), ui);
            codec.decompress(du, ui);
        }

        // Lines 2, 4: v' <- Decompress_dv(ByteDecode_dv(c2)), c2 = c[32 du k : 32 (du k + dv)]
        MemorySegment vPrime = allocate(scratch, 1);
        codec.byteDecode(dv, cipherText.asSlice(32L * du * k, 32L * dv), vPrime);
        codec.decompress(dv, vPrime);

        // Line 5: sHat <- ByteDecode_12(dkPKE)
        MemorySegment sHat = allocate(scratch, k);
        for (int i = 0; i < k; i++) {
            codec.byteDecode(12, dkPKE.asSlice(384L * i, 384), element(sHat, i));
        }

        // Line 6: w <- v' - NTT^-1(sHat^T o NTT(u')), with NTT(u') computed in place
        for (int i = 0; i < k; i++) {
            ntt.transform(element(uPrime, i));
        }
        MemorySegment w = allocate(scratch, 1);
        ntt.dotProduct(sHat, uPrime, w);
        ntt.inverse(w);
        ntt.subtract(vPrime, w, w);

        // Lines 7-8: m <- ByteEncode_1(Compress_1(w))
        codec.compress(1, w);
        codec.byteEncode(1, w, message);
    }
}
