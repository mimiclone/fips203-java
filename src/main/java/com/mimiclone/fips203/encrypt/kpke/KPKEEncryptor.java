package com.mimiclone.fips203.encrypt.kpke;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.codec.Codec;
import com.mimiclone.fips203.codec.CodecException;
import com.mimiclone.fips203.codec.mlkem.MLKEMCodec;
import com.mimiclone.fips203.encrypt.EncryptionException;
import com.mimiclone.fips203.encrypt.Encryptor;
import com.mimiclone.fips203.hash.Hash;
import com.mimiclone.fips203.hash.HashException;
import com.mimiclone.fips203.hash.mlkem.MLKEMHash;
import com.mimiclone.fips203.sample.Sampler;
import com.mimiclone.fips203.sample.SamplerException;
import com.mimiclone.fips203.sample.mlkem.MLKEMSampler;
import com.mimiclone.fips203.transform.Transformer;
import com.mimiclone.fips203.transform.TransformerException;
import com.mimiclone.fips203.transform.mlkem.MLKEMTransformer;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;

import static com.mimiclone.fips203.poly.Polynomials.*;

@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public class KPKEEncryptor implements Encryptor {

    private final ParameterSet parameterSet;
    private final Codec codec;
    private final Hash hash;
    private final Sampler sampler;
    private final Transformer ntt;

    public static KPKEEncryptor create(ParameterSet parameterSet) throws EncryptionException {
        try {
            return new KPKEEncryptor(
                    parameterSet,
                    MLKEMCodec.create(parameterSet.getQ()),
                    MLKEMHash.create(parameterSet),
                    MLKEMSampler.create(parameterSet),
                    MLKEMTransformer.create(parameterSet)
            );
        } catch (HashException e) {
            throw new EncryptionException(e.getMessage());
        }
    }

    /**
     * Implements Algorithm 14 (K-PKE.Encrypt) of the FIPS203 Standard.
     *
     * @param ekPKE      {@code 384k + 32} bytes: the encryption key
     * @param message    32 bytes: the message m
     * @param random     32 bytes: the randomness r
     * @param cipherText {@code 32(du*k + dv)} bytes, written with the ciphertext c
     * @param scratch    where the intermediate polynomials are allocated
     * @throws EncryptionException if an argument is null or the wrong length, or a lower-level component fails
     */
    @Override
    public void encrypt(MemorySegment ekPKE, MemorySegment message, MemorySegment random, MemorySegment cipherText,
                        SegmentAllocator scratch) throws EncryptionException {

        int k = parameterSet.getK();

        // Validate inputs (lengths are public)
        if (!hasBytes(ekPKE, 384L * k + 32)) {
            throw new EncryptionException("Encryption key must be %d bytes".formatted(384 * k + 32));
        }
        if (!hasBytes(message, 32)) {
            throw new EncryptionException("Message must be 32 bytes");
        }
        if (!hasBytes(random, 32)) {
            throw new EncryptionException("Randomness must be 32 bytes");
        }
        if (!hasBytes(cipherText, parameterSet.getCiphertextLength())) {
            throw new EncryptionException("CipherText must be %d bytes".formatted(parameterSet.getCiphertextLength()));
        }
        if (cipherText.isReadOnly()) {
            throw new EncryptionException("CipherText must not be read-only");
        }
        if (scratch == null) {
            throw new EncryptionException("Scratch allocator must not be null");
        }

        try {
            encryptValidated(ekPKE, message, random, cipherText, scratch);
        } catch (CodecException | HashException | SamplerException | TransformerException e) {
            throw new EncryptionException(e.getMessage());
        }
    }

    private void encryptValidated(MemorySegment ekPKE, MemorySegment message, MemorySegment random,
                                  MemorySegment cipherText, SegmentAllocator scratch) {

        int k = parameterSet.getK();
        int du = parameterSet.getDu();
        int dv = parameterSet.getDv();
        byte n = 0;

        // Lines 2-3: tHat <- ByteDecode_12(ekPKE[0 : 384k]), rho <- ekPKE[384k : 384k + 32] (public)
        MemorySegment tHat = allocate(scratch, k);
        for (int i = 0; i < k; i++) {
            codec.byteDecode(12, ekPKE.asSlice(384L * i, 384), element(tHat, i));
        }
        MemorySegment rho = ekPKE.asSlice(384L * k, 32);

        // Lines 4-8: A-hat[i][j] <- SampleNTT(rho || j || i) (public)
        MemorySegment aHat = allocate(scratch, k * k);
        for (int i = 0; i < k; i++) {
            for (int j = 0; j < k; j++) {
                sampler.sampleNTT(rho, (byte) j, (byte) i, entry(aHat, k, i, j));
            }
        }

        // Lines 9-12: y[i] <- SamplePolyCBD_eta1(PRF_eta1(r, N))
        MemorySegment prfEta1 = scratch.allocate(64L * parameterSet.getEta1());
        MemorySegment y = allocate(scratch, k);
        for (int i = 0; i < k; i++) {
            hash.prfEta1(random, n++, prfEta1);
            sampler.samplePolyCBDEta1(prfEta1, element(y, i));
        }

        // Lines 13-16: e1[i] <- SamplePolyCBD_eta2(PRF_eta2(r, N))
        MemorySegment prfEta2 = scratch.allocate(64L * parameterSet.getEta2());
        MemorySegment e1 = allocate(scratch, k);
        for (int i = 0; i < k; i++) {
            hash.prfEta2(random, n++, prfEta2);
            sampler.samplePolyCBDEta2(prfEta2, element(e1, i));
        }

        // Line 17: e2 <- SamplePolyCBD_eta2(PRF_eta2(r, N))
        MemorySegment e2 = allocate(scratch, 1);
        hash.prfEta2(random, n, prfEta2);
        sampler.samplePolyCBDEta2(prfEta2, e2);

        // Line 18: yHat <- NTT(y), in place (y itself is not needed again)
        for (int i = 0; i < k; i++) {
            ntt.transform(element(y, i));
        }
        MemorySegment yHat = y;

        // Line 19: u <- NTT^-1(A-hat^T o yHat) + e1
        MemorySegment u = allocate(scratch, k);
        ntt.matrixVectorMultiply(aHat, yHat, true, u);
        for (int i = 0; i < k; i++) {
            MemorySegment ui = element(u, i);
            ntt.inverse(ui);
            ntt.add(ui, element(e1, i), ui);
        }

        // Line 20: mu <- Decompress_1(ByteDecode_1(m))
        MemorySegment mu = allocate(scratch, 1);
        codec.byteDecode(1, message, mu);
        codec.decompress(1, mu);

        // Line 21: v <- NTT^-1(tHat^T o yHat) + e2 + mu
        MemorySegment v = allocate(scratch, 1);
        ntt.dotProduct(tHat, yHat, v);
        ntt.inverse(v);
        ntt.add(v, e2, v);
        ntt.add(v, mu, v);

        // Line 22: c1 <- ByteEncode_du(Compress_du(u))
        for (int i = 0; i < k; i++) {
            MemorySegment ui = element(u, i);
            codec.compress(du, ui);
            codec.byteEncode(du, ui, cipherText.asSlice(32L * du * i, 32L * du));
        }

        // Line 23: c2 <- ByteEncode_dv(Compress_dv(v))
        codec.compress(dv, v);
        codec.byteEncode(dv, v, cipherText.asSlice(32L * du * k, 32L * dv));
    }
}
