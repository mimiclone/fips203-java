package com.mimiclone.fips203.key.gen.mlkem;

import com.mimiclone.fips203.FIPS203Exception;
import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.codec.Codec;
import com.mimiclone.fips203.codec.CodecException;
import com.mimiclone.fips203.codec.mlkem.MLKEMCodec;
import com.mimiclone.fips203.hash.Hash;
import com.mimiclone.fips203.hash.HashException;
import com.mimiclone.fips203.hash.mlkem.MLKEMHash;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.gen.KeyPairGeneration;
import com.mimiclone.fips203.key.gen.KeyPairGenerationException;
import com.mimiclone.fips203.key.mlkem.MLKEMDecapsulationKey;
import com.mimiclone.fips203.key.mlkem.MLKEMEncapsulationKey;
import com.mimiclone.fips203.key.mlkem.MLKEMKeyPair;
import com.mimiclone.fips203.sample.Sampler;
import com.mimiclone.fips203.sample.SamplerException;
import com.mimiclone.fips203.sample.mlkem.MLKEMSampler;
import com.mimiclone.fips203.transform.Transformer;
import com.mimiclone.fips203.transform.TransformerException;
import com.mimiclone.fips203.transform.mlkem.MLKEMTransformer;
import com.mimiclone.secure.SecureArena;
import com.mimiclone.secure.Workspace;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;

import static com.mimiclone.fips203.poly.Polynomials.*;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

/**
 * ML-KEM key generation (FIPS 203 Algorithms 13 and 16).
 * <p>
 * Every intermediate value, including the seeds rho and sigma, the secret vectors s and e, and the expanded
 * decapsulation key, lives in one {@link Workspace} that is wiped and freed before {@link #generateKeyPair} returns.
 */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public final class MLKEMKeyPairGenerator implements KeyPairGeneration {

    private final ParameterSet parameterSet;

    final Codec codec;

    final Hash hash;

    final Sampler sampler;

    final Transformer ntt;

    public static MLKEMKeyPairGenerator create(ParameterSet parameterSet) throws KeyPairGenerationException {
        try {
            return new MLKEMKeyPairGenerator(
                    parameterSet,
                    MLKEMCodec.create(parameterSet.getQ()),
                    MLKEMHash.create(parameterSet),
                    MLKEMSampler.create(parameterSet),
                    MLKEMTransformer.create(parameterSet)
            );
        } catch (HashException e) {
            throw new KeyPairGenerationException(e.getMessage());
        }
    }

    /**
     * Implements Algorithm 16 (ML-KEM.KeyGen_internal) of the FIPS203 Specification.
     *
     * @param d 32 bytes of randomness
     * @param z 32 bytes of randomness
     * @param keyArena where to allocate the decapsulation key, or null for memory the key owns
     * @return the key pair
     * @throws KeyPairGenerationException if an argument is null or the wrong length, or a lower-level component fails
     */
    @Override
    public KeyPair generateKeyPair(MemorySegment d, MemorySegment z, SecureArena keyArena) throws KeyPairGenerationException {

        // Ensure d, z exist and are 32 bytes long
        if (!hasBytes(d, 32) || !hasBytes(z, 32)) {
            throw new KeyPairGenerationException("Entropy sources 'd' and 'z' must be 32 bytes");
        }

        try (Workspace workspace = Workspace.open(operationWorkspaceBytes(parameterSet.getK()))) {
            return generateKeyPairValidated(d, z, workspace, keyArena);
        } catch (CodecException | HashException | SamplerException | TransformerException | FIPS203Exception e) {
            // FIPS203Exception: keyArena was closed
            throw new KeyPairGenerationException(e.getMessage());
        }
    }

    private KeyPair generateKeyPairValidated(MemorySegment d, MemorySegment z, Workspace workspace, SecureArena keyArena) {

        int k = parameterSet.getK();

        // dk = dkPKE || ek || H(ek) || z, assembled in place
        MemorySegment ek = workspace.allocate(parameterSet.getEncapsulationKeyLength());
        MemorySegment dk = workspace.allocate(parameterSet.getDecapsulationKeyLength());

        // Line 1: (ekPKE, dkPKE) <- K-PKE.KeyGen(d); ek = ekPKE
        generateKPKE(d, ek, dk.asSlice(0, 384L * k), workspace);

        // Line 3: dk <- dkPKE || ek || H(ek) || z
        MemorySegment.copy(ek, 0, dk, 384L * k, ek.byteSize());
        hash.hHash(ek, dk.asSlice(768L * k + 32, 32));
        MemorySegment.copy(z, 0, dk, 768L * k + 64, 32);

        // The decapsulation key copies dk into its own native memory; ek is public and is kept on the heap
        MLKEMDecapsulationKey decapsulationKey = keyArena == null
                ? MLKEMDecapsulationKey.create(dk)
                : MLKEMDecapsulationKey.create(dk, keyArena);
        return new MLKEMKeyPair(MLKEMEncapsulationKey.create(ek), decapsulationKey);
    }

    /**
     * Implements Algorithm 13 (K-PKE.KeyGen) of the FIPS203 Specification, writing ekPKE into {@code ekPKE} and dkPKE
     * into {@code dkPKE}.
     */
    private void generateKPKE(MemorySegment d, MemorySegment ekPKE, MemorySegment dkPKE, SegmentAllocator scratch) {

        int k = parameterSet.getK();
        byte n = 0;

        // Line 1: (rho, sigma) <- G(d || k)
        MemorySegment kByte = scratch.allocate(1);
        kByte.set(JAVA_BYTE, 0, (byte) k);
        MemorySegment rhoAndSigma = scratch.allocate(64);
        hash.gHash(rhoAndSigma, d, kByte);
        MemorySegment rho = rhoAndSigma.asSlice(0, 32);
        MemorySegment sigma = rhoAndSigma.asSlice(32, 32);

        // Lines 3-7: A-hat[i][j] <- SampleNTT(rho || j || i)
        MemorySegment aHat = allocate(scratch, k * k);
        for (int i = 0; i < k; i++) {
            for (int j = 0; j < k; j++) {
                sampler.sampleNTT(rho, (byte) j, (byte) i, entry(aHat, k, i, j));
            }
        }

        // Lines 8-11: s[i] <- SamplePolyCBD_eta1(PRF_eta1(sigma, N))
        MemorySegment prf = scratch.allocate(64L * parameterSet.getEta1());
        MemorySegment s = allocate(scratch, k);
        for (int i = 0; i < k; i++) {
            hash.prfEta1(sigma, n++, prf);
            sampler.samplePolyCBDEta1(prf, element(s, i));
        }

        // Lines 12-15: e[i] <- SamplePolyCBD_eta1(PRF_eta1(sigma, N))
        MemorySegment e = allocate(scratch, k);
        for (int i = 0; i < k; i++) {
            hash.prfEta1(sigma, n++, prf);
            sampler.samplePolyCBDEta1(prf, element(e, i));
        }

        // Lines 16-17: sHat <- NTT(s), eHat <- NTT(e), in place
        for (int i = 0; i < k; i++) {
            ntt.transform(element(s, i));
            ntt.transform(element(e, i));
        }

        // Line 18: tHat <- A-hat o sHat + eHat
        MemorySegment tHat = allocate(scratch, k);
        ntt.matrixVectorMultiply(aHat, s, false, tHat);
        for (int i = 0; i < k; i++) {
            ntt.add(element(tHat, i), element(e, i), element(tHat, i));
        }

        // Line 19: ekPKE <- ByteEncode_12(tHat) || rho
        for (int i = 0; i < k; i++) {
            codec.byteEncode(12, element(tHat, i), ekPKE.asSlice(384L * i, 384));
        }
        MemorySegment.copy(rho, 0, ekPKE, 384L * k, 32);

        // Line 20: dkPKE <- ByteEncode_12(sHat)
        for (int i = 0; i < k; i++) {
            codec.byteEncode(12, element(s, i), dkPKE.asSlice(384L * i, 384));
        }
    }
}
