package com.mimiclone.fips203;

import com.mimiclone.fips203.codec.Codec;
import com.mimiclone.fips203.codec.CodecException;
import com.mimiclone.fips203.codec.mlkem.MLKEMCodec;
import com.mimiclone.fips203.decaps.DecapsulationException;
import com.mimiclone.fips203.decaps.Decapsulator;
import com.mimiclone.fips203.decaps.mlkem.MLKEMDecapsulator;
import com.mimiclone.fips203.decrypt.DecryptionException;
import com.mimiclone.fips203.decrypt.Decryptor;
import com.mimiclone.fips203.decrypt.kpke.KPKEDecryptor;
import com.mimiclone.fips203.encaps.EncapsulationException;
import com.mimiclone.fips203.encaps.Encapsulator;
import com.mimiclone.fips203.encaps.mlkem.MLKEMEncapsulator;
import com.mimiclone.fips203.encrypt.EncryptionException;
import com.mimiclone.fips203.encrypt.Encryptor;
import com.mimiclone.fips203.encrypt.kpke.KPKEEncryptor;
import com.mimiclone.fips203.hash.Hash;
import com.mimiclone.fips203.hash.HashException;
import com.mimiclone.fips203.hash.mlkem.MLKEMHash;
import com.mimiclone.fips203.key.KeyPair;
import com.mimiclone.fips203.key.check.KeyPairCheckException;
import com.mimiclone.fips203.key.check.mlkem.MLKEMKeyPairChecker;
import com.mimiclone.fips203.key.gen.KeyPairGenerationException;
import com.mimiclone.fips203.key.gen.mlkem.MLKEMKeyPairGenerator;
import com.mimiclone.fips203.key.mlkem.MLKEMDecapsulationKey;
import com.mimiclone.fips203.message.mlkem.MLKEMCipherText;
import com.mimiclone.fips203.poly.Polynomials;
import com.mimiclone.fips203.reduce.Reducer;
import com.mimiclone.fips203.reduce.ReductionException;
import com.mimiclone.fips203.sample.Sampler;
import com.mimiclone.fips203.sample.SamplerException;
import com.mimiclone.fips203.sample.mlkem.MLKEMSampler;
import com.mimiclone.fips203.sponge.Sponge;
import com.mimiclone.fips203.sponge.SpongeException;
import com.mimiclone.fips203.sponge.keccak.KeccakFunction;
import com.mimiclone.fips203.sponge.keccak.KeccakSponge;
import com.mimiclone.fips203.transform.Transformer;
import com.mimiclone.fips203.transform.TransformerException;
import com.mimiclone.fips203.transform.mlkem.MLKEMTransformer;
import com.mimiclone.fips203.validate.InputValidationException;
import com.mimiclone.fips203.validate.InputValidator;
import com.mimiclone.fips203.validate.mlkem.MLKEMInputValidator;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.function.Executable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

/**
 * Checks the project's exception convention: every component throws only its own exception.
 * <ol>
 *   <li><b>Argument validation:</b> null or malformed arguments produce the component's exception, never a
 *       JDK exception (NullPointerException, ArrayIndexOutOfBoundsException, BufferUnderflowException, ...).</li>
 *   <li><b>Translation:</b> when a lower-level component fails, the caller rethrows the failure as its own
 *       exception, keeping the message. Real inputs can't trigger these paths once they pass validation, so
 *       each dependency is swapped (by reflection) for a stub that always throws its component's
 *       exception.</li>
 * </ol>
 */
public class ExceptionContractTests {

    private static final ParameterSet PARAMS = ParameterSet.ML_KEM_768;
    private static final String STUB_MESSAGE = "stub failure";

    // ---- Fixtures -------------------------------------------------------------------------------------

    private static final KeyPair KEY_PAIR = MimicloneFIPS203.create(PARAMS).generateKeyPair();
    private static final byte[] EK = KEY_PAIR.getEncapsulationKey().getBytes();
    private static final byte[] DK = KEY_PAIR.getDecapsulationKey().getBytes();
    private static final byte[] DK_PKE = Arrays.copyOf(DK, 384 * PARAMS.getK());
    private static final byte[] CIPHERTEXT = MimicloneFIPS203.create(PARAMS)
            .encapsulate(KEY_PAIR.getEncapsulationKey()).getCipherText().getBytes();

    /** Scratch memory for the K-PKE calls (the real callers pass their Workspace). */
    private static final Arena SCRATCH = Arena.ofAuto();

    /** A fresh heap segment over a copy of {@code bytes}. */
    private static MemorySegment seg(byte[] bytes) {
        return MemorySegment.ofArray(bytes.clone());
    }

    private static MemorySegment bytes(int length) {
        return MemorySegment.ofArray(new byte[length]);
    }

    /** A fresh all-zero polynomial (valid input for every Transformer method). */
    private static MemorySegment poly() {
        return Polynomials.allocate(SCRATCH, 1);
    }

    private static MemorySegment polys(int count) {
        return Polynomials.allocate(SCRATCH, count);
    }

    /** A proxy for {@code type} whose every method throws the exception from {@code failure}. */
    @SuppressWarnings("unchecked")
    private static <T> T throwingStub(Class<T> type, Supplier<RuntimeException> failure) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) -> {
            if (method.getDeclaringClass() == Object.class) {
                return switch (method.getName()) {
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == args[0];
                    default -> "stub " + type.getSimpleName();
                };
            }
            throw failure.get();
        });
    }

    /** Replaces the (single) field of type {@code dependencyType} in {@code component} with a throwing stub. */
    private static <C> C withFailing(C component, Class<?> dependencyType, Supplier<RuntimeException> failure) {
        try {
            Field target = null;
            for (Field field : component.getClass().getDeclaredFields()) {
                if (field.getType() == dependencyType) {
                    if (target != null) {
                        throw new AssertionError("More than one " + dependencyType.getSimpleName() + " field in " + component.getClass());
                    }
                    target = field;
                }
            }
            if (target == null) {
                throw new AssertionError("No " + dependencyType.getSimpleName() + " field in " + component.getClass());
            }
            target.setAccessible(true);
            target.set(component, throwingStub(dependencyType, failure));
            return component;
        } catch (IllegalAccessException e) {
            throw new AssertionError(e);
        }
    }

    private static DynamicTest expect(String name, Class<? extends RuntimeException> expected, Executable call) {
        return dynamicTest(name, () -> assertThrows(expected, call));
    }

    /** Expects {@code expected}, carrying the stub's message (so translation keeps the original message). */
    private static DynamicTest expectTranslated(String name, Class<? extends RuntimeException> expected, Executable call) {
        return dynamicTest(name, () -> assertEquals(STUB_MESSAGE, assertThrows(expected, call).getMessage()));
    }

    // ---- 1. Argument validation -----------------------------------------------------------------------

    @TestFactory
    public List<DynamicTest> malformedArgumentsThrowTheComponentException() {

        Codec codec = MLKEMCodec.create(PARAMS.getQ());
        Hash hash = MLKEMHash.create(PARAMS);
        Sampler sampler = MLKEMSampler.create(PARAMS);
        Transformer ntt = MLKEMTransformer.create(PARAMS);
        Encryptor encryptor = KPKEEncryptor.create(PARAMS);
        Decryptor decryptor = KPKEDecryptor.create(PARAMS);
        Encapsulator encapsulator = MLKEMEncapsulator.create(PARAMS);
        Decapsulator decapsulator = MLKEMDecapsulator.create(PARAMS);
        MLKEMKeyPairGenerator generator = MLKEMKeyPairGenerator.create(PARAMS);
        InputValidator validator = MLKEMInputValidator.create(PARAMS);
        MLKEMKeyPairChecker checker = MLKEMKeyPairChecker.create(PARAMS, new SecureRandom());
        FIPS203 fips203 = MimicloneFIPS203.create(PARAMS);

        List<DynamicTest> tests = new ArrayList<>();

        tests.add(expect("Codec.byteEncode null", CodecException.class, () -> codec.byteEncode(12, null, bytes(384))));
        tests.add(expect("Codec.byteEncode short output", CodecException.class, () -> codec.byteEncode(12, poly(), bytes(383))));
        tests.add(expect("Codec.byteDecode null", CodecException.class, () -> codec.byteDecode(12, null, poly())));
        tests.add(expect("Codec.compress null", CodecException.class, () -> codec.compress(4, null)));
        tests.add(expect("Codec.decompress short", CodecException.class, () -> codec.decompress(4, bytes(10))));

        tests.add(expect("Hash.hHash null", HashException.class, () -> hash.hHash(null, bytes(32))));
        tests.add(expect("Hash.gHash null input", HashException.class, () -> hash.gHash(bytes(64), (MemorySegment) null)));
        tests.add(expect("Hash.gHash short output", HashException.class, () -> hash.gHash(bytes(32), bytes(32))));
        tests.add(expect("Hash.jHash null", HashException.class, () -> hash.jHash(bytes(32), (MemorySegment[]) null)));
        tests.add(expect("Hash.prfEta1 null", HashException.class, () -> hash.prfEta1(null, (byte) 0, bytes(64 * PARAMS.getEta1()))));
        tests.add(expect("Hash.prfEta2 short output", HashException.class, () -> hash.prfEta2(bytes(32), (byte) 0, bytes(1))));

        tests.add(expect("Sponge.create null function", SpongeException.class, () -> KeccakSponge.create(null)));
        tests.add(expect("Sponge.absorb null", SpongeException.class, () -> {
            try (Sponge sponge = KeccakSponge.create(KeccakFunction.SHAKE256)) {
                sponge.absorb((byte[]) null);
            }
        }));
        tests.add(expect("Sponge.squeeze bad range", SpongeException.class, () -> {
            try (Sponge sponge = KeccakSponge.create(KeccakFunction.SHAKE256)) {
                sponge.squeeze(new byte[4], 2, 3);
            }
        }));

        tests.add(expect("Sampler.sampleNTT null seed", SamplerException.class, () -> sampler.sampleNTT(null, (byte) 0, (byte) 0, poly())));
        tests.add(expect("Sampler.sampleNTT short seed", SamplerException.class, () -> sampler.sampleNTT(bytes(31), (byte) 0, (byte) 0, poly())));
        tests.add(expect("Sampler.samplePolyCBDEta1 null", SamplerException.class, () -> sampler.samplePolyCBDEta1(null, poly())));

        tests.add(expect("Transformer.transform null", TransformerException.class, () -> ntt.transform(null)));
        tests.add(expect("Transformer.inverse short", TransformerException.class, () -> ntt.inverse(bytes(1020))));
        tests.add(expect("Transformer.multiplyNTTs null", TransformerException.class, () -> ntt.multiplyNTTs(null, poly(), poly())));
        tests.add(expect("Transformer.multiplyAddNTTs short", TransformerException.class, () -> ntt.multiplyAddNTTs(poly(), poly(), bytes(10))));
        tests.add(expect("Transformer.add null", TransformerException.class, () -> ntt.add(null, poly(), poly())));
        tests.add(expect("Transformer.subtract short", TransformerException.class, () -> ntt.subtract(poly(), bytes(40), poly())));
        tests.add(expect("Transformer.matrixVectorMultiply wrong matrix", TransformerException.class, () -> ntt.matrixVectorMultiply(polys(2), polys(PARAMS.getK()), false, polys(PARAMS.getK()))));
        tests.add(expect("Transformer.dotProduct wrong vector", TransformerException.class, () -> ntt.dotProduct(polys(1), polys(PARAMS.getK()), poly())));

        tests.add(expect("Encryptor short ek", EncryptionException.class, () -> encryptor.encrypt(bytes(10), bytes(32), bytes(32), bytes(PARAMS.getCiphertextLength()), SCRATCH)));
        tests.add(expect("Encryptor null message", EncryptionException.class, () -> encryptor.encrypt(seg(EK), null, bytes(32), bytes(PARAMS.getCiphertextLength()), SCRATCH)));
        tests.add(expect("Encryptor short randomness", EncryptionException.class, () -> encryptor.encrypt(seg(EK), bytes(32), bytes(31), bytes(PARAMS.getCiphertextLength()), SCRATCH)));
        tests.add(expect("Encryptor short output", EncryptionException.class, () -> encryptor.encrypt(seg(EK), bytes(32), bytes(32), bytes(10), SCRATCH)));
        tests.add(expect("Encryptor null scratch", EncryptionException.class, () -> encryptor.encrypt(seg(EK), bytes(32), bytes(32), bytes(PARAMS.getCiphertextLength()), null)));

        tests.add(expect("Decryptor short dk", DecryptionException.class, () -> decryptor.decrypt(bytes(10), seg(CIPHERTEXT), bytes(32), SCRATCH)));
        tests.add(expect("Decryptor short ciphertext", DecryptionException.class, () -> decryptor.decrypt(seg(DK_PKE), bytes(10), bytes(32), SCRATCH)));
        tests.add(expect("Decryptor short output", DecryptionException.class, () -> decryptor.decrypt(seg(DK_PKE), seg(CIPHERTEXT), bytes(31), SCRATCH)));

        tests.add(expect("Encapsulator null key", EncapsulationException.class, () -> encapsulator.encapsulate(null, bytes(32))));
        tests.add(expect("Encapsulator short entropy", EncapsulationException.class, () -> encapsulator.encapsulate(KEY_PAIR.getEncapsulationKey(), bytes(10))));

        tests.add(expect("Decapsulator null key", DecapsulationException.class, () -> decapsulator.decapsulate(null, MLKEMCipherText.create(CIPHERTEXT))));
        tests.add(expect("Decapsulator short key", DecapsulationException.class, () -> decapsulator.decapsulate(MLKEMDecapsulationKey.create(new byte[10]), MLKEMCipherText.create(CIPHERTEXT))));
        tests.add(expect("Decapsulator short ciphertext", DecapsulationException.class, () -> decapsulator.decapsulate(KEY_PAIR.getDecapsulationKey(), MLKEMCipherText.create(new byte[10]))));

        tests.add(expect("KeyPairGenerator null", KeyPairGenerationException.class, () -> generator.generateKeyPair(null, null)));

        tests.add(expect("InputValidator null ek", InputValidationException.class, () -> validator.checkEncapsulationKey(null)));

        tests.add(expect("KeyPairChecker null pair", KeyPairCheckException.class, () -> checker.checkKeyPair(null)));
        tests.add(expect("KeyPairChecker null SecureRandom", KeyPairCheckException.class, () -> MLKEMKeyPairChecker.create(PARAMS, null)));

        tests.add(expect("FIPS203.create null", FIPS203Exception.class, () -> MimicloneFIPS203.create(null)));
        tests.add(expect("FIPS203.encapsulate null", EncapsulationException.class, () -> fips203.encapsulate(null)));
        tests.add(expect("FIPS203.decapsulate null", DecapsulationException.class, () -> fips203.decapsulate(null, MLKEMCipherText.create(CIPHERTEXT))));
        tests.add(expect("FIPS203.checkKeyPair null", KeyPairCheckException.class, () -> fips203.checkKeyPair(null)));

        return tests;
    }

    // ---- 2. Translation of lower-level component exceptions -------------------------------------------

    @TestFactory
    public List<DynamicTest> lowerLevelFailuresAreTranslated() {

        Supplier<RuntimeException> codec = () -> new CodecException(STUB_MESSAGE);
        Supplier<RuntimeException> hash = () -> new HashException(STUB_MESSAGE);
        Supplier<RuntimeException> sampler = () -> new SamplerException(STUB_MESSAGE);
        Supplier<RuntimeException> ntt = () -> new TransformerException(STUB_MESSAGE);
        Supplier<RuntimeException> reducer = () -> new ReductionException(STUB_MESSAGE);
        Supplier<RuntimeException> encryption = () -> new EncryptionException(STUB_MESSAGE);
        Supplier<RuntimeException> decryption = () -> new DecryptionException(STUB_MESSAGE);
        Supplier<RuntimeException> encapsulation = () -> new EncapsulationException(STUB_MESSAGE);
        Supplier<RuntimeException> decapsulation = () -> new DecapsulationException(STUB_MESSAGE);
        Supplier<RuntimeException> validation = () -> new InputValidationException(STUB_MESSAGE);

        List<DynamicTest> tests = new ArrayList<>();

        // Transformer <- Reducer
        tests.add(expectTranslated("Transformer <- ReductionException", TransformerException.class,
                () -> withFailing(MLKEMTransformer.create(PARAMS), Reducer.class, reducer).transform(poly())));

        // Encryptor <- Codec, Hash, Sampler, Transformer
        tests.add(expectTranslated("Encryptor <- CodecException", EncryptionException.class,
                () -> withFailing(KPKEEncryptor.create(PARAMS), Codec.class, codec).encrypt(seg(EK), bytes(32), bytes(32), bytes(PARAMS.getCiphertextLength()), SCRATCH)));
        tests.add(expectTranslated("Encryptor <- HashException", EncryptionException.class,
                () -> withFailing(KPKEEncryptor.create(PARAMS), Hash.class, hash).encrypt(seg(EK), bytes(32), bytes(32), bytes(PARAMS.getCiphertextLength()), SCRATCH)));
        tests.add(expectTranslated("Encryptor <- SamplerException", EncryptionException.class,
                () -> withFailing(KPKEEncryptor.create(PARAMS), Sampler.class, sampler).encrypt(seg(EK), bytes(32), bytes(32), bytes(PARAMS.getCiphertextLength()), SCRATCH)));
        tests.add(expectTranslated("Encryptor <- TransformerException", EncryptionException.class,
                () -> withFailing(KPKEEncryptor.create(PARAMS), Transformer.class, ntt).encrypt(seg(EK), bytes(32), bytes(32), bytes(PARAMS.getCiphertextLength()), SCRATCH)));

        // Decryptor <- Codec, Transformer
        tests.add(expectTranslated("Decryptor <- CodecException", DecryptionException.class,
                () -> withFailing(KPKEDecryptor.create(PARAMS), Codec.class, codec).decrypt(seg(DK_PKE), seg(CIPHERTEXT), bytes(32), SCRATCH)));
        tests.add(expectTranslated("Decryptor <- TransformerException", DecryptionException.class,
                () -> withFailing(KPKEDecryptor.create(PARAMS), Transformer.class, ntt).decrypt(seg(DK_PKE), seg(CIPHERTEXT), bytes(32), SCRATCH)));

        // Encapsulator <- Hash, Encryptor
        tests.add(expectTranslated("Encapsulator <- HashException", EncapsulationException.class,
                () -> withFailing(MLKEMEncapsulator.create(PARAMS), Hash.class, hash).encapsulate(KEY_PAIR.getEncapsulationKey(), bytes(32))));
        tests.add(expectTranslated("Encapsulator <- EncryptionException", EncapsulationException.class,
                () -> withFailing(MLKEMEncapsulator.create(PARAMS), Encryptor.class, encryption).encapsulate(KEY_PAIR.getEncapsulationKey(), bytes(32))));

        // Decapsulator <- Hash, Encryptor, Decryptor
        tests.add(expectTranslated("Decapsulator <- HashException", DecapsulationException.class,
                () -> withFailing(MLKEMDecapsulator.create(PARAMS), Hash.class, hash).decapsulate(KEY_PAIR.getDecapsulationKey(), MLKEMCipherText.create(CIPHERTEXT))));
        tests.add(expectTranslated("Decapsulator <- EncryptionException", DecapsulationException.class,
                () -> withFailing(MLKEMDecapsulator.create(PARAMS), Encryptor.class, encryption).decapsulate(KEY_PAIR.getDecapsulationKey(), MLKEMCipherText.create(CIPHERTEXT))));
        tests.add(expectTranslated("Decapsulator <- DecryptionException", DecapsulationException.class,
                () -> withFailing(MLKEMDecapsulator.create(PARAMS), Decryptor.class, decryption).decapsulate(KEY_PAIR.getDecapsulationKey(), MLKEMCipherText.create(CIPHERTEXT))));

        // KeyPairGenerator <- Codec, Hash, Sampler, Transformer
        tests.add(expectTranslated("KeyPairGenerator <- CodecException", KeyPairGenerationException.class,
                () -> withFailing(MLKEMKeyPairGenerator.create(PARAMS), Codec.class, codec).generateKeyPair(bytes(32), bytes(32))));
        tests.add(expectTranslated("KeyPairGenerator <- HashException", KeyPairGenerationException.class,
                () -> withFailing(MLKEMKeyPairGenerator.create(PARAMS), Hash.class, hash).generateKeyPair(bytes(32), bytes(32))));
        tests.add(expectTranslated("KeyPairGenerator <- SamplerException", KeyPairGenerationException.class,
                () -> withFailing(MLKEMKeyPairGenerator.create(PARAMS), Sampler.class, sampler).generateKeyPair(bytes(32), bytes(32))));
        tests.add(expectTranslated("KeyPairGenerator <- TransformerException", KeyPairGenerationException.class,
                () -> withFailing(MLKEMKeyPairGenerator.create(PARAMS), Transformer.class, ntt).generateKeyPair(bytes(32), bytes(32))));

        // InputValidator <- Codec, Hash
        tests.add(expectTranslated("InputValidator <- CodecException", InputValidationException.class,
                () -> withFailing(MLKEMInputValidator.create(PARAMS), Codec.class, codec).checkEncapsulationKey(seg(EK))));
        tests.add(expectTranslated("InputValidator <- HashException", InputValidationException.class,
                () -> withFailing(MLKEMInputValidator.create(PARAMS), Hash.class, hash).checkDecapsulationKey(seg(DK))));

        // KeyPairChecker <- InputValidator, Encapsulator, Decapsulator
        tests.add(expectTranslated("KeyPairChecker <- InputValidationException", KeyPairCheckException.class,
                () -> withFailing(MLKEMKeyPairChecker.create(PARAMS, new SecureRandom()), InputValidator.class, validation).checkKeyPair(KEY_PAIR)));
        tests.add(expectTranslated("KeyPairChecker <- EncapsulationException", KeyPairCheckException.class,
                () -> withFailing(MLKEMKeyPairChecker.create(PARAMS, new SecureRandom()), Encapsulator.class, encapsulation).checkKeyPair(KEY_PAIR)));
        tests.add(expectTranslated("KeyPairChecker <- DecapsulationException", KeyPairCheckException.class,
                () -> withFailing(MLKEMKeyPairChecker.create(PARAMS, new SecureRandom()), Decapsulator.class, decapsulation).checkKeyPair(KEY_PAIR)));

        // FIPS203 facade <- InputValidator
        tests.add(expectTranslated("FIPS203.encapsulate <- InputValidationException", EncapsulationException.class,
                () -> withFailing(MimicloneFIPS203.create(PARAMS), InputValidator.class, validation).encapsulate(KEY_PAIR.getEncapsulationKey())));
        tests.add(expectTranslated("FIPS203.decapsulate <- InputValidationException", DecapsulationException.class,
                () -> withFailing(MimicloneFIPS203.create(PARAMS), InputValidator.class, validation).decapsulate(KEY_PAIR.getDecapsulationKey(), MLKEMCipherText.create(CIPHERTEXT))));

        return tests;
    }
}
