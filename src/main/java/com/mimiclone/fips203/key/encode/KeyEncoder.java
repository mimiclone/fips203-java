package com.mimiclone.fips203.key.encode;

import com.mimiclone.fips203.ParameterSet;

/**
 * Encodes and decodes ML-KEM keys in the standard ASN.1 formats defined by RFC 9935: X.509
 * SubjectPublicKeyInfo for encapsulation keys, and PKCS #8 / OneAsymmetricKey for private keys.
 * <p>
 * The encoder only converts between formats. It checks structure and lengths, but not the FIPS 203
 * Section 7 key checks or seed/expanded-key consistency, which are the caller's responsibility.
 */
public interface KeyEncoder {

    /** The size in bytes of the ML-KEM key generation seed d || z. */
    int SEED_LENGTH = 64;

    /**
     * Encodes an encapsulation key as a DER X.509 SubjectPublicKeyInfo.
     */
    byte[] encodePublicKey(ParameterSet parameterSet, byte[] encapsulationKey) throws KeyEncodingException;

    /**
     * Decodes a DER X.509 SubjectPublicKeyInfo holding an ML-KEM encapsulation key.
     */
    DecodedPublicKey decodePublicKey(byte[] subjectPublicKeyInfo) throws KeyEncodingException;

    /**
     * Encodes a private key as a DER PKCS #8 PrivateKeyInfo (version 0) using the requested CHOICE form.
     *
     * @param seed        the 64-byte seed d || z; required for {@code SEED} and {@code BOTH}, otherwise ignored
     * @param expandedKey the decapsulation key dk; required for {@code EXPANDED_KEY} and {@code BOTH},
     *                    otherwise ignored
     */
    byte[] encodePrivateKey(ParameterSet parameterSet, PrivateKeyFormat format, byte[] seed, byte[] expandedKey)
            throws KeyEncodingException;

    /**
     * Decodes a DER PKCS #8 PrivateKeyInfo or OneAsymmetricKey holding an ML-KEM private key in any of
     * the three CHOICE forms.
     */
    DecodedPrivateKey decodePrivateKey(byte[] privateKeyInfo) throws KeyEncodingException;

}
