package com.mimiclone.fips203.key.encode;

/**
 * The three forms of the ML-KEM private key CHOICE defined in RFC 9935 Section 6, carried in the
 * {@code privateKey} field of a PKCS #8 / OneAsymmetricKey encoding.
 */
public enum PrivateKeyFormat {

    /** {@code seed [0] OCTET STRING (SIZE (64))}: the 64-byte seed d || z from which the key pair is derived. */
    SEED,

    /** {@code expandedKey OCTET STRING}: the FIPS 203 decapsulation key dk. */
    EXPANDED_KEY,

    /** {@code both SEQUENCE { seed, expandedKey }}: both forms, which must be consistent. */
    BOTH

}
