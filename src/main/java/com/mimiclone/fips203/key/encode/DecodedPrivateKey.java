package com.mimiclone.fips203.key.encode;

import com.mimiclone.fips203.ParameterSet;

/**
 * The contents of a decoded PKCS #8 / OneAsymmetricKey for ML-KEM.
 * <p>
 * The arrays hold secret key material. The caller owns them and should zero them when done.
 *
 * @param parameterSet the parameter set named by the algorithm identifier
 * @param format       which of the RFC 9935 private key CHOICE forms was present
 * @param seed         the 64-byte seed d || z, or null for {@link PrivateKeyFormat#EXPANDED_KEY}
 * @param expandedKey  the FIPS 203 decapsulation key dk, or null for {@link PrivateKeyFormat#SEED}
 */
public record DecodedPrivateKey(ParameterSet parameterSet, PrivateKeyFormat format, byte[] seed, byte[] expandedKey) {
}
