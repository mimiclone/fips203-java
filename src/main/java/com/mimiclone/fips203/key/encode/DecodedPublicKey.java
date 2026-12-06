package com.mimiclone.fips203.key.encode;

import com.mimiclone.fips203.ParameterSet;

/**
 * The contents of a decoded X.509 SubjectPublicKeyInfo for ML-KEM.
 *
 * @param parameterSet     the parameter set named by the algorithm identifier
 * @param encapsulationKey the raw FIPS 203 encapsulation key ek
 */
public record DecodedPublicKey(ParameterSet parameterSet, byte[] encapsulationKey) {
}
