package com.mimiclone.fips203.key.provider;

import com.mimiclone.fips203.ParameterSet;

import java.security.spec.EncodedKeySpec;

/**
 * A key specification holding raw FIPS 203 key bytes, for use with the Mimiclone ML-KEM {@code KeyFactory}.
 * <ul>
 *   <li>For a public key: the encapsulation key ek ({@code 384k + 32} bytes).</li>
 *   <li>For a private key: either the 64-byte seed d || z, or the expanded decapsulation key dk
 *       ({@code 768k + 96} bytes).</li>
 * </ul>
 * Raw bytes do not identify their parameter set, so the spec carries it explicitly. {@link #getFormat()}
 * returns {@code "RAW"}.
 */
public class MLKEMRawKeySpec extends EncodedKeySpec {

    private final ParameterSet parameterSet;

    /**
     * @param rawKey       the raw key bytes (copied). A null array is treated as empty, so the
     *                     {@code KeyFactory} rejects it as the wrong length, not with NullPointerException.
     * @param parameterSet the parameter set the key belongs to
     */
    public MLKEMRawKeySpec(byte[] rawKey, ParameterSet parameterSet) {
        super(rawKey == null ? new byte[0] : rawKey,
                parameterSet == null ? MLKEMPublicKey.ALGORITHM : parameterSet.getName());
        this.parameterSet = parameterSet;
    }

    public ParameterSet getParameterSet() {
        return parameterSet;
    }

    @Override
    public String getFormat() {
        return "RAW";
    }
}
