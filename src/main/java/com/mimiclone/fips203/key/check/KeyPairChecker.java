package com.mimiclone.fips203.key.check;

import com.mimiclone.fips203.key.DecapsulationKey;
import com.mimiclone.fips203.key.EncapsulationKey;
import com.mimiclone.fips203.key.KeyPair;

public interface KeyPairChecker {

    void checkKeyPair(KeyPair keyPair) throws KeyPairCheckException;

    void checkEncapsulationKey(EncapsulationKey encapsulationKey) throws KeyPairCheckException;

    void checkDecapsulationKey(DecapsulationKey decapsulationKey) throws KeyPairCheckException;

}
