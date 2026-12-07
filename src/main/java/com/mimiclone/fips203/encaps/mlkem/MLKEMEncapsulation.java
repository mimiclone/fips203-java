package com.mimiclone.fips203.encaps.mlkem;

import com.mimiclone.fips203.encaps.Encapsulation;
import com.mimiclone.fips203.key.SharedSecretKey;
import com.mimiclone.fips203.message.CipherText;
import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor
public class MLKEMEncapsulation implements Encapsulation {

    private final SharedSecretKey sharedSecretKey;
    private final CipherText cipherText;

    @Override
    public SharedSecretKey getSharedSecretKey() {
        return sharedSecretKey;
    }

    @Override
    public CipherText getCipherText() {
        return cipherText;
    }
}
