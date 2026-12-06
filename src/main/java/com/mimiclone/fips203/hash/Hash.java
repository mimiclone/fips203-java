package com.mimiclone.fips203.hash;

public interface Hash {

    byte[] prfEta1(byte[] s, byte b) throws HashException;

    byte[] prfEta2(byte[] s, byte b) throws HashException;

    byte[] gHash(byte[] c) throws HashException;

    byte[] hHash(byte[] s) throws HashException;

    byte[] jHash(byte[] s) throws HashException;

}
