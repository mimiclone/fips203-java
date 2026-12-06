package com.mimiclone.fips203.codec;

public interface Codec {

    byte[] byteEncode(int d, int[] f) throws CodecException;

    int[] compress(int d, int[] x) throws CodecException;

    int[] byteDecode(int d, byte[] f) throws CodecException;

    int[] decompress(int d, int[] y) throws CodecException;

}
