package com.mimiclone;

import com.mimiclone.fips203.codec.mlkem.MLKEMCodec;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

public class CryptoUtils {

    /**
     * Mathematical (non-negative) modulus.
     * <p>
     * <b>Not constant time:</b> uses hardware division, whose latency can depend on the operands.
     * Never use it on secret data. See {@link com.mimiclone.fips203.reduce.barrett.BarrettReducer} and
     * {@link MLKEMCodec} for the constant-time code used by ML-KEM.
     */
    public static int mod(int val, int base) {
        return (val % base + base) % base;
    }

    public static long bytesToLong(ByteOrder order, byte[] bytes, int offset) {

        byte[] modBytes = new byte[] {
                bytes[offset], bytes[offset+1], bytes[offset+2], bytes[offset+3],
                bytes[offset+4], bytes[offset+5], bytes[offset+6], bytes[offset+7]
        };

        ByteBuffer buffer = ByteBuffer.wrap(modBytes);
        buffer.order(order);
        return buffer.getLong();

    }

    public static void zero(byte[] toZero) {
        Arrays.fill(toZero, (byte) 0);
    }

    public static void zero(int[] toZero) {
        Arrays.fill(toZero, (byte) 0);
    }

    public static void zero(int[][] toZero) {
        for (int[] ints: toZero) {
            Arrays.fill(ints, (byte) 0);
        }
    }

    public static void zero(int[][][] toZero) {
        for (int[][] ints : toZero) {
            for (int[] anInt : ints) {
                Arrays.fill(anInt, (byte) 0);
            }
        }
    }

}
