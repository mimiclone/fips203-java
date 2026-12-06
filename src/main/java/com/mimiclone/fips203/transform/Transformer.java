package com.mimiclone.fips203.transform;

public interface Transformer {

    /**
     * Performs a number theoretic transform of an array of 256 integers in modulo q=3329
     * The concrete implementation should mimic the output characteristics of Algorithm 9 in the FIP203 Specification
     *
     * @param input An array of 256 integers in modulo q
     * @return An array of 256 integers in modulo q transformed using the NTT algorithm
     */
    int[] transform(int[] input) throws TransformerException;

    /**
     * Performs the inverse of a number theoretic transform of an array of 256 integers in modulo q=3329
     * The concrete implementation should mimic the output characteristics of Algorithm 10 in the FIP203 Specification
     *
     * @param input An array of 256 integers in modulo q representing a number theoretic transform
     * @return An array of 256 integers in modulo q with the transform reversed
     */
    int[] inverse(int[] input) throws TransformerException;

    int[][] matrixMultiply(int[][][] a, int[][] b) throws TransformerException;

    int[][] matrixAdd(int[][] a, int[][] b) throws TransformerException;

    int[][][] matrixTranspose(int[][][] a) throws TransformerException;

    int[] multiplyNTTs(int[] fHat, int[] gHat) throws TransformerException;

    int[] baseCaseMultiply(int a0, int a1, int b0, int b1, int gamma) throws TransformerException;

    int[] vectorTransposeMultiply(int[][] a, int[][] b) throws TransformerException;

    int[] arrayAdd(int[] a, int[] b) throws TransformerException;

    int[] arraySubtract(int[] a, int[] b) throws TransformerException;

}
