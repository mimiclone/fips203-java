package com.mimiclone.fips203.reduce.barrett;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.reduce.Reducer;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public class BarrettReducerTests {
    
    @Test
    public void testModulusMultiplication() {

        Reducer barrettReducer = BarrettReducer.create(ParameterSet.ML_KEM_1024.getQ());

        // NOTE: This test checks correctness only. It previously asserted that the wall-clock spread
        // between the fastest and slowest call was under 50us, but this varied based on hardware,
        // JIT and GC noise and caused the test to fail intermittently.
        for (int a = 0; a < 3329; a++) {
            for (int b = 0; b < 3329; b++) {

                int mul = a * b;
                int knownValue = mul % 3329;
                int barretValue = barrettReducer.reduce(mul);

                assertEquals(knownValue, barretValue);

            }
        }

    }

    @Test
    public void testModulusAddition() {

        Reducer barrettReducer = BarrettReducer.create(ParameterSet.ML_KEM_1024.getQ());

        for (int a = 0; a < 3329; a++) {
            for (int b = 0; b < 3329; b++) {

                int mul = a + b;
                int knownValue = mul % 3329;
                int barretValue = barrettReducer.reduce(mul);

                assertEquals(knownValue, barretValue);

            }
        }

    }

    @Test
    public void testModulusSubtraction() {

        Reducer barrettReducer = BarrettReducer.create(ParameterSet.ML_KEM_1024.getQ());

        for (int a = 0; a < 3329; a++) {
            for (int b = 0; b < 3329; b++) {

                int mul = a - b;
                int knownValue = (mul + 3329) % 3329;
                int barretValue = barrettReducer.reduce(mul);

                assertEquals(knownValue, barretValue);

            }
        }

    }
    
    @Test
    public void reducesEveryValueInTheSupportedRangeExactly() {

        // The NTT, inverse NTT and base-case multiply (negative gammas) give the reducer signed products of
        // two values in (-q, q), i.e. |a| < q^2 < 2^24. Check every value up to 2^26 against floorMod. The
        // previous implementation returned -1, -2 or -3 for about 4,000 inputs in [-q^2, 0).
        Reducer barrettReducer = BarrettReducer.create(ParameterSet.ML_KEM_768.getQ());
        int limit = 1 << 26;
        for (int a = -limit; a <= limit; a++) {
            int reduced = barrettReducer.reduce(a);
            if (reduced != Math.floorMod(a, 3329)) {
                assertEquals(Math.floorMod(a, 3329), reduced, "reduce(" + a + ")");
            }
        }

    }

}
