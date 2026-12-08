package com.appshield.fixture;

public final class IntegerVmFixture {
    public int field;
    public static int mix(int a, int b) { return ((a * 0x45d9f3b) ^ (b + 0x73ab2819)) + (a >>> (b & 31)); }
    public static int arithmetic(int a, int b) { return (a + b) ^ (a - b) ^ (a * b) ^ -a; }
    public static int shifts(int a, int b) { return (a << b) ^ (a >> b) ^ (a >>> b); }
    public static int divide(int a, int b) { return a / b; }
    public static int remainder(int a, int b) { return a % b; }
    public static int narrow(int a) { return (byte) a + (short) a + (char) a; }
    public static int branch(int a, int b) {
        int n = 0;
        if (a == b) n += 1;
        if (a != b) n += 2;
        if (a < b) n += 4;
        if (a >= b) n += 8;
        if (a > b) n += 16;
        if (a <= b) n += 32;
        if (a == 0) n += 64;
        if (a != 0) n += 128;
        if (a < 0) n += 256;
        if (a >= 0) n += 512;
        if (a > 0) n += 1024;
        if (a <= 0) n += 2048;
        return n;
    }
    public static int loop(int limit, int seed) {
        int result = seed;
        for (int i = 0; i < (limit & 127); i++) result = ((result << 3) | (result >>> 29)) ^ i;
        return result;
    }
    public static int logic(int a, int b) { return (a & b) | (a ^ b); }
    public static int zeroArguments() { return 82917; }
    public int instance(int a, int b) { return a * 17 + b; }
    public static boolean booleanValue(int a) { return a < 0; }
    public static byte byteValue(int a) { return (byte) a; }
    public static char charValue(int a) { return (char) a; }
    public static short shortValue(int a) { return (short) a; }
    public static long unsupportedLong(long a) { return a + 1; }
    public static int unsupportedCall(int a) { return Math.abs(a); }
    public int unsupportedThis(int a) { return field + a; }
    public static int unsupportedArray(int[] a) { return a[0]; }
    public static synchronized int unsupportedMonitor(int a) { return a; }
    public static int unsupportedCatch(int a) { try { return 12 / a; } catch (ArithmeticException e) { return 0; } }
}
