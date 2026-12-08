package appshield.sample;

/** Runs through the real JVM's JNI loader, including JNI_OnLoad and name lookup. */
public final class NativeCore {
    private static native int fingerprint(int orderId, int amountCents, int regionCode);

    public static void main(String[] arguments) {
        System.load(arguments[0]);
        long state = 0x61b62c34L;
        for (int index = 0; index < 10000; index++) {
            state = (state * 1664525L + 1013904223L) & 0xffffffffL;
            int orderId = (int) state;
            int amountCents = index * 98765;
            int regionCode = index ^ 0xabcd1234;
            int expected = orderId ^ 0x9e3779b9;
            expected = Integer.rotateLeft(expected + amountCents * 33, 7);
            expected ^= regionCode * 0x85ebca6b;
            expected *= 0xc2b2ae35;
            expected = (expected ^ (expected >>> 16)) & 0x7fffffff;
            int actual = fingerprint(orderId, amountCents, regionCode);
            if (expected != actual) throw new AssertionError("JNI result mismatch at " + index);
        }
        System.out.println("PASS: JNI_OnLoad, name-bound JNI, 10000 core vectors");
    }
}
