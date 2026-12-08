package com.appshield.runtime;

/** The same JNI ABI as the Android runtime; tests load the actual host-built interpreter. */
public final class ShieldVm {
    static { System.loadLibrary("appshield_vm"); }
    private ShieldVm() {}
    public static native int execute(String programHex, int[] initialLocals);
}
