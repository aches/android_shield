package com.appshield.runtime;

/** Native execution of compiler-validated integer programs. Program encoding is not secret storage. */
public final class ShieldVm {
    static { System.loadLibrary("appshield_vm"); }
    private ShieldVm() {}
    public static native int execute(String programHex, int[] initialLocals);
}
