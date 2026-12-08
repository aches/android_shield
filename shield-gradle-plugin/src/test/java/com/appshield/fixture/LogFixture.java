package com.appshield.fixture;
public final class LogFixture {
    public static int evaluations;
    public static String argument() { evaluations++; return "log-side-effect"; }
    public static void unused() { MessageLog.d(argument(), argument()); }
    public static void voidCall() { MessageLog.v(argument(), argument()); }
    public static int used() { return MessageLog.d(argument(), argument()); }
}
