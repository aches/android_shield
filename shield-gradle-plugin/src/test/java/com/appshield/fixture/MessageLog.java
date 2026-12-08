package com.appshield.fixture;
public final class MessageLog {
    public static int calls;
    public static int d(String tag, String message) { calls++; return 11; }
    public static void v(String tag, String message) { calls++; }
}
