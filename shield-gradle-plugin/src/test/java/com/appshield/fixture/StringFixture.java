package com.appshield.fixture;

public final class StringFixture {
    public static final String SECRET = "fixture-secret-APPSHIELD";
    public static final String CODE_UNITS = "\u0000中文😀\ud800\udc01\udfff";
    public static final String EARLY = new String(SECRET);
    public final String instanceConstant = "instance-field-secret";
    public static String literal() { return "fixture-secret-APPSHIELD"; }
    public static String units() { return "\u0000中文😀\ud800\udc01\udfff"; }
    public static String empty() { return ""; }
    public static boolean identity() { return literal() == SECRET; }
    public static int choose(String input) {
        switch (input) {
            case "fixture-secret-APPSHIELD": return 7;
            case "second": return 9;
            default: return -1;
        }
    }
    public static String compatibility() { return "preserved-reflection-name"; }
}
