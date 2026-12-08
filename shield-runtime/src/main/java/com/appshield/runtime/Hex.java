package com.appshield.runtime;

final class Hex {
    private static final char[] DIGITS = "0123456789abcdef".toCharArray();

    private Hex() {}

    static byte[] decode(String value, String name) {
        if (value == null || (value.length() & 1) != 0) {
            throw new IllegalArgumentException(name + " must be an even-length hexadecimal string");
        }
        byte[] bytes = new byte[value.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            int high = Character.digit(value.charAt(i * 2), 16);
            int low = Character.digit(value.charAt(i * 2 + 1), 16);
            // Character.digit also accepts Unicode full-width digits; the wire format is ASCII.
            if (high < 0 || low < 0 || value.charAt(i * 2) > 127 || value.charAt(i * 2 + 1) > 127) {
                throw new IllegalArgumentException(name + " contains a non-hexadecimal character");
            }
            bytes[i] = (byte) ((high << 4) | low);
        }
        return bytes;
    }

    static String encode(byte[] bytes) {
        char[] hex = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            hex[i * 2] = DIGITS[(bytes[i] & 255) >>> 4];
            hex[i * 2 + 1] = DIGITS[bytes[i] & 15];
        }
        return new String(hex);
    }
}
