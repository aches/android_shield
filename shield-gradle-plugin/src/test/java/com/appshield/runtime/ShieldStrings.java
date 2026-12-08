package com.appshield.runtime;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;
import java.nio.ByteBuffer;

/** Independent protocol decoder: this fixture checks bytecode calls and UTF-16 preservation. */
public final class ShieldStrings {
    public static String decodeMaterial(String payload, String maskHex, String shareHex, String context) {
        byte[] mask = hex(maskHex), share = hex(shareHex);
        StringBuilder key = new StringBuilder();
        for (int i = 0; i < 32; i++) key.append(String.format("%02x", (mask[i] ^ share[i]) & 255));
        return decode(payload, key.toString(), context);
    }

    public static String decodeLongs(long k0, long k1, long k2, long k3, long m0, long m1, long m2, long m3,
                                     String payload, String context) {
        byte[] key = new byte[32];
        unpack(k0 ^ m0, key, 0); unpack(k1 ^ m1, key, 8); unpack(k2 ^ m2, key, 16); unpack(k3 ^ m3, key, 24);
        return decode(payload, toHex(key), context);
    }

    public static String decodeXor(String payload, String a, String b, String context, int salt) {
        byte[] left = java.util.Base64.getUrlDecoder().decode(a), right = java.util.Base64.getUrlDecoder().decode(b);
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte) ((left[i] ^ right[31 - i] ^ (salt + i * 31)) & 255);
        return decode(payload, toHex(key), context);
    }

    public static String decodeSub(int shift, String context, String b, String payload, String a) {
        byte[] left = java.util.Base64.getUrlDecoder().decode(a), right = java.util.Base64.getUrlDecoder().decode(b);
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) {
            int diff = (left[i] - right[i]) & 255;
            int r = (shift + i) & 7;
            key[i] = (byte) (((diff << r) | (diff >>> (8 - r))) & 255);
        }
        return decode(payload, toHex(key), context);
    }

    public static String decodeChunked(String a, int seed, String payload, String context,
                                       long p0, long p1, long p2, long p3) {
        byte[] left = java.util.Base64.getUrlDecoder().decode(a), packed = new byte[32], key = new byte[32];
        unpack(p0, packed, 0); unpack(p1, packed, 8); unpack(p2, packed, 16); unpack(p3, packed, 24);
        for (int i = 0; i < 32; i++) key[i] = (byte) ((left[i] ^ packed[i] ^ (seed >>> ((i & 3) * 8))) & 255);
        return decode(payload, toHex(key), context);
    }

    private static void unpack(long value, byte[] dst, int off) {
        for (int i = 7; i >= 0; i--) { dst[off + i] = (byte) value; value >>>= 8; }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(String.format("%02x", b & 255));
        return out.toString();
    }

    public static String decode(String payloadHex, String keyHex, String aadHex) {
        try {
            boolean legacy = payloadHex.startsWith("2:");
            byte[] payload = hex(legacy ? payloadHex.substring(2) : payloadHex);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(hex(keyHex), "AES"), new GCMParameterSpec(128, Arrays.copyOf(payload, 12)));
            if (!legacy) cipher.updateAAD(hex(aadHex));
            byte[] plaintext = cipher.doFinal(Arrays.copyOfRange(payload, 12, payload.length));
            if (legacy) {
                int size = ByteBuffer.wrap(plaintext).getInt();
                if (size != hex(aadHex).length || !Arrays.equals(hex(aadHex), Arrays.copyOfRange(plaintext, 4, 4 + size))) {
                    throw new SecurityException("Context mismatch");
                }
                plaintext = Arrays.copyOfRange(plaintext, 4 + size, plaintext.length);
            }
            char[] chars = new char[plaintext.length / 2];
            for (int i = 0; i < chars.length; i++) chars[i] = (char) (((plaintext[2*i] & 255) << 8) | (plaintext[2*i+1] & 255));
            return new String(chars).intern();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    private static byte[] hex(String value) {
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) result[i] = (byte) Integer.parseInt(value.substring(i*2, i*2+2), 16);
        return result;
    }
}
