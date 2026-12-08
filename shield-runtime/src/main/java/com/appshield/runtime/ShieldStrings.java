package com.appshield.runtime;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.InvalidAlgorithmParameterException;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Authenticated string decoder used by generated classes, including static initializers. */
public final class ShieldStrings {
    private static final int MAX_CACHE_ENTRIES = 256;
    private static final int MAX_CACHE_BYTES = 128 * 1024;
    private static final Object CACHE_LOCK = new Object();
    private static final LinkedHashMap<String, String> CACHE = new LinkedHashMap<>(32, 0.75f, true);
    private static final ThreadLocal<MessageDigest> SHA256_LOCAL = new ThreadLocal<>();
    private static final ThreadLocal<Cipher> GCM_LOCAL = new ThreadLocal<>();
    private static int cacheBytes;
    static volatile boolean lifecycleEntered;
    static volatile long integritySeal;

    private ShieldStrings() {}

    /** Reconstruct per-record material; this raises static extraction cost, not a secret store. */
    public static String decodeMaterial(String payload, String maskHex, String shareHex, String context) {
        byte[] mask = Hex.decode(maskHex, "m");
        byte[] share = Hex.decode(shareHex, "s");
        try {
            if (mask.length != 32 || share.length != 32) throw new IllegalArgumentException("S1");
            for (int i = 0; i < mask.length; i++) mask[i] ^= share[i];
            return decodeBytes(payload, mask, context);
        } finally {
            Arrays.fill(mask, (byte) 0);
            Arrays.fill(share, (byte) 0);
        }
    }

    public static String decodeLongs(long k0, long k1, long k2, long k3, long m0, long m1, long m2, long m3,
                                     String payload, String context) {
        byte[] key = new byte[32];
        unpackLong(k0 ^ m0, key, 0);
        unpackLong(k1 ^ m1, key, 8);
        unpackLong(k2 ^ m2, key, 16);
        unpackLong(k3 ^ m3, key, 24);
        return decodeBytes(payload, key, context);
    }

    public static String decodeXor(String payload, String a, String b, String context, int salt) {
        byte[] left = decode64(a);
        byte[] right = decode64(b);
        try {
            if (left.length != 32 || right.length != 32) throw new IllegalArgumentException("S1");
            for (int i = 0; i < 32; i++) {
                left[i] = (byte) ((left[i] ^ right[31 - i] ^ (salt + i * 31)) & 0xff);
            }
            return decodeBytes(payload, left, context);
        } finally {
            Arrays.fill(left, (byte) 0);
            Arrays.fill(right, (byte) 0);
        }
    }

    public static String decodeSub(int shift, String context, String b, String payload, String a) {
        byte[] left = decode64(a);
        byte[] right = decode64(b);
        try {
            if (left.length != 32 || right.length != 32) throw new IllegalArgumentException("S1");
            for (int i = 0; i < 32; i++) {
                int diff = (left[i] - right[i]) & 0xff;
                int r = (shift + i) & 7;
                left[i] = (byte) (((diff << r) | (diff >>> (8 - r))) & 0xff);
            }
            return decodeBytes(payload, left, context);
        } finally {
            Arrays.fill(left, (byte) 0);
            Arrays.fill(right, (byte) 0);
        }
    }

    public static String decodeChunked(String a, int seed, String payload, String context,
                                       long p0, long p1, long p2, long p3) {
        byte[] left = decode64(a);
        byte[] packed = new byte[32];
        try {
            if (left.length != 32) throw new IllegalArgumentException("S1");
            unpackLong(p0, packed, 0);
            unpackLong(p1, packed, 8);
            unpackLong(p2, packed, 16);
            unpackLong(p3, packed, 24);
            for (int i = 0; i < 32; i++) {
                left[i] = (byte) ((left[i] ^ packed[i] ^ (seed >>> ((i & 3) * 8))) & 0xff);
            }
            return decodeBytes(payload, left, context);
        } finally {
            Arrays.fill(left, (byte) 0);
            Arrays.fill(packed, (byte) 0);
        }
    }

    private static void unpackLong(long value, byte[] target, int offset) {
        for (int i = 7; i >= 0; i--) {
            target[offset + i] = (byte) value;
            value >>>= 8;
        }
    }

    private static byte[] decode64(String value) {
        if (value == null) throw new IllegalArgumentException("S1");
        int len = value.length();
        byte[] out = new byte[(len * 3) / 4];
        int acc = 0, bits = 0, pos = 0;
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            int v;
            if (c >= 'A' && c <= 'Z') v = c - 'A';
            else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
            else if (c >= '0' && c <= '9') v = c - '0' + 52;
            else if (c == '-') v = 62;
            else if (c == '_') v = 63;
            else throw new IllegalArgumentException("S1");
            acc = (acc << 6) | v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out[pos++] = (byte) (acc >>> bits);
            }
        }
        return out;
    }

    /**
     * Payload is a 12-byte nonce followed by AES-256-GCM ciphertext and a 128-bit tag.
     * Plaintext stores the original UTF-16BE code units, including unpaired surrogates.
     */
    public static String decode(String payloadHex, String keyHex, String aadHex) {
        return decodeBytes(payloadHex, Hex.decode(keyHex, "k"), aadHex);
    }

    private static String decodeBytes(String payloadHex, byte[] key, String aadHex) {
        byte[] plaintext = null;
        try {
            if (lifecycleEntered && integritySeal == 0L) {
                throw new SecurityException("Verification failed (5)");
            }
            if (key.length != 32) {
                throw new IllegalArgumentException("S2");
            }
            boolean legacy = payloadHex != null && payloadHex.startsWith("2:");
            byte[] payload = Hex.decode(legacy ? payloadHex.substring(2) : payloadHex, "p");
            byte[] aad = Hex.decode(aadHex, "a");
            if (payload.length < 28) {
                throw new IllegalArgumentException("S3");
            }
            MessageDigest digest = SHA256_LOCAL.get();
            if (digest == null) {
                digest = MessageDigest.getInstance("SHA-256");
                SHA256_LOCAL.set(digest);
            } else {
                digest.reset();
            }
            digest.update((byte) (legacy ? 2 : 1));
            digest.update(key);
            // The fixed-size key and explicit AAD length make cache boundaries unambiguous.
            digest.update((byte) (aad.length >>> 24));
            digest.update((byte) (aad.length >>> 16));
            digest.update((byte) (aad.length >>> 8));
            digest.update((byte) aad.length);
            digest.update(aad);
            digest.update(payload);
            String cacheKey = Hex.encode(digest.digest());
            synchronized (CACHE_LOCK) {
                String cached = CACHE.get(cacheKey);
                if (cached != null) {
                    return cached;
                }
            }

            if (legacy) {
                plaintext = decryptLegacy(payload, key, aad);
            } else {
                Cipher cipher = GCM_LOCAL.get();
                if (cipher == null) {
                    cipher = Cipher.getInstance("AES/GCM/NoPadding");
                    GCM_LOCAL.set(cipher);
                }
                try {
                    cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, payload, 0, 12));
                    cipher.updateAAD(aad);
                    plaintext = cipher.doFinal(payload, 12, payload.length - 12);
                } catch (GeneralSecurityException | RuntimeException failure) {
                    GCM_LOCAL.remove();
                    throw failure;
                }
            }
            if ((plaintext.length & 1) != 0) {
                throw new IllegalStateException("S4");
            }
            // Charset decoders replace lone surrogates. Construct code units directly instead.
            char[] units = new char[plaintext.length / 2];
            for (int i = 0; i < units.length; i++) {
                units[i] = (char) (((plaintext[i * 2] & 255) << 8) | (plaintext[i * 2 + 1] & 255));
            }
            String decoded = new String(units).intern();
            Arrays.fill(units, '\0');
            // Budget includes the SHA-256 cache key's UTF-16 bytes and the retained plaintext.
            long cost = (long) decoded.length() * 2 + cacheKey.length() * 2;
            if (cost <= MAX_CACHE_BYTES) {
                synchronized (CACHE_LOCK) {
                    if (CACHE.get(cacheKey) == null) {
                        Iterator<Map.Entry<String, String>> oldest = CACHE.entrySet().iterator();
                        while (CACHE.size() >= MAX_CACHE_ENTRIES || cacheBytes + cost > MAX_CACHE_BYTES) {
                            Map.Entry<String, String> entry = oldest.next();
                            cacheBytes -= entry.getKey().length() * 2 + entry.getValue().length() * 2;
                            oldest.remove();
                        }
                        CACHE.put(cacheKey, decoded);
                        cacheBytes += (int) cost;
                    }
                }
            }
            return decoded;
        } catch (BadPaddingException failure) {
            throw new SecurityException("S5", failure);
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("S6", failure);
        } finally {
            Arrays.fill(key, (byte) 0);
            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    /** API 19/20 BC supports GCM with IvParameterSpec, but lacks the JCE AAD SPI. */
    private static byte[] decryptLegacy(byte[] payload, byte[] key, byte[] aad) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        try {
            // The legacy provider's ParametersWithIV path fixes the authentication tag at 128 bits.
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(payload, 0, 12));
        } catch (InvalidAlgorithmParameterException unsupportedIv) {
            // SunJCE and some modern providers require the explicit GCM spec instead.
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, payload, 0, 12));
        }
        // Authenticate the entire frame before interpreting its context or exposing any string.
        byte[] frame = cipher.doFinal(payload, 12, payload.length - 12);
        try {
            if (frame.length < 4) throw new SecurityException("S7");
            long length = ((frame[0] & 255L) << 24) | ((frame[1] & 255L) << 16)
                    | ((frame[2] & 255L) << 8) | (frame[3] & 255L);
            if (length != aad.length || length > frame.length - 4
                    || !MessageDigest.isEqual(aad, Arrays.copyOfRange(frame, 4, 4 + aad.length))) {
                throw new SecurityException("S8");
            }
            return Arrays.copyOfRange(frame, 4 + aad.length, frame.length);
        } finally {
            Arrays.fill(frame, (byte) 0);
        }
    }
}
