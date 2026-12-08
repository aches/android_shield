package com.appshield.runtime;

import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

class ShieldStringsTest {
    private static final byte[] KEY = Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "key");
    private static final byte[] AAD = "v1|task-001|:rules|record-7".getBytes(StandardCharsets.UTF_8);

    @Test void splitMaterialAuthenticatesAndPreservesString() throws Exception {
        byte[] mask = new byte[32], share = new byte[32];
        java.util.Arrays.fill(mask, (byte) 93);
        for (int i = 0; i < 32; i++) share[i] = (byte) (mask[i] ^ KEY[i]);
        String payload = encrypt(codeUnits("material-test"), KEY, AAD, 123456);
        assertEquals("material-test", ShieldStrings.decodeMaterial(payload, Hex.encode(mask), Hex.encode(share), Hex.encode(AAD)));
        share[0] ^= 1;
        assertThrows(SecurityException.class, () -> ShieldStrings.decodeMaterial(payload, Hex.encode(mask), Hex.encode(share), Hex.encode(AAD)));
        assertThrows(IllegalArgumentException.class, () -> ShieldStrings.decodeMaterial(payload, "00", Hex.encode(share), Hex.encode(AAD)));
        share[0] ^= 1;
        try {
            ShieldStrings.lifecycleEntered = true;
            ShieldStrings.integritySeal = 0L;
            assertThrows(SecurityException.class, () -> ShieldStrings.decodeMaterial(payload, Hex.encode(mask), Hex.encode(share), Hex.encode(AAD)));
            ShieldStrings.integritySeal = 0x123456789abcdefL;
            assertEquals("material-test", ShieldStrings.decodeMaterial(payload, Hex.encode(mask), Hex.encode(share), Hex.encode(AAD)));
        } finally {
            ShieldStrings.lifecycleEntered = false;
            ShieldStrings.integritySeal = 0L;
        }
    }

    @Test void polymorphicDecodersReconstructKeysAcrossAllVariants() throws Exception {
        String payload = encrypt(codeUnits("poly-中文-😀"), KEY, AAD, 4242);
        byte[] mask = new byte[32];
        for (int i = 0; i < 32; i++) mask[i] = (byte) (i * 19 + 7);
        String aadHex = Hex.encode(AAD);

        // Variant 0: decodeLongs
        long[] ks = new long[4], ms = new long[4];
        byte[] xorShare = new byte[32];
        for (int i = 0; i < 32; i++) xorShare[i] = (byte) (KEY[i] ^ mask[i]);
        for (int s = 0; s < 4; s++) {
            for (int b = 0; b < 8; b++) {
                ks[s] = (ks[s] << 8) | (xorShare[s * 8 + b] & 0xffL);
                ms[s] = (ms[s] << 8) | (mask[s * 8 + b] & 0xffL);
            }
        }
        assertEquals("poly-中文-😀", ShieldStrings.decodeLongs(ks[0], ks[1], ks[2], ks[3], ms[0], ms[1], ms[2], ms[3], payload, aadHex));
        assertThrows(SecurityException.class, () -> ShieldStrings.decodeLongs(ks[0] ^ 1L, ks[1], ks[2], ks[3], ms[0], ms[1], ms[2], ms[3], payload, aadHex));

        // Variant 1: decodeXor
        int salt = 0x13572468;
        byte[] revRight = new byte[32];
        for (int i = 0; i < 32; i++) revRight[31 - i] = (byte) ((KEY[i] ^ mask[i] ^ (salt + i * 31)) & 0xff);
        assertEquals("poly-中文-😀", ShieldStrings.decodeXor(payload, b64url(mask), b64url(revRight), aadHex, salt));
        assertThrows(SecurityException.class, () -> ShieldStrings.decodeXor(payload, b64url(mask), b64url(revRight), aadHex, salt ^ 1));

        // Variant 2: decodeSub
        int shift = 5;
        byte[] addLeft = new byte[32];
        for (int i = 0; i < 32; i++) {
            int r = (shift + i) & 7;
            int v = KEY[i] & 0xff;
            int rot = ((v >>> r) | (v << (8 - r))) & 0xff;
            addLeft[i] = (byte) ((rot + (mask[i] & 0xff)) & 0xff);
        }
        assertEquals("poly-中文-😀", ShieldStrings.decodeSub(shift, aadHex, b64url(mask), payload, b64url(addLeft)));
        assertThrows(SecurityException.class, () -> ShieldStrings.decodeSub(shift + 1, aadHex, b64url(mask), payload, b64url(addLeft)));

        // Variant 3: decodeChunked
        int seed = 0x2468ace0;
        byte[] chunked = new byte[32];
        for (int i = 0; i < 32; i++) chunked[i] = (byte) ((KEY[i] ^ mask[i] ^ (seed >>> ((i & 3) * 8))) & 0xff);
        long[] ps = new long[4];
        for (int s = 0; s < 4; s++) {
            for (int b = 0; b < 8; b++) ps[s] = (ps[s] << 8) | (chunked[s * 8 + b] & 0xffL);
        }
        assertEquals("poly-中文-😀", ShieldStrings.decodeChunked(b64url(mask), seed, payload, aadHex, ps[0], ps[1], ps[2], ps[3]));
        assertThrows(SecurityException.class, () -> ShieldStrings.decodeChunked(b64url(mask), seed ^ 2, payload, aadHex, ps[0], ps[1], ps[2], ps[3]));
    }

    private static String b64url(byte[] data) {
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    @Test
    void restoresEveryKindOfUtf16CodeUnitAndLiteralIdentity() throws Exception {
        String[] values = {"", "AppShield", "中文\0保护", "😀", "\ud800x\udfff", "\u0000\uffff", "a\udc00\ud800b"};
        for (int i = 0; i < values.length; i++) {
            String payload = encrypt(codeUnits(values[i]), KEY, AAD, i);
            String result = ShieldStrings.decode(payload, Hex.encode(KEY), Hex.encode(AAD));
            assertArrayEquals(values[i].toCharArray(), result.toCharArray());
            assertSame(values[i].intern(), result, "String == and switch must retain literal semantics");
        }
    }

    @Test
    void decodesIndependentNistAes256GcmEmptyVector() {
        // NIST GCM test vector: 256-bit zero key, 96-bit zero nonce, empty plaintext/AAD.
        String payload = "000000000000000000000000530f8afbc74536b9a963b4f1c4cb738b";
        assertSame("", ShieldStrings.decode(payload, repeat('0', 64), ""));
    }

    @Test
    void legacyFrameAuthenticatesContextAndRejectsTamperingEvenAfterCacheHit() throws Exception {
        for (String value : new String[]{"", "兼容\0\ud800\udfff", repeat('长', 18000)}) {
            byte[] frame = ByteBuffer.allocate(4 + AAD.length + value.length() * 2)
                    .putInt(AAD.length).put(AAD).put(codeUnits(value)).array();
            String payload = "2:" + encrypt(frame, KEY, new byte[0], 8800 + value.length());
            assertSame(value.intern(), ShieldStrings.decode(payload, Hex.encode(KEY), Hex.encode(AAD)));
            assertThrows(SecurityException.class, () -> ShieldStrings.decode(payload, Hex.encode(KEY), "00"));
            byte[] changedKey = KEY.clone(); changedKey[0] ^= 1;
            assertThrows(SecurityException.class, () -> ShieldStrings.decode(payload, Hex.encode(changedKey), Hex.encode(AAD)));
            char[] corrupt = payload.toCharArray();
            corrupt[corrupt.length - 1] = payload.endsWith("0") ? '1' : '0';
            assertThrows(SecurityException.class, () -> ShieldStrings.decode(new String(corrupt), Hex.encode(KEY), Hex.encode(AAD)));
        }
        for (byte[] frame : new byte[][]{new byte[0], new byte[3], ByteBuffer.allocate(4).putInt(-1).array(),
                ByteBuffer.allocate(4).putInt(Integer.MAX_VALUE).array()}) {
            String payload = "2:" + encrypt(frame, KEY, new byte[0], 9900 + frame.length);
            assertThrows(SecurityException.class, () -> ShieldStrings.decode(payload, Hex.encode(KEY), ""));
        }
        String odd = "2:" + encrypt(new byte[]{0, 0, 0, 0, 1}, KEY, new byte[0], 9910);
        assertThrows(IllegalStateException.class, () -> ShieldStrings.decode(odd, Hex.encode(KEY), ""));
        String sameBytes = encrypt(new byte[4], KEY, new byte[0], 9920);
        assertEquals("\0\0", ShieldStrings.decode(sameBytes, Hex.encode(KEY), ""));
        assertSame("", ShieldStrings.decode("2:" + sameBytes, Hex.encode(KEY), ""), "Protocol version must participate in the cache key");
    }

    @Test
    void authenticationBindsCiphertextKeyAndRecordContextEvenAfterACacheHit() throws Exception {
        String encrypted = encrypt(codeUnits("cached secret"), KEY, AAD, 11);
        assertEquals("cached secret", ShieldStrings.decode(encrypted, Hex.encode(KEY), Hex.encode(AAD)));
        char[] modified = encrypted.toCharArray();
        modified[modified.length - 1] = modified[modified.length - 1] == '0' ? '1' : '0';
        assertThrows(SecurityException.class, () -> ShieldStrings.decode(new String(modified), Hex.encode(KEY), Hex.encode(AAD)));
        byte[] changedKey = KEY.clone();
        changedKey[31] ^= 1;
        assertThrows(SecurityException.class, () -> ShieldStrings.decode(encrypted, Hex.encode(changedKey), Hex.encode(AAD)));
        assertThrows(SecurityException.class, () -> ShieldStrings.decode(encrypted, Hex.encode(KEY), "00"));
    }

    @Test
    void rejectsMalformedProtocolAndOddPlaintextWithoutCaching() throws Exception {
        String valid = encrypt(codeUnits("ok"), KEY, AAD, 12);
        assertThrows(IllegalArgumentException.class, () -> ShieldStrings.decode(null, Hex.encode(KEY), ""));
        assertThrows(IllegalArgumentException.class, () -> ShieldStrings.decode(valid, null, ""));
        assertThrows(IllegalArgumentException.class, () -> ShieldStrings.decode(valid, Hex.encode(KEY), null));
        assertThrows(IllegalArgumentException.class, () -> ShieldStrings.decode("0", Hex.encode(KEY), ""));
        assertThrows(IllegalArgumentException.class, () -> ShieldStrings.decode("zz", Hex.encode(KEY), ""));
        assertThrows(IllegalArgumentException.class, () -> ShieldStrings.decode("００", Hex.encode(KEY), ""));
        assertThrows(IllegalArgumentException.class, () -> ShieldStrings.decode("00", Hex.encode(KEY), ""));
        assertThrows(IllegalArgumentException.class, () -> ShieldStrings.decode(valid, "00", ""));
        String oddPlaintext = encrypt(new byte[]{1}, KEY, AAD, 13);
        assertThrows(IllegalStateException.class, () -> ShieldStrings.decode(oddPlaintext, Hex.encode(KEY), Hex.encode(AAD)));
    }

    @Test
    void supportsConcurrentStaticInitializerStyleCallsAndHexCase() throws Exception {
        String literal = "静态\0\ud800".intern();
        String encrypted = encrypt(codeUnits(literal), KEY, AAD, 14);
        ExecutorService workers = Executors.newFixedThreadPool(8);
        try {
            List<Callable<String>> calls = new ArrayList<>();
            for (int i = 0; i < 1000; i++) {
                final boolean uppercase = (i & 1) == 0;
                calls.add(() -> ShieldStrings.decode(uppercase ? encrypted.toUpperCase(java.util.Locale.ROOT) : encrypted,
                        Hex.encode(KEY), Hex.encode(AAD)));
            }
            for (Future<String> result : workers.invokeAll(calls)) {
                assertSame(literal, result.get());
            }
        } finally {
            workers.shutdownNow();
        }
    }

    @Test
    void boundsRetainedCacheAndStillDecodesAnOversizedString() throws Exception {
        for (int i = 0; i < 300; i++) {
            String expected = "cache-value-" + i + repeat('x', 1024);
            assertEquals(expected, ShieldStrings.decode(encrypt(codeUnits(expected), KEY, AAD, 100 + i),
                    Hex.encode(KEY), Hex.encode(AAD)));
        }
        Field lockField = ShieldStrings.class.getDeclaredField("CACHE_LOCK");
        Field entriesField = ShieldStrings.class.getDeclaredField("CACHE");
        Field bytesField = ShieldStrings.class.getDeclaredField("cacheBytes");
        lockField.setAccessible(true);
        entriesField.setAccessible(true);
        bytesField.setAccessible(true);
        synchronized (lockField.get(null)) {
            assertTrue(((Map<?, ?>) entriesField.get(null)).size() <= 256);
            assertTrue(bytesField.getInt(null) <= 128 * 1024);
        }
        for (int i = 0; i < 300; i++) {
            String small = "small-" + i;
            assertEquals(small, ShieldStrings.decode(encrypt(codeUnits(small), KEY, AAD, 2000 + i),
                    Hex.encode(KEY), Hex.encode(AAD)));
        }
        synchronized (lockField.get(null)) {
            assertEquals(256, ((Map<?, ?>) entriesField.get(null)).size(), "Entry cap also applies to small strings");
            assertTrue(bytesField.getInt(null) <= 128 * 1024);
        }
        String large = repeat('大', 70 * 1024);
        assertEquals(large, ShieldStrings.decode(encrypt(codeUnits(large), KEY, AAD, 999), Hex.encode(KEY), Hex.encode(AAD)));
    }

    private static String encrypt(byte[] plaintext, byte[] key, byte[] aad, int record) throws Exception {
        byte[] nonce = new byte[12];
        nonce[8] = (byte) (record >>> 24);
        nonce[9] = (byte) (record >>> 16);
        nonce[10] = (byte) (record >>> 8);
        nonce[11] = (byte) record;
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(aad);
        byte[] encrypted = cipher.doFinal(plaintext);
        byte[] payload = Arrays.copyOf(nonce, nonce.length + encrypted.length);
        System.arraycopy(encrypted, 0, payload, nonce.length, encrypted.length);
        return Hex.encode(payload);
    }

    private static byte[] codeUnits(String value) {
        byte[] bytes = new byte[value.length() * 2];
        for (int i = 0; i < value.length(); i++) {
            bytes[i * 2] = (byte) (value.charAt(i) >>> 8);
            bytes[i * 2 + 1] = (byte) value.charAt(i);
        }
        return bytes;
    }

    private static String repeat(char unit, int count) {
        char[] units = new char[count];
        Arrays.fill(units, unit);
        return new String(units);
    }
}
