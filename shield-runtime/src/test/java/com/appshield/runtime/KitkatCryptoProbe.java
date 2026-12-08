package com.appshield.runtime;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Standalone probe compiled with unmodified AOSP KitKat BC by tools/verify_api19_crypto.py. */
public final class KitkatCryptoProbe {
    public static void main(String[] args) throws Exception {
        Provider old = (Provider) Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider")
                .getDeclaredConstructor().newInstance();
        // KitKat digest services require Android's JNI. Keep the unmodified Java AES/GCM services,
        // and use the host SHA-256 provider for the decoder's cache identity.
        for (Object name : old.keySet().toArray()) {
            if (name.toString().startsWith("MessageDigest.") || name.toString().startsWith("Alg.Alias.MessageDigest.")) old.remove(name);
        }
        Cipher encoder = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] key = new byte[32]; Arrays.fill(key, (byte) 20);
        byte[] nonce = new byte[12]; nonce[0] = 20;
        byte[] aad = "2\0aosp-kitkat\0:app\0record".getBytes(StandardCharsets.UTF_8);
        String expected = "API19/20中文\0\ud800\udfff";
        ByteBuffer units = ByteBuffer.allocate(expected.length() * 2);
        for (char unit : expected.toCharArray()) units.putChar(unit);
        byte[] frame = ByteBuffer.allocate(4 + aad.length + units.capacity()).putInt(aad.length).put(aad).put(units.array()).array();
        encoder.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        byte[] encrypted = encoder.doFinal(frame);
        Cipher kitkat = Cipher.getInstance("AES/GCM/NoPadding", old);
        try {
            kitkat.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            throw new AssertionError("KitKat unexpectedly accepts GCMParameterSpec");
        } catch (InvalidAlgorithmParameterException confirmed) { /* Platform boundary reproduced. */ }
        kitkat.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(nonce));
        try {
            kitkat.updateAAD(aad);
            throw new AssertionError("KitKat unexpectedly implements the JCE AAD SPI");
        } catch (UnsupportedOperationException confirmed) { /* Platform boundary reproduced. */ }
        assert Arrays.equals(frame, kitkat.doFinal(encrypted));
        assert Security.getProvider(old.getName()) == null;
        assert Security.insertProviderAt(old, 1) == 1;
        try {
            String payload = "2:" + Hex.encode(nonce) + Hex.encode(encrypted);
            assert expected.intern() == ShieldStrings.decode(payload, Hex.encode(key), Hex.encode(aad));
            for (int offset : new int[]{0, 12, 12 + encrypted.length - 1}) {
                byte[] changed = new byte[nonce.length + encrypted.length];
                System.arraycopy(nonce, 0, changed, 0, nonce.length);
                System.arraycopy(encrypted, 0, changed, nonce.length, encrypted.length);
                changed[offset] ^= 1;
                try {
                    ShieldStrings.decode("2:" + Hex.encode(changed), Hex.encode(key), Hex.encode(aad));
                    throw new AssertionError("Tampering accepted at " + offset);
                } catch (SecurityException confirmed) { /* IV/ciphertext/tag authentication. */ }
            }
            try {
                ShieldStrings.decode(payload, Hex.encode(key), "00");
                throw new AssertionError("Wrong context accepted after cache hit");
            } catch (SecurityException confirmed) { /* Context binding. */ }
            byte[] changedKey = key.clone(); changedKey[0] ^= 1;
            try {
                ShieldStrings.decode(payload, Hex.encode(changedKey), Hex.encode(aad));
                throw new AssertionError("Wrong key accepted after cache hit");
            } catch (SecurityException confirmed) { /* Key binding. */ }
            System.out.println("{\"passed\":true,\"scope\":\"AOSP_KITKAT_CRYPTO_PROVIDER_ON_HOST\",\"deviceValidation\":false,\"nativeDigestServicesExcluded\":true,\"gcmSpecUnsupported\":true,\"aadSpiUnsupported\":true,\"decodeAndTamperChecks\":true}");
        } finally { Security.removeProvider(old.getName()); }
    }
}
