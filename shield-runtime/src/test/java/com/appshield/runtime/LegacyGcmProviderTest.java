package com.appshield.runtime;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

/** Host capability fixture for the IV-only/no-AAD JCE boundary found in Android 4.4 AOSP BC. */
class LegacyGcmProviderTest {
    @Test
    void ivOnlyProviderWithoutAadSpiDecodesAuthenticatedFramesAndRejectsTampering() throws Exception {
        Cipher encoder = Cipher.getInstance("AES/GCM/NoPadding");
        IvOnlyCipher.modern = encoder.getProvider();
        Provider provider = new Provider("AppShieldLegacyGcmTest", 1.0, "API 19 capability fixture") {};
        provider.put("Cipher.AES/GCM/NoPadding", IvOnlyCipher.class.getName());
        byte[] key = new byte[32]; Arrays.fill(key, (byte) 19);
        byte[] nonce = new byte[12]; nonce[0] = 19;
        byte[] aad = "2\0legacy-provider\0:app\0record".getBytes(StandardCharsets.UTF_8);
        String expected = "兼容\0\ud800";
        ByteBuffer units = ByteBuffer.allocate(expected.length() * 2);
        for (char unit : expected.toCharArray()) units.putChar(unit);
        byte[] frame = ByteBuffer.allocate(4 + aad.length + units.capacity()).putInt(aad.length).put(aad).put(units.array()).array();
        encoder.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        byte[] ciphertext = encoder.doFinal(frame);
        String payload = "2:" + Hex.encode(nonce) + Hex.encode(ciphertext);
        Cipher legacy = Cipher.getInstance("AES/GCM/NoPadding", provider);
        assertThrows(InvalidAlgorithmParameterException.class,
                () -> legacy.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce)));
        legacy.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(nonce));
        assertThrows(UnsupportedOperationException.class, () -> legacy.updateAAD(aad));
        assertArrayEquals(frame, legacy.doFinal(ciphertext));
        assertEquals(1, Security.insertProviderAt(provider, 1));
        try {
            assertSame(expected.intern(), ShieldStrings.decode(payload, Hex.encode(key), Hex.encode(aad)));
            assertThrows(SecurityException.class, () -> ShieldStrings.decode(payload, Hex.encode(key), "00"));
            byte[] changed = ciphertext.clone(); changed[0] ^= 1;
            assertThrows(SecurityException.class,
                    () -> ShieldStrings.decode("2:" + Hex.encode(nonce) + Hex.encode(changed), Hex.encode(key), Hex.encode(aad)));
        } finally {
            Security.removeProvider(provider.getName());
        }
    }

    /** Deliberately inherits CipherSpi's unsupported AAD implementation. AES/GCM math uses the host provider. */
    public static final class IvOnlyCipher extends CipherSpi {
        static Provider modern;
        private final Cipher delegate;
        public IvOnlyCipher() throws GeneralSecurityException {
            delegate = Cipher.getInstance("AES/GCM/NoPadding", modern);
        }
        @Override protected void engineSetMode(String mode) throws NoSuchAlgorithmException {
            if (!"GCM".equals(mode)) throw new NoSuchAlgorithmException(mode);
        }
        @Override protected void engineSetPadding(String padding) throws NoSuchPaddingException {
            if (!"NoPadding".equals(padding)) throw new NoSuchPaddingException(padding);
        }
        @Override protected int engineGetBlockSize() { return delegate.getBlockSize(); }
        @Override protected int engineGetOutputSize(int size) { return delegate.getOutputSize(size); }
        @Override protected byte[] engineGetIV() { return delegate.getIV(); }
        @Override protected AlgorithmParameters engineGetParameters() { return delegate.getParameters(); }
        @Override protected void engineInit(int mode, Key key, SecureRandom random) throws InvalidKeyException {
            throw new InvalidKeyException("Explicit IV required");
        }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameters params, SecureRandom random)
                throws InvalidAlgorithmParameterException {
            throw new InvalidAlgorithmParameterException("Only IvParameterSpec supported");
        }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameterSpec params, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            if (!(params instanceof IvParameterSpec)) throw new InvalidAlgorithmParameterException("unknown parameter type");
            delegate.init(mode, key, new GCMParameterSpec(128, ((IvParameterSpec) params).getIV()), random);
        }
        @Override protected byte[] engineUpdate(byte[] bytes, int offset, int size) { return delegate.update(bytes, offset, size); }
        @Override protected int engineUpdate(byte[] bytes, int offset, int size, byte[] output, int outputOffset) throws ShortBufferException {
            return delegate.update(bytes, offset, size, output, outputOffset);
        }
        @Override protected byte[] engineDoFinal(byte[] bytes, int offset, int size) throws IllegalBlockSizeException, BadPaddingException {
            return delegate.doFinal(bytes, offset, size);
        }
        @Override protected int engineDoFinal(byte[] bytes, int offset, int size, byte[] output, int outputOffset)
                throws IllegalBlockSizeException, BadPaddingException, ShortBufferException {
            return delegate.doFinal(bytes, offset, size, output, outputOffset);
        }
    }
}
