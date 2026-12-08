package com.appshield.runtime;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ShieldChannelTest {
    private static final int WALLE_ID = 0x71777777;
    @TempDir Path directory;

    @Test
    void readsWalleSigningBlockChannelAndFallsBackCleanly() throws Exception {
        Path plainZip = directory.resolve("v1-only.apk");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(plainZip))) {
            out.putNextEntry(new ZipEntry("classes.dex"));
            out.write("dex".getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
        assertEquals("default", ShieldChannel.readFromFile(plainZip.toFile(), "default"));
        assertEquals("default", ShieldChannel.read(null, "default"));

        Path withChannel = directory.resolve("v2-xiaomi.apk");
        writeFakeV2Apk(plainZip, withChannel, "{\"channel\":\"xiaomi\"}".getBytes(StandardCharsets.UTF_8));
        assertEquals("xiaomi", ShieldChannel.readFromFile(withChannel.toFile(), "default"));

        Path invalidPayload = directory.resolve("v2-invalid.apk");
        writeFakeV2Apk(plainZip, invalidPayload, "not-json".getBytes(StandardCharsets.UTF_8));
        assertEquals("fallback", ShieldChannel.readFromFile(invalidPayload.toFile(), "fallback"));
    }

    private static void writeFakeV2Apk(Path baseZip, Path outApk, byte[] wallePayload) throws Exception {
        byte[] zip = Files.readAllBytes(baseZip);
        int eocd = zip.length - 22;
        ByteBuffer view = ByteBuffer.wrap(zip).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(0x06054b50, view.getInt(eocd));
        int cdSize = view.getInt(eocd + 12);
        int cdOffset = view.getInt(eocd + 16);

        byte[] dummyV2 = new byte[]{1, 2, 3, 4};
        long blockSize = (8L + 4L + dummyV2.length) + (8L + 4L + wallePayload.length) + 8L + 16L;
        int newCdOffset = (int) (cdOffset + 8L + blockSize);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(zip, 0, cdOffset);
        ByteBuffer hdr = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(blockSize);
        out.write(hdr.array());
        out.write(ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).putLong(4L + dummyV2.length).putInt(0x7109871a).array());
        out.write(dummyV2);
        out.write(ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).putLong(4L + wallePayload.length).putInt(WALLE_ID).array());
        out.write(wallePayload);
        out.write(hdr.array());
        out.write("APK Sig Block 42".getBytes(StandardCharsets.US_ASCII));
        out.write(zip, cdOffset, cdSize);
        byte[] patchedEocd = new byte[22];
        System.arraycopy(zip, eocd, patchedEocd, 0, 22);
        ByteBuffer.wrap(patchedEocd).order(ByteOrder.LITTLE_ENDIAN).putInt(16, newCdOffset);
        out.write(patchedEocd);
        Files.write(outApk, out.toByteArray());
    }
}
