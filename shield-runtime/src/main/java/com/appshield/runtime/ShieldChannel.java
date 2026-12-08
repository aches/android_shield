package com.appshield.runtime;

import android.content.Context;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;

/** Lightweight, read-only Walle-compatible channel reader for v2/v3 APK Signing Blocks (API 19+). */
public final class ShieldChannel {
    private static final int WALLE_CHANNEL_BLOCK_ID = 0x71777777;
    private static final int MAX_SIGNING_BLOCK_BYTES = 2 * 1024 * 1024;
    private static final byte[] APK_SIG_BLOCK_MAGIC = "APK Sig Block 42".getBytes(StandardCharsets.US_ASCII);

    private ShieldChannel() {}

    /** Returns the channel from the installed APK Signing Block, or {@code fallback} when absent or unreadable. */
    public static String read(Context context, String fallback) {
        if (context == null) return fallback;
        try {
            String sourceDir = context.getApplicationInfo().sourceDir;
            if (sourceDir == null || sourceDir.isEmpty()) return fallback;
            return readFromFile(new File(sourceDir), fallback);
        } catch (RuntimeException ignored) {
            return fallback;
        }
    }

    static String readFromFile(File apk, String fallback) {
        if (apk == null || !apk.isFile()) return fallback;
        try (RandomAccessFile raf = new RandomAccessFile(apk, "r")) {
            long fileSize = raf.length();
            if (fileSize < 22) return fallback;
            int maxSearch = (int) Math.min(fileSize, 65535L + 22L);
            byte[] tail = new byte[maxSearch];
            long tailStart = fileSize - maxSearch;
            raf.seek(tailStart);
            raf.readFully(tail);
            ByteBuffer tailBuf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN);
            long cdOffset = -1;
            for (int i = maxSearch - 22; i >= 0; i--) {
                if (tailBuf.getInt(i) == 0x06054b50) {
                    int commentLen = tailBuf.getShort(i + 20) & 0xffff;
                    if (i + 22 + commentLen == maxSearch) {
                        long cdSize = tailBuf.getInt(i + 12) & 0xFFFFFFFFL;
                        long candidate = tailBuf.getInt(i + 16) & 0xFFFFFFFFL;
                        if (candidate + cdSize == tailStart + i) {
                            cdOffset = candidate;
                            break;
                        }
                    }
                }
            }
            if (cdOffset < 32) return fallback;
            byte[] footer = new byte[24];
            raf.seek(cdOffset - 24);
            raf.readFully(footer);
            if (!Arrays.equals(Arrays.copyOfRange(footer, 8, 24), APK_SIG_BLOCK_MAGIC)) return fallback;
            long blockSize = ByteBuffer.wrap(footer, 0, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
            if (blockSize < 24 || blockSize > cdOffset - 8 || blockSize > MAX_SIGNING_BLOCK_BYTES) return fallback;
            long sigBlockOffset = cdOffset - blockSize - 8;
            byte[] header = new byte[8];
            raf.seek(sigBlockOffset);
            raf.readFully(header);
            if (ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN).getLong() != blockSize) return fallback;
            byte[] pairs = new byte[(int) (blockSize - 24)];
            raf.readFully(pairs);
            ByteBuffer buf = ByteBuffer.wrap(pairs).order(ByteOrder.LITTLE_ENDIAN);
            while (buf.remaining() >= 12) {
                long pairLen = buf.getLong();
                if (pairLen < 4 || pairLen > buf.remaining()) return fallback;
                int id = buf.getInt();
                int valueLen = (int) (pairLen - 4);
                if (id == WALLE_CHANNEL_BLOCK_ID) {
                    byte[] raw = new byte[valueLen];
                    buf.get(raw);
                    Map<String, Object> parsed = StrictJson.parseObject(new String(raw, StandardCharsets.UTF_8));
                    Object channel = parsed.get("channel");
                    if (channel instanceof String && !((String) channel).isEmpty()) {
                        return (String) channel;
                    }
                    return fallback;
                }
                buf.position(buf.position() + valueLen);
            }
            return fallback;
        } catch (IOException | IllegalArgumentException ignored) {
            return fallback;
        }
    }
}
