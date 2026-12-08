package com.appshield.runtime;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Pure-Java verifier; Android gathers installed identity and current signers before entering it. */
final class ApkIntegrityVerifier {
    static final String MANIFEST_PATH = "assets/appshield/integrity-v1.json";
    private static final int BUFFER_BYTES = 64 * 1024;
    private static final int MAX_MANIFEST_BYTES = 1024 * 1024;
    private static final int MAX_WORKERS = 4;
    private static final int STAGE_B_MAX_WORKERS = 2;

    private ApkIntegrityVerifier() {}

    static final class ManifestEntry {
        final String path;
        final long size;
        final byte[] expectedSha256;

        ManifestEntry(String path, long size, byte[] expectedSha256) {
            this.path = path;
            this.size = size;
            this.expectedSha256 = expectedSha256;
        }
    }

    static final class StagedResult {
        final IntegrityReport stageAReport;
        final File apk;
        final long originalSize;
        final long originalModified;
        final List<ManifestEntry> deferredEntries;
        final String identity;
        final File markerFile;
        final String markerToken;

        StagedResult(IntegrityReport stageAReport, File apk, long originalSize, long originalModified,
                     List<ManifestEntry> deferredEntries, String identity, File markerFile, String markerToken) {
            this.stageAReport = stageAReport;
            this.apk = apk;
            this.originalSize = originalSize;
            this.originalModified = originalModified;
            this.deferredEntries = deferredEntries;
            this.identity = identity;
            this.markerFile = markerFile;
            this.markerToken = markerToken;
        }
    }

    static boolean isCriticalPath(String path, boolean fastPath) {
        if (fastPath) return path.equals("AndroidManifest.xml");
        return path.equals("AndroidManifest.xml") || path.matches("classes[0-9]*\\.dex");
    }

    static IntegrityReport inspect(File apk, IntegrityPolicy policy, int api, String installedApplicationId,
                                   long installedVersionCode, Set<String> currentSigners,
                                   long startedNanos, long timeoutMs) {
        return inspectInternal(apk, policy, api, installedApplicationId, installedVersionCode, currentSigners,
                startedNanos, timeoutMs, false, false, null, null, null).stageAReport;
    }

    static StagedResult inspectStaged(File apk, IntegrityPolicy policy, int api, String installedApplicationId,
                                      long installedVersionCode, Set<String> currentSigners,
                                      long startedNanos, long timeoutMs, String identity) {
        return inspectInternal(apk, policy, api, installedApplicationId, installedVersionCode, currentSigners,
                startedNanos, timeoutMs, true, false, identity, null, null);
    }

    static StagedResult inspectStaged(File apk, IntegrityPolicy policy, int api, String installedApplicationId,
                                      long installedVersionCode, Set<String> currentSigners,
                                      long startedNanos, long timeoutMs, boolean fastPath,
                                      String identity, File markerFile, String markerToken) {
        return inspectInternal(apk, policy, api, installedApplicationId, installedVersionCode, currentSigners,
                startedNanos, timeoutMs, true, fastPath, identity, markerFile, markerToken);
    }

    private static StagedResult inspectInternal(File apk, IntegrityPolicy policy, int api, String installedApplicationId,
                                                long installedVersionCode, Set<String> currentSigners,
                                                long startedNanos, long timeoutMs, boolean staged, boolean fastPath,
                                                String identity, File markerFile, String markerToken) {
        Deadline deadline = new Deadline(startedNanos, timeoutMs);
        Set<String> reasons = new LinkedHashSet<>();
        List<String> failedEntries = new ArrayList<>();
        int checked = 0;
        try {
            deadline.check();
            if (api < 19 || currentSigners == null || currentSigners.isEmpty()) {
                return terminal(report(IntegrityReport.Status.FAILED, "CERTIFICATE_UNAVAILABLE", startedNanos, 0));
            }
            if (!policy.applicationId.equals(installedApplicationId) || policy.versionCode != installedVersionCode) {
                return terminal(report(IntegrityReport.Status.SUSPICIOUS, "APPLICATION_IDENTITY_MISMATCH", startedNanos, 0));
            }
            Set<String> expectedSigners = null;
            for (IntegrityPolicy.SignerSet set : policy.signerSets) {
                if (api >= set.minApi && api <= set.maxApi) {
                    expectedSigners = set.sha256;
                    break;
                }
            }
            // Contains/overlap checks would accept a malicious additional co-signer.
            if (expectedSigners == null || !expectedSigners.equals(currentSigners)) {
                return terminal(report(IntegrityReport.Status.SUSPICIOUS, "CERTIFICATE_MISMATCH", startedNanos, 0));
            }
            long originalSize = apk.length();
            long originalModified = apk.lastModified();
            List<ManifestEntry> immediate = new ArrayList<>();
            List<ManifestEntry> deferred = new ArrayList<>();
            try (ZipFile zip = new ZipFile(apk)) {
                Set<String> uniquePaths = new HashSet<>();
                Enumeration<? extends ZipEntry> archiveEntries = zip.entries();
                while (archiveEntries.hasMoreElements()) {
                    deadline.check();
                    ZipEntry entry = archiveEntries.nextElement();
                    if (!uniquePaths.add(entry.getName())) {
                        return terminal(report(IntegrityReport.Status.SUSPICIOUS, "APK_DUPLICATE_ENTRY", startedNanos, 0));
                    }
                }
                ZipEntry manifestEntry = zip.getEntry(MANIFEST_PATH);
                if (manifestEntry == null || manifestEntry.isDirectory()) {
                    return terminal(report(IntegrityReport.Status.SUSPICIOUS, "INTEGRITY_MANIFEST_MISSING", startedNanos, 0));
                }
                if (manifestEntry.getSize() < 0 || manifestEntry.getSize() > MAX_MANIFEST_BYTES) {
                    return terminal(report(IntegrityReport.Status.FAILED, "CONFIG_INVALID", startedNanos, 0));
                }
                ByteArrayOutputStream manifestBytes = new ByteArrayOutputStream();
                byte[] buffer = new byte[BUFFER_BYTES];
                try (InputStream stream = zip.getInputStream(manifestEntry)) {
                    int count;
                    while ((count = stream.read(buffer)) != -1) {
                        deadline.check();
                        if (manifestBytes.size() + count > MAX_MANIFEST_BYTES) {
                            return terminal(report(IntegrityReport.Status.FAILED, "CONFIG_INVALID", startedNanos, 0));
                        }
                        manifestBytes.write(buffer, 0, count);
                    }
                }
                String manifestJson = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(manifestBytes.toByteArray())).toString();
                Map<String, Object> manifest = StrictJson.parseObject(manifestJson);
                StrictJson.fields(manifest, "schemaVersion", "taskId", "applicationId", "versionCode", "configSha256", "entries");
                if (StrictJson.integer(manifest, "schemaVersion") != 1) {
                    throw new IllegalArgumentException("Unsupported manifest schemaVersion");
                }
                if (!policy.taskId.equals(StrictJson.string(manifest, "taskId"))
                        || !policy.applicationId.equals(StrictJson.string(manifest, "applicationId"))
                        || policy.versionCode != StrictJson.integer(manifest, "versionCode")
                        || !policy.configSha256.equals(StrictJson.string(manifest, "configSha256"))) {
                    return terminal(report(IntegrityReport.Status.SUSPICIOUS, "MANIFEST_IDENTITY_MISMATCH", startedNanos, 0));
                }
                List<Object> entries = StrictJson.array(manifest.get("entries"));
                if (entries.isEmpty() || entries.size() > 16384) {
                    throw new IllegalArgumentException("Integrity manifest must contain 1 to 16384 entries");
                }
                String previousPath = null;
                for (Object value : entries) {
                    deadline.check();
                    Map<String, Object> expected = StrictJson.object(value);
                    StrictJson.fields(expected, "path", "size", "sha256");
                    String path = StrictJson.string(expected, "path");
                    long size = StrictJson.integer(expected, "size");
                    String expectedHash = StrictJson.string(expected, "sha256");
                    IntegrityPolicy.validateDigest(expectedHash);
                    if (size < 0 || path.equals(MANIFEST_PATH) || path.indexOf('\\') >= 0
                            || path.indexOf('\0') >= 0 || path.endsWith("/")
                            || !(path.equals("AndroidManifest.xml") || path.startsWith("lib/") || path.startsWith("assets/") || path.matches("classes[0-9]*\\.dex"))
                            || (previousPath != null && previousPath.compareTo(path) >= 0)) {
                        throw new IllegalArgumentException("Invalid or unsorted integrity entry path");
                    }
                    for (String segment : path.split("/", -1)) {
                        if (segment.isEmpty() || segment.equals(".") || segment.equals("..")) {
                            throw new IllegalArgumentException("Noncanonical integrity entry path");
                        }
                    }
                    previousPath = path;
                    ZipEntry entry = zip.getEntry(path);
                    if (entry == null || entry.isDirectory()) {
                        reasons.add("ENTRY_MISSING");
                        failedEntries.add(path);
                        continue;
                    }
                    if (entry.getSize() != size) {
                        reasons.add("ENTRY_SIZE_MISMATCH");
                        failedEntries.add(path);
                        continue;
                    }
                    ManifestEntry parsed = new ManifestEntry(path, size, Hex.decode(expectedHash, "sha256"));
                    if (staged && !isCriticalPath(path, fastPath)) {
                        deferred.add(parsed);
                    } else {
                        immediate.add(parsed);
                    }
                }
                checked = hashEntries(apk, zip, immediate, deadline, reasons, failedEntries, MAX_WORKERS, false);
            }
            deadline.check();
            if (apk.length() != originalSize || apk.lastModified() != originalModified) {
                reasons.add("APK_CHANGED_DURING_CHECK");
            }
            if (reasons.isEmpty()) {
                reasons.add("CHECKS_PASSED");
            }
            boolean clean = failedEntries.isEmpty() && reasons.contains("CHECKS_PASSED");
            IntegrityReport result = new IntegrityReport(clean ? IntegrityReport.Status.CLEAN : IntegrityReport.Status.SUSPICIOUS,
                    new ArrayList<>(reasons), elapsedMs(startedNanos), checked, failedEntries);
            return new StagedResult(result, apk, originalSize, originalModified,
                    clean ? deferred : Collections.<ManifestEntry>emptyList(), identity, markerFile, markerToken);
        } catch (CheckTimeout timeout) {
            return terminal(new IntegrityReport(IntegrityReport.Status.TIMEOUT, Collections.singletonList(timeout.reason),
                    elapsedMs(startedNanos), checked, failedEntries));
        } catch (CharacterCodingException | IllegalArgumentException invalid) {
            return terminal(new IntegrityReport(IntegrityReport.Status.FAILED, Collections.singletonList("CONFIG_INVALID"),
                    elapsedMs(startedNanos), checked, failedEntries));
        } catch (IOException | SecurityException unreadable) {
            return terminal(new IntegrityReport(IntegrityReport.Status.FAILED, Collections.singletonList("APK_READ_FAILED"),
                    elapsedMs(startedNanos), checked, failedEntries));
        } catch (GeneralSecurityException unavailable) {
            return terminal(new IntegrityReport(IntegrityReport.Status.FAILED, Collections.singletonList("CRYPTO_FAILED"),
                    elapsedMs(startedNanos), checked, failedEntries));
        }
    }

    /** Stage B: verifies deferred SO/assets entries in parallel and re-checks APK file stability. */
    static IntegrityReport verifyDeferred(StagedResult staged, long startedNanos, long timeoutMs) {
        if (staged == null || staged.apk == null) {
            return report(IntegrityReport.Status.FAILED, "CONFIG_INVALID", startedNanos, 0);
        }
        if (staged.deferredEntries.isEmpty()) {
            return staged.stageAReport;
        }
        Deadline deadline = new Deadline(startedNanos, timeoutMs);
        Set<String> reasons = new LinkedHashSet<>();
        List<String> failedEntries = new ArrayList<>();
        int checked = 0;
        try {
            deadline.check();
            try (ZipFile zip = new ZipFile(staged.apk)) {
                checked = hashEntries(staged.apk, zip, staged.deferredEntries, deadline, reasons, failedEntries, STAGE_B_MAX_WORKERS, true);
            }
            deadline.check();
            if (staged.apk.length() != staged.originalSize || staged.apk.lastModified() != staged.originalModified) {
                reasons.add("APK_CHANGED_DURING_CHECK");
            }
            if (reasons.isEmpty()) {
                reasons.add("CHECKS_PASSED");
            }
            boolean clean = failedEntries.isEmpty() && reasons.contains("CHECKS_PASSED");
            return new IntegrityReport(clean ? IntegrityReport.Status.CLEAN : IntegrityReport.Status.SUSPICIOUS,
                    new ArrayList<>(reasons), elapsedMs(startedNanos),
                    staged.stageAReport.checkedEntries + checked, failedEntries);
        } catch (CheckTimeout timeout) {
            return new IntegrityReport(IntegrityReport.Status.TIMEOUT, Collections.singletonList(timeout.reason),
                    elapsedMs(startedNanos), staged.stageAReport.checkedEntries + checked, failedEntries);
        } catch (IOException | SecurityException unreadable) {
            return new IntegrityReport(IntegrityReport.Status.FAILED, Collections.singletonList("APK_READ_FAILED"),
                    elapsedMs(startedNanos), staged.stageAReport.checkedEntries + checked, failedEntries);
        } catch (GeneralSecurityException unavailable) {
            return new IntegrityReport(IntegrityReport.Status.FAILED, Collections.singletonList("CRYPTO_FAILED"),
                    elapsedMs(startedNanos), staged.stageAReport.checkedEntries + checked, failedEntries);
        }
    }

    private static int hashEntries(File apk, ZipFile sharedZip, List<ManifestEntry> entries, Deadline deadline,
                                   Set<String> reasons, List<String> failedEntries, int maxWorkers, boolean backgroundPriority)
            throws CheckTimeout, IOException, GeneralSecurityException {
        int count = entries.size();
        if (count == 0) return 0;
        int workers = Math.min(count, Math.min(maxWorkers, Math.max(1, Runtime.getRuntime().availableProcessors())));
        if (workers <= 1) {
            byte[] buffer = new byte[BUFFER_BYTES];
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            int checked = 0;
            for (ManifestEntry target : entries) {
                String mismatch = hashOne(sharedZip, target, buffer, digest, deadline);
                checked++;
                if (mismatch != null) {
                    reasons.add(mismatch);
                    failedEntries.add(target.path);
                }
            }
            return checked;
        }
        final String[] entryErrors = new String[count];
        final AtomicInteger nextIndex = new AtomicInteger(0);
        final AtomicInteger checkedCount = new AtomicInteger(0);
        final AtomicReference<Throwable> fatal = new AtomicReference<>();
        final Thread[] threads = new Thread[workers];
        for (int w = 0; w < workers; w++) {
            final int workerId = w + 1;
            threads[w] = new Thread(() -> {
                if (backgroundPriority) {
                    try {
                        android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND);
                    } catch (Throwable ignored) {
                        // Pure JVM tests do not provide Android Process stubs.
                    }
                }
                byte[] buffer = new byte[BUFFER_BYTES];
                try (ZipFile localZip = new ZipFile(apk)) {
                    MessageDigest digest = MessageDigest.getInstance("SHA-256");
                    while (fatal.get() == null) {
                        int idx = nextIndex.getAndIncrement();
                        if (idx >= count) break;
                        ManifestEntry target = entries.get(idx);
                        String mismatch = hashOne(localZip, target, buffer, digest, deadline);
                        checkedCount.incrementAndGet();
                        if (mismatch != null) {
                            entryErrors[idx] = mismatch;
                        }
                    }
                } catch (Throwable failure) {
                    if (fatal.compareAndSet(null, failure)) {
                        for (Thread other : threads) {
                            if (other != null && other != Thread.currentThread()) other.interrupt();
                        }
                    }
                }
            }, "init-worker-" + workerId);
            threads[w].setDaemon(true);
            if (backgroundPriority) threads[w].setPriority(Thread.MIN_PRIORITY);
            threads[w].start();
        }
        boolean callerInterrupted = false;
        for (Thread thread : threads) {
            while (true) {
                try {
                    thread.join();
                    break;
                } catch (InterruptedException interrupted) {
                    callerInterrupted = true;
                    for (Thread other : threads) other.interrupt();
                }
            }
        }
        if (callerInterrupted) {
            Thread.currentThread().interrupt();
            throw new CheckTimeout("CHECK_CANCELLED");
        }
        Throwable failure = fatal.get();
        if (failure != null) {
            if (failure instanceof CheckTimeout) throw (CheckTimeout) failure;
            if (failure instanceof IOException) throw (IOException) failure;
            if (failure instanceof GeneralSecurityException) throw (GeneralSecurityException) failure;
            if (failure instanceof RuntimeException) throw (RuntimeException) failure;
            throw new IOException("Integrity worker failed", failure);
        }
        for (int i = 0; i < count; i++) {
            if (entryErrors[i] != null) {
                reasons.add(entryErrors[i]);
                failedEntries.add(entries.get(i).path);
            }
        }
        return checkedCount.get();
    }

    private static String hashOne(ZipFile zip, ManifestEntry target, byte[] buffer,
                                  MessageDigest digest, Deadline deadline) throws CheckTimeout, IOException {
        deadline.check();
        ZipEntry entry = zip.getEntry(target.path);
        if (entry == null || entry.isDirectory()) return "ENTRY_MISSING";
        if (entry.getSize() != target.size) return "ENTRY_SIZE_MISMATCH";
        digest.reset();
        long bytesRead = 0;
        try (InputStream stream = zip.getInputStream(entry)) {
            int read;
            while ((read = stream.read(buffer)) != -1) {
                deadline.check();
                bytesRead += read;
                if (bytesRead > target.size) break;
                digest.update(buffer, 0, read);
            }
        }
        if (bytesRead != target.size) return "ENTRY_SIZE_MISMATCH";
        if (!MessageDigest.isEqual(target.expectedSha256, digest.digest())) return "ENTRY_HASH_MISMATCH";
        return null;
    }

    private static StagedResult terminal(IntegrityReport report) {
        return new StagedResult(report, null, 0, 0, Collections.<ManifestEntry>emptyList(), null, null, null);
    }

    static IntegrityReport report(IntegrityReport.Status status, String reason, long startedNanos, int checked) {
        return new IntegrityReport(status, Collections.singletonList(reason), elapsedMs(startedNanos), checked,
                Collections.<String>emptyList());
    }

    static long elapsedMs(long startedNanos) {
        return Math.max(0, (System.nanoTime() - startedNanos) / 1_000_000);
    }

    static final class Deadline {
        private final long startedNanos;
        private final long timeoutNanos;

        Deadline(long startedNanos, long timeoutMs) {
            this.startedNanos = startedNanos;
            this.timeoutNanos = timeoutMs > Long.MAX_VALUE / 1_000_000 ? Long.MAX_VALUE : timeoutMs * 1_000_000;
        }

        void check() throws CheckTimeout {
            if (Thread.currentThread().isInterrupted()) {
                throw new CheckTimeout("CHECK_CANCELLED");
            }
            if (timeoutNanos <= 0 || System.nanoTime() - startedNanos >= timeoutNanos) {
                throw new CheckTimeout("CHECK_TIMEOUT");
            }
        }
    }

    static final class CheckTimeout extends Exception {
        final String reason;

        CheckTimeout(String reason) {
            this.reason = reason;
        }
    }
}
