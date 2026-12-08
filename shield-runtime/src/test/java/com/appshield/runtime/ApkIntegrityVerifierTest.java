package com.appshield.runtime;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ApkIntegrityVerifierTest {
    private static final String APP_ID = "com.example.protectedapp";
    private static final String CONFIG_HASH = repeat('a', 64);
    private static final String SIGNER = repeat('b', 64);
    private static final String ROTATED_SIGNER = repeat('c', 64);
    private static final byte[] CONTENT = "真实资产\0binary".getBytes(StandardCharsets.UTF_8);

    @Test
    void api19And20RequireMatchingCompiledSignerPolicyAndRejectTampering() throws Exception {
        Path apk = apk(manifest(ASSET, CONTENT), Collections.singletonMap(ASSET, CONTENT), false);
        IntegrityPolicy legacy = IntegrityPolicy.parse(policyJson("[{\"minApi\":19,\"maxApi\":2147483647,\"sha256\":[\"" + SIGNER + "\"]}]"));
        for (int api : new int[]{19, 20, 21, 35}) {
            assertEquals(IntegrityReport.Status.CLEAN, inspect(apk, legacy, api, Collections.singleton(SIGNER), 2000).status);
            assertEquals(IntegrityReport.Status.SUSPICIOUS, inspect(apk, legacy, api, Collections.singleton(ROTATED_SIGNER), 2000).status);
        }
        assertEquals(IntegrityReport.Status.SUSPICIOUS, inspect(apk, policy(), 19, Collections.singleton(SIGNER), 2000).status);
        assertEquals(IntegrityReport.Status.FAILED, inspect(apk, legacy, 18, Collections.singleton(SIGNER), 2000).status);
        Path altered = apk(manifest(ASSET, CONTENT), Collections.singletonMap(ASSET, new byte[]{1}), false);
        assertEquals(IntegrityReport.Status.SUSPICIOUS, inspect(altered, legacy, 19, Collections.singleton(SIGNER), 2000).status);
    }
    private static final String ASSET = "assets/rules/main.bin";
    @TempDir Path directory;

    @Test
    void checksNormalAndStoredEntriesAndProducesImmutableReport() throws Exception {
        Path apk = apk(manifest(ASSET, CONTENT), Collections.singletonMap(ASSET, CONTENT), false);
        IntegrityReport report = inspect(apk, policy(), 35, Collections.singleton(SIGNER), 2000);
        assertEquals(IntegrityReport.Status.CLEAN, report.status);
        assertEquals(Collections.singletonList("CHECKS_PASSED"), report.reasonCodes);
        assertEquals(1, report.checkedEntries);
        assertThrows(UnsupportedOperationException.class, () -> report.reasonCodes.add("tamper"));
        Path stored = apk(manifest(ASSET, CONTENT), Collections.singletonMap(ASSET, CONTENT), true);
        assertEquals(IntegrityReport.Status.CLEAN, inspect(stored, policy(), 21, Collections.singleton(SIGNER), 2000).status);
        Path dex = apk(manifest("classes2.dex", CONTENT), Collections.singletonMap("classes2.dex", CONTENT), false);
        assertEquals(IntegrityReport.Status.CLEAN, inspect(dex, policy(), 35, Collections.singleton(SIGNER), 2000).status);
        Path manifestProtected = apk(manifest("AndroidManifest.xml", CONTENT), Collections.singletonMap("AndroidManifest.xml", CONTENT), false);
        assertEquals(IntegrityReport.Status.CLEAN, inspect(manifestProtected, policy(), 35, Collections.singleton(SIGNER), 2000).status);
        Path manifestTampered = apk(manifest("AndroidManifest.xml", CONTENT), Collections.singletonMap("AndroidManifest.xml", new byte[]{9, 8, 7}), false);
        assertEquals(IntegrityReport.Status.SUSPICIOUS, inspect(manifestTampered, policy(), 35, Collections.singleton(SIGNER), 2000).status);
    }

    @Test
    void rejectsAdditionalOrMissingSignersAndUsesApiSpecificRotationSets() throws Exception {
        Path apk = apk(manifest(ASSET, CONTENT), Collections.singletonMap(ASSET, CONTENT), false);
        assertEquals(Collections.singletonList("CERTIFICATE_MISMATCH"),
                inspect(apk, policy(), 35, new HashSet<>(Arrays.asList(SIGNER, ROTATED_SIGNER)), 2000).reasonCodes);
        assertEquals(Collections.singletonList("CERTIFICATE_UNAVAILABLE"),
                inspect(apk, policy(), 35, Collections.emptySet(), 2000).reasonCodes);
        String json = policyJson("[{\"minApi\":21,\"maxApi\":27,\"sha256\":[\"" + SIGNER
                + "\"]},{\"minApi\":28,\"maxApi\":2147483647,\"sha256\":[\"" + ROTATED_SIGNER + "\"]}]");
        IntegrityPolicy rotating = IntegrityPolicy.parse(json);
        assertEquals(IntegrityReport.Status.CLEAN, inspect(apk, rotating, 27, Collections.singleton(SIGNER), 2000).status);
        assertEquals(IntegrityReport.Status.CLEAN, inspect(apk, rotating, 28, Collections.singleton(ROTATED_SIGNER), 2000).status);
        assertEquals(IntegrityReport.Status.SUSPICIOUS, inspect(apk, rotating, 28, Collections.singleton(SIGNER), 2000).status);
        IntegrityPolicy multiple = IntegrityPolicy.parse(policyJson("[{\"minApi\":21,\"maxApi\":2147483647,\"sha256\":[\""
                + SIGNER + "\",\"" + ROTATED_SIGNER + "\"]}]"));
        assertEquals(IntegrityReport.Status.SUSPICIOUS, inspect(apk, multiple, 35, Collections.singleton(SIGNER), 2000).status);
        assertEquals(IntegrityReport.Status.CLEAN, inspect(apk, multiple, 35,
                new HashSet<>(Arrays.asList(ROTATED_SIGNER, SIGNER)), 2000).status);
    }

    @Test
    void detectsSameSizeTamperingMissingFilesAndSizeChanges() throws Exception {
        byte[] altered = CONTENT.clone();
        altered[0] ^= 1;
        Path sameSize = apk(manifest(ASSET, CONTENT), Collections.singletonMap(ASSET, altered), false);
        IntegrityReport hash = inspect(sameSize, policy(), 35, Collections.singleton(SIGNER), 2000);
        assertEquals(IntegrityReport.Status.SUSPICIOUS, hash.status);
        assertEquals(Collections.singletonList("ENTRY_HASH_MISMATCH"), hash.reasonCodes);
        assertEquals(Collections.singletonList(ASSET), hash.failedEntryIds);
        Path wrongSize = apk(manifest(ASSET, CONTENT), Collections.singletonMap(ASSET, new byte[]{1}), false);
        assertEquals(Collections.singletonList("ENTRY_SIZE_MISMATCH"),
                inspect(wrongSize, policy(), 35, Collections.singleton(SIGNER), 2000).reasonCodes);
        Path missing = apk(manifest(ASSET, CONTENT), Collections.emptyMap(), false);
        assertEquals(Collections.singletonList("ENTRY_MISSING"),
                inspect(missing, policy(), 35, Collections.singleton(SIGNER), 2000).reasonCodes);
    }

    @Test
    void hashesPastTheFirst64KiBBlockAndRejectsInvalidUtf8() throws Exception {
        byte[] large = new byte[2 * 1024 * 1024 + 17];
        new java.util.Random(41).nextBytes(large);
        String expected = manifest(ASSET, large);
        Path clean = apk(expected, Collections.singletonMap(ASSET, large), false);
        assertEquals(IntegrityReport.Status.CLEAN, inspect(clean, policy(), 35, Collections.singleton(SIGNER), 2000).status);
        large[large.length - 1] ^= 1;
        Path tampered = apk(expected, Collections.singletonMap(ASSET, large), false);
        assertEquals(Collections.singletonList("ENTRY_HASH_MISMATCH"),
                inspect(tampered, policy(), 35, Collections.singleton(SIGNER), 2000).reasonCodes);
        Path invalidUtf8 = apk(null, Collections.singletonMap(ApkIntegrityVerifier.MANIFEST_PATH,
                new byte[]{(byte) 0xc3, (byte) 0x28}), false);
        assertEquals(Collections.singletonList("CONFIG_INVALID"),
                inspect(invalidUtf8, policy(), 35, Collections.singleton(SIGNER), 2000).reasonCodes);
    }

    @Test
    void bindsManifestToCompiledConfigurationAndInstalledIdentity() throws Exception {
        String changed = manifest(ASSET, CONTENT).replace(CONFIG_HASH, repeat('d', 64));
        Path apk = apk(changed, Collections.singletonMap(ASSET, CONTENT), false);
        assertEquals(Collections.singletonList("MANIFEST_IDENTITY_MISMATCH"),
                inspect(apk, policy(), 35, Collections.singleton(SIGNER), 2000).reasonCodes);
        Path otherTask = apk(manifest(ASSET, CONTENT).replace("task-1", "task-2"), Collections.singletonMap(ASSET, CONTENT), false);
        assertEquals(Collections.singletonList("MANIFEST_IDENTITY_MISMATCH"),
                inspect(otherTask, policy(), 35, Collections.singleton(SIGNER), 2000).reasonCodes);
        IntegrityReport wrongVersion = ApkIntegrityVerifier.inspect(apk.toFile(), policy(), 35, APP_ID, 102,
                Collections.singleton(SIGNER), System.nanoTime(), 2000);
        assertEquals(Collections.singletonList("APPLICATION_IDENTITY_MISMATCH"), wrongVersion.reasonCodes);
    }

    @Test
    void malformedMissingOrUnsupportedManifestCannotBecomeClean() throws Exception {
        Path missing = apk(null, Collections.singletonMap(ASSET, CONTENT), false);
        assertEquals(Collections.singletonList("INTEGRITY_MANIFEST_MISSING"),
                inspect(missing, policy(), 35, Collections.singleton(SIGNER), 2000).reasonCodes);
        String valid = manifest(ASSET, CONTENT);
        String[] invalid = {"{}", "{", valid + "x", valid.replace("\"schemaVersion\":1", "\"schemaVersion\":2"),
                valid.replace("\"taskId\":\"task-1\"", "\"taskId\":\"task-1\",\"extra\":true"),
                valid.replace("\"taskId\":\"task-1\"", "\"taskId\":\"task-1\",\"taskId\":\"duplicate\""),
                valid.replace(ASSET, "assets/../main.bin"), valid.replace(ASSET, "assets//main.bin"),
                valid.replace(ASSET, ApkIntegrityVerifier.MANIFEST_PATH), valid.replace("\"size\":" + CONTENT.length, "\"size\":-1"),
                valid.substring(0, valid.indexOf("\"entries\":")) + "\"entries\":[]}"};
        for (String manifest : invalid) {
            Path apk = apk(manifest, Collections.singletonMap(ASSET, CONTENT), false);
            IntegrityReport result = inspect(apk, policy(), 35, Collections.singleton(SIGNER), 2000);
            assertEquals(IntegrityReport.Status.FAILED, result.status, manifest);
            assertEquals(Collections.singletonList("CONFIG_INVALID"), result.reasonCodes);
        }
        assertEquals(IntegrityReport.Status.FAILED, inspect(directory.resolve("does-not-exist.apk"), policy(),
                35, Collections.singleton(SIGNER), 2000).status);
    }

    @Test
    void detectsDuplicateZipNamesBeforeAnyAmbiguousLookup() throws Exception {
        String first = "assets/rules/aaaa.bin";
        String other = "assets/rules/bbbb.bin";
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put(first, CONTENT);
        entries.put(other, CONTENT);
        Path apk = apk(manifest(first, CONTENT), entries, false);
        // ZipOutputStream disallows duplicates; patch equal-length names in local/central headers.
        byte[] zip = Files.readAllBytes(apk);
        byte[] from = other.getBytes(StandardCharsets.UTF_8);
        byte[] to = first.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i <= zip.length - from.length; i++) {
            boolean match = true;
            for (int j = 0; j < from.length; j++) {
                match &= zip[i + j] == from[j];
            }
            if (match) {
                System.arraycopy(to, 0, zip, i, to.length);
            }
        }
        Files.write(apk, zip);
        assertEquals(Collections.singletonList("APK_DUPLICATE_ENTRY"),
                inspect(apk, policy(), 35, Collections.singleton(SIGNER), 2000).reasonCodes);
    }

    @Test
    void reportsDeadlineAndPreservesCancellationInterrupt() throws Exception {
        Path apk = apk(manifest(ASSET, CONTENT), Collections.singletonMap(ASSET, CONTENT), false);
        IntegrityReport timeout = inspect(apk, policy(), 35, Collections.singleton(SIGNER), 0);
        assertEquals(IntegrityReport.Status.TIMEOUT, timeout.status);
        assertEquals(Collections.singletonList("CHECK_TIMEOUT"), timeout.reasonCodes);
        Thread.currentThread().interrupt();
        try {
            IntegrityReport cancelled = inspect(apk, policy(), 35, Collections.singleton(SIGNER), 2000);
            assertEquals(IntegrityReport.Status.TIMEOUT, cancelled.status);
            assertEquals(Collections.singletonList("CHECK_CANCELLED"), cancelled.reasonCodes);
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void rejectsPoliciesWithGapsOverlapsUnknownFieldsOrEmptySigners() {
        String[] invalid = {
                policyJson("[]"), policyJson("[{\"minApi\":22,\"maxApi\":2147483647,\"sha256\":[\"" + SIGNER + "\"]}]"),
                policyJson("[{\"minApi\":21,\"maxApi\":2147483647,\"sha256\":[]}]"),
                policyJson("[{\"minApi\":21,\"maxApi\":2147483647,\"sha256\":[\"" + SIGNER + "\",\"" + SIGNER + "\"]}]"),
                policyJson("[{\"minApi\":21,\"maxApi\":28,\"sha256\":[\"" + SIGNER
                        + "\"]},{\"minApi\":28,\"maxApi\":2147483647,\"sha256\":[\"" + SIGNER + "\"]}]"),
                policyJson("[{\"minApi\":21,\"maxApi\":27,\"sha256\":[\"" + SIGNER
                        + "\"]},{\"minApi\":29,\"maxApi\":2147483647,\"sha256\":[\"" + SIGNER + "\"]}]"),
                policyJson("[{\"minApi\":21,\"maxApi\":2147483647,\"sha256\":[\"" + SIGNER + "\"]}]")
                        .replace("\"schemaVersion\":1", "\"schemaVersion\":1,\"extra\":1")};
        for (String json : invalid) {
            assertThrows(IllegalArgumentException.class, () -> IntegrityPolicy.parse(json), json);
        }
    }

    @Test
    void stagedVerificationChecksCriticalEntriesFirstAndRejectsDeferredTamperFailClosed() throws Exception {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put("AndroidManifest.xml", "manifest-bytes".getBytes(StandardCharsets.UTF_8));
        files.put("assets/cad-viewer/a.bin", "asset-a-content".getBytes(StandardCharsets.UTF_8));
        files.put("assets/cad-viewer/b.bin", "asset-b-content".getBytes(StandardCharsets.UTF_8));
        files.put("classes.dex", "dex-0-content".getBytes(StandardCharsets.UTF_8));
        files.put("classes2.dex", "dex-1-content".getBytes(StandardCharsets.UTF_8));
        files.put("lib/arm64-v8a/libdemo.so", "native-so-content".getBytes(StandardCharsets.UTF_8));
        String fullManifest = manifestEntries(files);

        Path cleanApk = apk(fullManifest, files, false);
        ApkIntegrityVerifier.StagedResult cleanStageA = ApkIntegrityVerifier.inspectStaged(
                cleanApk.toFile(), policy(), 35, APP_ID, 101, Collections.singleton(SIGNER),
                System.nanoTime(), 2000, "id-clean");
        assertEquals(IntegrityReport.Status.CLEAN, cleanStageA.stageAReport.status);
        assertEquals(3, cleanStageA.stageAReport.checkedEntries); // Manifest + 2 DEX
        assertEquals(3, cleanStageA.deferredEntries.size()); // 2 assets + 1 SO
        IntegrityReport cleanStageB = ApkIntegrityVerifier.verifyDeferred(cleanStageA, System.nanoTime(), 5000);
        assertEquals(IntegrityReport.Status.CLEAN, cleanStageB.status);
        assertEquals(6, cleanStageB.checkedEntries);

        // Tampered DEX is caught immediately in Stage A.
        Map<String, byte[]> badDex = new LinkedHashMap<>(files);
        badDex.put("classes2.dex", "dex-1-TAMPER!".getBytes(StandardCharsets.UTF_8));
        Path badDexApk = apk(fullManifest, badDex, false);
        ApkIntegrityVerifier.StagedResult badDexStageA = ApkIntegrityVerifier.inspectStaged(
                badDexApk.toFile(), policy(), 35, APP_ID, 101, Collections.singleton(SIGNER),
                System.nanoTime(), 2000, "id-bad-dex");
        assertEquals(IntegrityReport.Status.SUSPICIOUS, badDexStageA.stageAReport.status);
        assertEquals(Collections.singletonList("classes2.dex"), badDexStageA.stageAReport.failedEntryIds);
        assertTrue(badDexStageA.deferredEntries.isEmpty());

        // Size-changed asset is also caught immediately in Stage A.
        Map<String, byte[]> badAssetSize = new LinkedHashMap<>(files);
        badAssetSize.put("assets/cad-viewer/b.bin", "asset-b-content-longer".getBytes(StandardCharsets.UTF_8));
        Path badSizeApk = apk(fullManifest, badAssetSize, false);
        ApkIntegrityVerifier.StagedResult badSizeStageA = ApkIntegrityVerifier.inspectStaged(
                badSizeApk.toFile(), policy(), 35, APP_ID, 101, Collections.singleton(SIGNER),
                System.nanoTime(), 2000, "id-bad-size");
        assertEquals(IntegrityReport.Status.SUSPICIOUS, badSizeStageA.stageAReport.status);
        assertEquals(Collections.singletonList("assets/cad-viewer/b.bin"), badSizeStageA.stageAReport.failedEntryIds);

        // Same-size tampered asset passes Stage A (manifest+DEX+sizes OK), then Stage B catches it and revokes integritySeal fail-closed.
        Map<String, byte[]> sameSizeTamper = new LinkedHashMap<>(files);
        sameSizeTamper.put("assets/cad-viewer/b.bin", "asset-b-TAMPER!".getBytes(StandardCharsets.UTF_8));
        Path tamperedAssetApk = apk(fullManifest, sameSizeTamper, false);
        ApkIntegrityVerifier.StagedResult stagedTamper = ApkIntegrityVerifier.inspectStaged(
                tamperedAssetApk.toFile(), policy(), 35, APP_ID, 101, Collections.singleton(SIGNER),
                System.nanoTime(), 2000, "id-tamper-asset");
        assertEquals(IntegrityReport.Status.CLEAN, stagedTamper.stageAReport.status);
        assertEquals(3, stagedTamper.deferredEntries.size());
        IntegrityReport stageBReport = ApkIntegrityVerifier.verifyDeferred(stagedTamper, System.nanoTime(), 5000);
        assertEquals(IntegrityReport.Status.SUSPICIOUS, stageBReport.status);
        assertEquals(Collections.singletonList("assets/cad-viewer/b.bin"), stageBReport.failedEntryIds);

        // Verify ShieldStartup.launchStageB revokes integritySeal and triggers fail-closed callback.
        java.util.concurrent.atomic.AtomicBoolean callbackFired = new java.util.concurrent.atomic.AtomicBoolean(false);
        try {
            ShieldStrings.lifecycleEntered = true;
            ShieldStrings.integritySeal = 0x12345678L;
            ShieldStartup.stageBLaunched = false;
            ShieldStartup.stageBFailed = false;
            ShieldStartup.onStageBFailure = () -> callbackFired.set(true);
            Thread worker = ShieldStartup.launchStageB(stagedTamper, 5000);
            assertNotNull(worker);
            worker.join(5000);
            assertTrue(callbackFired.get());
            assertTrue(ShieldStartup.stageBFailed);
            assertEquals(0L, ShieldStrings.integritySeal);
        } finally {
            ShieldStrings.lifecycleEntered = false;
            ShieldStrings.integritySeal = 0L;
            ShieldStartup.stageBLaunched = false;
            ShieldStartup.stageBFailed = false;
            ShieldStartup.onStageBFailure = null;
        }
    }

    @Test
    void fastPathDefersDexToStageBAndMarkerPersistsOrDeletesFailClosed() throws Exception {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put("AndroidManifest.xml", "manifest-bytes".getBytes(StandardCharsets.UTF_8));
        files.put("assets/cad-viewer/a.bin", "asset-a-content".getBytes(StandardCharsets.UTF_8));
        files.put("classes.dex", "dex-0-content".getBytes(StandardCharsets.UTF_8));
        files.put("classes2.dex", "dex-1-content".getBytes(StandardCharsets.UTF_8));
        String fullManifest = manifestEntries(files);

        Path cleanApk = apk(fullManifest, files, false);
        java.io.File marker = directory.resolve(".rt_state_v1").toFile();
        String token = repeat('e', 64);
        assertFalse(ShieldIntegrity.matchesMarker(marker, token));
        ShieldIntegrity.writeMarker(marker, token);
        assertTrue(ShieldIntegrity.matchesMarker(marker, token));
        assertFalse(ShieldIntegrity.matchesMarker(marker, repeat('f', 64)));

        // Fast-path Stage A hashes only AndroidManifest.xml (1 entry) and defers DEX + assets (3 entries).
        ApkIntegrityVerifier.StagedResult fast = ApkIntegrityVerifier.inspectStaged(
                cleanApk.toFile(), policy(), 35, APP_ID, 101, Collections.singleton(SIGNER),
                System.nanoTime(), 2000, true, "id-fast", marker, token);
        assertEquals(IntegrityReport.Status.CLEAN, fast.stageAReport.status);
        assertEquals(1, fast.stageAReport.checkedEntries);
        assertEquals(3, fast.deferredEntries.size());
        IntegrityReport deferred = ApkIntegrityVerifier.verifyDeferred(fast, System.nanoTime(), 5000);
        assertEquals(IntegrityReport.Status.CLEAN, deferred.status);
        assertEquals(4, deferred.checkedEntries);

        // Same-size tampered DEX on fast-path is caught in Stage B and deletes the persisted marker.
        Map<String, byte[]> badDex = new LinkedHashMap<>(files);
        badDex.put("classes2.dex", "dex-1-TAMPER!".getBytes(StandardCharsets.UTF_8));
        Path badDexApk = apk(fullManifest, badDex, false);
        ApkIntegrityVerifier.StagedResult fastBadDex = ApkIntegrityVerifier.inspectStaged(
                badDexApk.toFile(), policy(), 35, APP_ID, 101, Collections.singleton(SIGNER),
                System.nanoTime(), 2000, true, "id-fast-bad-dex", marker, token);
        assertEquals(IntegrityReport.Status.CLEAN, fastBadDex.stageAReport.status);
        assertEquals(IntegrityReport.Status.SUSPICIOUS,
                ApkIntegrityVerifier.verifyDeferred(fastBadDex, System.nanoTime(), 5000).status);
        ShieldIntegrity.invalidateSealAndCache(fastBadDex);
        assertFalse(marker.exists());
    }

    private static String manifestEntries(Map<String, byte[]> files) throws Exception {
        java.util.List<String> sortedPaths = new java.util.ArrayList<>(files.keySet());
        Collections.sort(sortedPaths);
        StringBuilder sb = new StringBuilder();
        sb.append("{\"schemaVersion\":1,\"taskId\":\"task-1\",\"applicationId\":\"").append(APP_ID)
                .append("\",\"versionCode\":101,\"configSha256\":\"").append(CONFIG_HASH).append("\",\"entries\":[");
        for (int i = 0; i < sortedPaths.size(); i++) {
            String path = sortedPaths.get(i);
            byte[] data = files.get(path);
            if (i > 0) sb.append(',');
            sb.append("{\"path\":\"").append(path).append("\",\"size\":").append(data.length)
                    .append(",\"sha256\":\"").append(Hex.encode(MessageDigest.getInstance("SHA-256").digest(data))).append("\"}");
        }
        sb.append("]}");
        return sb.toString();
    }

    private IntegrityReport inspect(Path apk, IntegrityPolicy policy, int api, Set<String> signers, long timeout) {
        return ApkIntegrityVerifier.inspect(apk.toFile(), policy, api, APP_ID, 101, signers, System.nanoTime(), timeout);
    }

    private Path apk(String manifest, Map<String, byte[]> entries, boolean stored) throws Exception {
        Path file = Files.createTempFile(directory, "shield-", ".apk");
        Map<String, byte[]> all = new LinkedHashMap<>(entries);
        if (manifest != null) {
            all.put(ApkIntegrityVerifier.MANIFEST_PATH, manifest.getBytes(StandardCharsets.UTF_8));
        }
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(file))) {
            for (Map.Entry<String, byte[]> value : all.entrySet()) {
                ZipEntry entry = new ZipEntry(value.getKey());
                if (stored) {
                    java.util.zip.CRC32 crc = new java.util.zip.CRC32();
                    crc.update(value.getValue());
                    entry.setMethod(ZipEntry.STORED);
                    entry.setSize(value.getValue().length);
                    entry.setCrc(crc.getValue());
                }
                zip.putNextEntry(entry);
                zip.write(value.getValue());
                zip.closeEntry();
            }
        }
        return file;
    }

    private static String manifest(String path, byte[] content) throws Exception {
        return "{\"schemaVersion\":1,\"taskId\":\"task-1\",\"applicationId\":\"" + APP_ID
                + "\",\"versionCode\":101,\"configSha256\":\"" + CONFIG_HASH + "\",\"entries\":[{\"path\":\"" + path
                + "\",\"size\":" + content.length + ",\"sha256\":\"" + Hex.encode(MessageDigest.getInstance("SHA-256").digest(content)) + "\"}]}";
    }

    private static IntegrityPolicy policy() {
        return IntegrityPolicy.parse(policyJson("[{\"minApi\":21,\"maxApi\":2147483647,\"sha256\":[\"" + SIGNER + "\"]}]"));
    }

    private static String policyJson(String signerSets) {
        return "{\"schemaVersion\":1,\"taskId\":\"task-1\",\"applicationId\":\"" + APP_ID + "\",\"versionCode\":101,\"configSha256\":\""
                + CONFIG_HASH + "\",\"expectedSignerSets\":" + signerSets + "}";
    }

    private static String repeat(char value, int count) {
        char[] text = new char[count];
        Arrays.fill(text, value);
        return new String(text);
    }
}
