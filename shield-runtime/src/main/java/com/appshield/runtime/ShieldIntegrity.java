package com.appshield.runtime;

import android.annotation.TargetApi;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/** Checks the current installation. Call from a worker thread; the default budget is 2 seconds. */
public final class ShieldIntegrity {
    public static final long DEFAULT_TIMEOUT_MS = 2000;
    private static final String MARKER_FILE_NAME = ".rt_state_v1";
    private static final Object CACHE_LOCK = new Object();
    private static String cachedIdentity;
    private static IntegrityReport cachedReport;

    private ShieldIntegrity() {}

    /** Expected signer sets come only from the generated, compiled application policy class. */
    public static IntegrityReport inspect(Context context, long timeoutMs) {
        return inspectWithMode(context, timeoutMs, false).stageAReport;
    }

    static ApkIntegrityVerifier.StagedResult inspectStartupStageA(Context context, long timeoutMs) {
        return inspectWithMode(context, timeoutMs, true);
    }

    static void cacheFullReport(ApkIntegrityVerifier.StagedResult staged, IntegrityReport report) {
        if (staged == null || staged.identity == null || report == null || report.status != IntegrityReport.Status.CLEAN) return;
        synchronized (CACHE_LOCK) {
            cachedIdentity = staged.identity;
            cachedReport = report;
        }
        writeMarker(staged.markerFile, staged.markerToken);
    }

    static void invalidateSealAndCache(ApkIntegrityVerifier.StagedResult staged) {
        ShieldStrings.integritySeal = 0L;
        synchronized (CACHE_LOCK) {
            cachedIdentity = null;
            cachedReport = null;
        }
        if (staged != null && staged.markerFile != null) {
            //noinspection ResultOfMethodCallIgnored
            staged.markerFile.delete();
        }
    }

    static boolean matchesMarker(File markerFile, String expectedToken) {
        if (markerFile == null || expectedToken == null || !markerFile.isFile()) return false;
        long len = markerFile.length();
        if (len <= 0 || len > 128) return false;
        byte[] buf = new byte[(int) len];
        try (FileInputStream in = new FileInputStream(markerFile)) {
            int offset = 0;
            while (offset < buf.length) {
                int read = in.read(buf, offset, buf.length - offset);
                if (read < 0) break;
                offset += read;
            }
            if (offset != buf.length) return false;
            return MessageDigest.isEqual(expectedToken.getBytes(StandardCharsets.US_ASCII), buf);
        } catch (IOException ignored) {
            return false;
        }
    }

    static void writeMarker(File markerFile, String token) {
        if (markerFile == null || token == null) return;
        File dir = markerFile.getParentFile();
        if (dir == null || (!dir.exists() && !dir.mkdirs())) return;
        File tmp = new File(dir, MARKER_FILE_NAME + "." + Thread.currentThread().getId() + "." + System.nanoTime() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(token.getBytes(StandardCharsets.US_ASCII));
            out.getFD().sync();
        } catch (IOException ignored) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            return;
        }
        if (!tmp.renameTo(markerFile)) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }

    @SuppressWarnings("deprecation")
    private static ApkIntegrityVerifier.StagedResult inspectWithMode(Context context, long timeoutMs, boolean staged) {
        long startedNanos = System.nanoTime();
        if (context == null || timeoutMs < 0) {
            return new ApkIntegrityVerifier.StagedResult(
                    ApkIntegrityVerifier.report(IntegrityReport.Status.FAILED, "CONFIG_INVALID", startedNanos, 0),
                    null, 0, 0, Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), null, null, null);
        }
        ApkIntegrityVerifier.Deadline deadline = new ApkIntegrityVerifier.Deadline(startedNanos, timeoutMs);
        try {
            deadline.check();
            Context application = context.getApplicationContext();
            if (application == null) {
                application = context;
            }
            Class<?> generated = Class.forName("com.appshield.generated.ShieldIntegrityConfig", true, application.getClassLoader());
            Field field = generated.getField("JSON");
            if (field.getType() != String.class || !Modifier.isStatic(field.getModifiers())
                    || !Modifier.isFinal(field.getModifiers())) {
                return new ApkIntegrityVerifier.StagedResult(
                        ApkIntegrityVerifier.report(IntegrityReport.Status.FAILED, "CONFIG_INVALID", startedNanos, 0),
                        null, 0, 0, Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), null, null, null);
            }
            IntegrityPolicy policy = IntegrityPolicy.parse((String) field.get(null));
            deadline.check();
            String packageName = application.getPackageName();
            PackageManager manager = application.getPackageManager();
            PackageInfo info = manager.getPackageInfo(packageName, Build.VERSION.SDK_INT >= 28
                    ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES);
            Signature[] signatures = Build.VERSION.SDK_INT >= 28 ? Api28.currentSigners(info) : info.signatures;
            long versionCode = Build.VERSION.SDK_INT >= 28 ? Api28.versionCode(info) : info.versionCode;
            if (signatures == null || signatures.length == 0) {
                return new ApkIntegrityVerifier.StagedResult(
                        ApkIntegrityVerifier.report(IntegrityReport.Status.FAILED, "CERTIFICATE_UNAVAILABLE", startedNanos, 0),
                        null, 0, 0, Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), null, null, null);
            }
            Set<String> currentSigners = new TreeSet<>();
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            for (Signature signature : signatures) {
                deadline.check();
                currentSigners.add(Hex.encode(sha256.digest(signature.toByteArray())));
            }
            ApplicationInfo applicationInfo = application.getApplicationInfo();
            if ((applicationInfo.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                return new ApkIntegrityVerifier.StagedResult(
                        ApkIntegrityVerifier.report(IntegrityReport.Status.SUSPICIOUS, "DEBUGGABLE_FLAG_SET", startedNanos, 0),
                        null, 0, 0, Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), null, null, null);
            }
            // The format describes independent APKs. Split integrity needs a separate per-split index.
            if (Build.VERSION.SDK_INT >= 21 && Api21.hasSplits(applicationInfo)) {
                return new ApkIntegrityVerifier.StagedResult(
                        ApkIntegrityVerifier.report(IntegrityReport.Status.FAILED, "SPLIT_APK_UNSUPPORTED", startedNanos, 0),
                        null, 0, 0, Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), null, null, null);
            }
            File apk = new File(applicationInfo.sourceDir);
            String identity = apk.getCanonicalPath() + '\n' + apk.length() + '\n' + apk.lastModified()
                    + '\n' + packageName + '\n' + versionCode + '\n' + info.lastUpdateTime + '\n' + Build.VERSION.SDK_INT
                    + '\n' + policy.taskId + '\n' + policy.configSha256 + '\n' + currentSigners;
            File markerDir = Build.VERSION.SDK_INT >= 21 ? Api21.markerDir(application) : application.getFilesDir();
            File markerFile = markerDir == null ? null : new File(markerDir, MARKER_FILE_NAME);
            String markerToken = Hex.encode(sha256.digest(("rt-v1\n" + identity + '\n' + policy.configSha256).getBytes(StandardCharsets.UTF_8)));
            deadline.check();
            synchronized (CACHE_LOCK) {
                if (identity.equals(cachedIdentity)) {
                    IntegrityReport hit = new IntegrityReport(cachedReport.status, cachedReport.reasonCodes,
                            ApkIntegrityVerifier.elapsedMs(startedNanos), cachedReport.checkedEntries,
                            cachedReport.failedEntryIds);
                    return new ApkIntegrityVerifier.StagedResult(hit, apk, apk.length(), apk.lastModified(),
                            Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), identity, markerFile, markerToken);
                }
            }
            boolean fastPath = staged && matchesMarker(markerFile, markerToken);
            ApkIntegrityVerifier.StagedResult result = staged
                    ? ApkIntegrityVerifier.inspectStaged(apk, policy, Build.VERSION.SDK_INT, packageName,
                            versionCode, currentSigners, startedNanos, timeoutMs, fastPath, identity, markerFile, markerToken)
                    : new ApkIntegrityVerifier.StagedResult(
                            ApkIntegrityVerifier.inspect(apk, policy, Build.VERSION.SDK_INT, packageName,
                                    versionCode, currentSigners, startedNanos, timeoutMs),
                            apk, apk.length(), apk.lastModified(),
                            Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), identity, markerFile, markerToken);
            if (result.stageAReport.status == IntegrityReport.Status.CLEAN) {
                byte[] sealDigest = sha256.digest((identity + '\n' + result.stageAReport.checkedEntries).getBytes(StandardCharsets.UTF_8));
                long seal = 0L;
                for (int i = 0; i < 8; i++) seal = (seal << 8) | (sealDigest[i] & 0xffL);
                ShieldStrings.integritySeal = seal == 0L ? 1L : seal;
                if (result.deferredEntries.isEmpty()) {
                    cacheFullReport(result, result.stageAReport);
                }
            }
            return result;
        } catch (ApkIntegrityVerifier.CheckTimeout timeout) {
            return new ApkIntegrityVerifier.StagedResult(
                    ApkIntegrityVerifier.report(IntegrityReport.Status.TIMEOUT, timeout.reason, startedNanos, 0),
                    null, 0, 0, Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), null, null, null);
        } catch (ReflectiveOperationException | IllegalArgumentException | LinkageError invalid) {
            return new ApkIntegrityVerifier.StagedResult(
                    ApkIntegrityVerifier.report(IntegrityReport.Status.FAILED, "CONFIG_INVALID", startedNanos, 0),
                    null, 0, 0, Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), null, null, null);
        } catch (PackageManager.NameNotFoundException | java.io.IOException | SecurityException unreadable) {
            return new ApkIntegrityVerifier.StagedResult(
                    ApkIntegrityVerifier.report(IntegrityReport.Status.FAILED, "APK_READ_FAILED", startedNanos, 0),
                    null, 0, 0, Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), null, null, null);
        } catch (GeneralSecurityException unavailable) {
            return new ApkIntegrityVerifier.StagedResult(
                    ApkIntegrityVerifier.report(IntegrityReport.Status.FAILED, "CRYPTO_FAILED", startedNanos, 0),
                    null, 0, 0, Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), null, null, null);
        } catch (RuntimeException unavailable) {
            // PackageManager binder/provider failures must not crash the protected application.
            return new ApkIntegrityVerifier.StagedResult(
                    ApkIntegrityVerifier.report(IntegrityReport.Status.FAILED, "APK_READ_FAILED", startedNanos, 0),
                    null, 0, 0, Collections.<ApkIntegrityVerifier.ManifestEntry>emptyList(), null, null, null);
        }
    }

    // Isolate framework references unavailable to the API 19/20 class verifier.
    @TargetApi(21)
    private static final class Api21 {
        static boolean hasSplits(ApplicationInfo info) {
            return info.splitSourceDirs != null && info.splitSourceDirs.length != 0;
        }

        static File markerDir(Context context) {
            return context.getNoBackupFilesDir();
        }
    }

    // Isolate newer framework references from the class verified on API 19-27.
    @TargetApi(28)
    private static final class Api28 {
        static Signature[] currentSigners(PackageInfo info) {
            return info.signingInfo == null ? null : info.signingInfo.getApkContentsSigners();
        }

        static long versionCode(PackageInfo info) {
            return info.getLongVersionCode();
        }
    }
}
