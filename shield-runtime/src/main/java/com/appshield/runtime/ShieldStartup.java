package com.appshield.runtime;

import android.content.Context;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Process-local two-stage startup gate: Stage A verifies critical APK/DEX before frame 1; Stage B verifies SO/assets in parallel. */
public final class ShieldStartup {
    static final long STAGE_B_TIMEOUT_MS = 15_000L;
    private static FutureTask<ApkIntegrityVerifier.StagedResult> check;
    static boolean stageBLaunched;
    static volatile boolean stageBFailed;
    static volatile Runnable onStageBFailure;
    private ShieldStartup() {}

    public static void requireClean(Context context) {
        if (context == null) throw new SecurityException("Verification failed (1)");
        if (stageBFailed) throw new SecurityException("Verification failed (2)");
        FutureTask<ApkIntegrityVerifier.StagedResult> pending;
        synchronized (ShieldStartup.class) {
            if (check == null) {
                final Context application = context.getApplicationContext();
                final Context target = application == null ? context : application;
                check = new FutureTask<>(() -> ShieldIntegrity.inspectStartupStageA(target, ShieldIntegrity.DEFAULT_TIMEOUT_MS));
                Thread worker = new Thread(check, "init-worker-0");
                worker.setDaemon(true);
                worker.start();
            }
            pending = check;
        }
        ApkIntegrityVerifier.StagedResult staged;
        try {
            staged = pending.get(2100, TimeUnit.MILLISECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new SecurityException("Verification failed (3)", interrupted);
        } catch (ExecutionException | TimeoutException | java.util.concurrent.CancellationException failure) {
            pending.cancel(true);
            throw new SecurityException("Verification failed (4)", failure);
        }
        if (staged == null || staged.stageAReport == null || staged.stageAReport.status != IntegrityReport.Status.CLEAN) {
            throw new SecurityException("Verification failed (2)");
        }
        if (!staged.deferredEntries.isEmpty()) {
            launchStageB(staged, STAGE_B_TIMEOUT_MS);
        }
    }

    static Thread launchStageB(final ApkIntegrityVerifier.StagedResult staged, final long timeoutMs) {
        synchronized (ShieldStartup.class) {
            if (stageBLaunched) return null;
            stageBLaunched = true;
        }
        Thread worker = new Thread(() -> {
            try {
                android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND);
            } catch (Throwable ignored) {
                // Pure JVM unit tests do not mock android.os.Process.
            }
            IntegrityReport deferred = null;
            try {
                deferred = ApkIntegrityVerifier.verifyDeferred(staged, System.nanoTime(), timeoutMs);
            } catch (Throwable ignored) {
                // Handled fail-closed below when deferred is null or non-CLEAN.
            }
            if (deferred != null && deferred.status == IntegrityReport.Status.CLEAN) {
                ShieldIntegrity.cacheFullReport(staged, deferred);
                return;
            }
            stageBFailed = true;
            ShieldIntegrity.invalidateSealAndCache(staged);
            Runnable callback = onStageBFailure;
            if (callback != null) {
                callback.run();
                return;
            }
            // Failsafe in case a third-party crash-shield SDK swallows uncaught worker exceptions.
            Thread terminator = new Thread(() -> {
                try {
                    Thread.sleep(200);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
                android.os.Process.killProcess(android.os.Process.myPid());
            }, "init-worker-f");
            terminator.setDaemon(true);
            terminator.start();
            throw new SecurityException("Verification failed (2)");
        }, "init-worker-b");
        worker.setDaemon(true);
        worker.setPriority(Thread.MIN_PRIORITY);
        worker.start();
        return worker;
    }

    /** Secondary lifecycle check: runs on-demand if bootstrap providers were stripped or bypassed. */
    public static void verifyHost(Object host) {
        if (!(host instanceof Context)) return;
        ShieldStrings.lifecycleEntered = true;
        if (stageBFailed) throw new SecurityException("Verification failed (2)");
        if (ShieldStrings.integritySeal == 0L) requireClean((Context) host);
    }
}
