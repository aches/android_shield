package com.appshield.runtime;

import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;

final class IntegrityGate {
    private IntegrityGate() {}

    static void await(Future<IntegrityReport> check) {
        try {
            IntegrityReport report = check.get(2100, TimeUnit.MILLISECONDS);
            if (report == null || report.status != IntegrityReport.Status.CLEAN) {
                throw new SecurityException("Verification failed (2)");
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new SecurityException("Verification failed (3)", interrupted);
        } catch (ExecutionException | TimeoutException | java.util.concurrent.CancellationException failure) {
            check.cancel(true);
            throw new SecurityException("Verification failed (4)", failure);
        }
    }
}
