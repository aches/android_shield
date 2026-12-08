package com.appshield.runtime;

import java.util.Collections;
import java.util.concurrent.FutureTask;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class IntegrityGateTest {
    @Test void onlyCleanResultsPermitStartup() {
        for (IntegrityReport.Status status : IntegrityReport.Status.values()) {
            FutureTask<IntegrityReport> task = new FutureTask<>(() -> new IntegrityReport(status,
                    Collections.emptyList(), 0, 0, Collections.emptyList()));
            task.run();
            if (status == IntegrityReport.Status.CLEAN) assertDoesNotThrow(() -> IntegrityGate.await(task));
            else assertThrows(SecurityException.class, () -> IntegrityGate.await(task));
        }
    }
    @Test void failedCancelledAndMissingResultsRejectStartup() {
        FutureTask<IntegrityReport> failure = new FutureTask<>(() -> { throw new IllegalStateException("failure"); });
        failure.run();
        assertThrows(SecurityException.class, () -> IntegrityGate.await(failure));
        FutureTask<IntegrityReport> cancelled = new FutureTask<>(() -> null);
        cancelled.cancel(true);
        assertThrows(SecurityException.class, () -> IntegrityGate.await(cancelled));
        FutureTask<IntegrityReport> missing = new FutureTask<>(() -> null);
        missing.run();
        assertThrows(SecurityException.class, () -> IntegrityGate.await(missing));
    }
    @Test void hungChecksTimeoutAndAreCancelled() {
        FutureTask<IntegrityReport> task = new FutureTask<>(() -> null);
        assertThrows(SecurityException.class, () -> IntegrityGate.await(task));
        assertTrue(task.isCancelled());
    }
}
