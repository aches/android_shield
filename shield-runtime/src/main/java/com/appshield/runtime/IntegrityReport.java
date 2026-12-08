package com.appshield.runtime;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Immutable result. A read/configuration failure is never reported as a clean application. */
public final class IntegrityReport {
    public enum Status { CLEAN, SUSPICIOUS, FAILED, TIMEOUT }

    public final Status status;
    public final List<String> reasonCodes;
    public final long elapsedMs;
    public final int checkedEntries;
    public final List<String> failedEntryIds;

    IntegrityReport(Status status, List<String> reasonCodes, long elapsedMs, int checkedEntries,
                    List<String> failedEntryIds) {
        this.status = status;
        this.reasonCodes = Collections.unmodifiableList(new ArrayList<>(reasonCodes));
        this.elapsedMs = elapsedMs;
        this.checkedEntries = checkedEntries;
        this.failedEntryIds = Collections.unmodifiableList(new ArrayList<>(failedEntryIds));
    }
}
