package com.appshield.runtime;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** Compiled application policy, never supplied by the APK's mutable integrity manifest. */
final class IntegrityPolicy {
    final String applicationId;
    final String taskId;
    final long versionCode;
    final String configSha256;
    final List<SignerSet> signerSets;

    private IntegrityPolicy(String applicationId, String taskId, long versionCode, String configSha256,
                            List<SignerSet> signerSets) {
        this.applicationId = applicationId;
        this.taskId = taskId;
        this.versionCode = versionCode;
        this.configSha256 = configSha256;
        this.signerSets = Collections.unmodifiableList(signerSets);
    }

    static IntegrityPolicy parse(String json) {
        Map<String, Object> root = StrictJson.parseObject(json);
        StrictJson.fields(root, "schemaVersion", "taskId", "applicationId", "versionCode", "configSha256", "expectedSignerSets");
        if (StrictJson.integer(root, "schemaVersion") != 1 || StrictJson.integer(root, "versionCode") < 0) {
            throw new IllegalArgumentException("Unsupported policy version or invalid application version");
        }
        String applicationId = StrictJson.string(root, "applicationId");
        if (!applicationId.matches("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)+")) {
            throw new IllegalArgumentException("Invalid applicationId");
        }
        String configSha256 = StrictJson.string(root, "configSha256");
        validateDigest(configSha256);
        List<SignerSet> sets = new ArrayList<>();
        long nextApi = 21;
        for (Object value : StrictJson.array(root.get("expectedSignerSets"))) {
            Map<String, Object> set = StrictJson.object(value);
            StrictJson.fields(set, "minApi", "maxApi", "sha256");
            long min = StrictJson.integer(set, "minApi");
            long max = StrictJson.integer(set, "maxApi");
            // Schema-v1 policies originally began at 21. Keep them valid, but fail closed on API 19/20.
            if (sets.isEmpty() && min == 19) nextApi = 19;
            if (min != nextApi || max < min || max > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("Signer API intervals must cover API 19 onward (legacy policies: 21) without gaps or overlaps");
            }
            TreeSet<String> digests = new TreeSet<>();
            for (Object digest : StrictJson.array(set.get("sha256"))) {
                if (!(digest instanceof String)) {
                    throw new IllegalArgumentException("Signer digest must be a string");
                }
                validateDigest((String) digest);
                if (!digests.add((String) digest)) {
                    throw new IllegalArgumentException("Duplicate signer digest");
                }
            }
            if (digests.isEmpty()) {
                throw new IllegalArgumentException("Expected signer set must not be empty");
            }
            sets.add(new SignerSet((int) min, (int) max, Collections.unmodifiableSet(digests)));
            nextApi = max + 1;
        }
        if (nextApi != (long) Integer.MAX_VALUE + 1) {
            throw new IllegalArgumentException("Signer API intervals must end at Integer.MAX_VALUE");
        }
        return new IntegrityPolicy(applicationId, StrictJson.string(root, "taskId"), StrictJson.integer(root, "versionCode"), configSha256, sets);
    }

    static void validateDigest(String digest) {
        if (digest.length() != 64) {
            throw new IllegalArgumentException("Expected a lowercase SHA-256 digest");
        }
        for (int i = 0; i < digest.length(); i++) {
            char digit = digest.charAt(i);
            if (!((digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f'))) {
                throw new IllegalArgumentException("Expected a lowercase SHA-256 digest");
            }
        }
    }

    static final class SignerSet {
        final int minApi;
        final int maxApi;
        final Set<String> sha256;

        SignerSet(int minApi, int maxApi, Set<String> sha256) {
            this.minApi = minApi;
            this.maxApi = maxApi;
            this.sha256 = sha256;
        }
    }
}
