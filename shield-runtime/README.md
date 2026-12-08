# AppShield Android runtime

Java 8 Android library, `minSdk 19`. Build with `./gradlew :shield-runtime:testDebugUnitTest :shield-runtime:lintRelease :shield-runtime:assembleRelease`.
The development machine defaults to `compileSdk 35`; `-Pappshield.compileSdk=36` selects the release baseline.
`publishReleasePublicationToLocalBundleRepository` writes `com.appshield:shield-runtime:0.1.0` to the root `build/repo`.

## Strings

New transformed code calls `ShieldStrings.decodeMaterial(payloadHex, maskHex, shareHex, aadHex)`.
The build derives a distinct key per location and emits two XOR shares; the module master key stays build-only.
The legacy three-argument decoder remains for compatibility. Shares can still be reconstructed offline;
this is not a client-side secret store. The adapted recovery test recovered 88/88 observed expressions.
The version-1 payload contains a 12-byte nonce and AES-256-GCM ciphertext with a 128-bit tag.
The plugin selects version 2 for modules with `minSdk 19/20`: `2:` followed by hexadecimal
12-byte nonce and AES-256-GCM ciphertext with a 128-bit tag. Its authenticated plaintext is a
4-byte big-endian context length, context bytes, then the raw UTF-16BE code units. It uses empty
external AAD and matches the entire embedded context only after GCM authentication succeeds.
This avoids KitKat's missing JCE AAD SPI and uses its IV-only GCM parameter path; modern providers
which reject `IvParameterSpec` fall back to `GCMParameterSpec`. Version 1 remains the default for
API21+ modules and keeps its original external AAD. Empty context is supported in both formats.
All key/context arguments and version-1 payloads are ASCII hexadecimal; version 2 has the `2:` prefix.
The result is interned so literal equality, static initializers, and switch retain their Java semantics.
Malformed arguments throw `IllegalArgumentException`; authentication failure throws `SecurityException`.
The shared, thread-safe LRU retains at most 256 entries and 128 KiB of key/plaintext character bytes.
Oversized strings are decoded without entering the LRU. JVM string interning has a separate VM-managed lifetime.

## Integrity trust policy

The application plugin generates this compiled class before app compilation:

```java
package com.appshield.generated;

public final class ShieldIntegrityConfig {
    public static final String JSON = "<escaped version-1 policy JSON>";
}
```

Its JSON contains exactly `schemaVersion`, `taskId`, `applicationId`, `versionCode`, `configSha256`, and
`expectedSignerSets`. Signer sets contain exactly `minApi`, `maxApi`, and `sha256`; ranges cover
API 19 through `2147483647` continuously in ascending order. Legacy schema-v1 policies starting
at 21 remain parseable but fail closed on API19/20 because no signer range matches those APIs.
Digests are lowercase SHA-256 hex.
The expected signer set must equal the complete current signer set, including all co-signers.
API 28+ reads `getApkContentsSigners()`; certificate history never substitutes for current signers.
No public API accepts caller-provided expected signers, and the APK manifest cannot define them.
Consumer rules retain the generated class and its reflected `JSON` field.

Call `ShieldIntegrity.inspect(context, 2000)` on a worker thread. It reads
`assets/appshield/integrity-v1.json` from the installed APK and checks the manifest against the
compiled application/version/configuration identity. It checks every listed SHA-256/size and
rejects duplicate ZIP names, invalid/duplicate/unsorted paths, empty manifests, unknown JSON
fields, unsupported versions, malformed UTF-8, and oversized manifests. Supported selected
paths are `classes*.dex`, `lib/`, and `assets/`; the manifest cannot include itself.
Reads use 64 KiB blocks and check the timeout/interruption between blocks and entries.
An existing thread interruption is preserved and returns `TIMEOUT / CHECK_CANCELLED`.

The immutable report exposes `status`, `reasonCodes`, `elapsedMs`, `checkedEntries`, and
`failedEntryIds`. Failures never become `CLEAN`. Only successful reports are cached, keyed by
installed version, canonical APK path/length/modification time, API, configuration digest, and
current signer set. Split APK installations return `FAILED / SPLIT_APK_UNSUPPORTED` until a
per-split manifest contract is available. Host tests cover the identical ZIP/JSON/hash core;
Android device/API/OEM performance verification remains a separate acceptance step.

`python3 tools/verify_api19_crypto.py --jdk <JDK17目录>` builds the unmodified AOSP KitKat Java
AES/GCM provider from pinned source and exercises the current production decoder on the host.
It reproduces the old parameter/AAD restrictions and verifies context/key/IV/ciphertext/tag rejection.
Android JNI digest services are excluded from this host probe; the cache uses the host SHA-256.
The probe is separate from Android device verification and writes evidence to `out/api19/`.

## Automatic startup enforcement

The plugin transforms the merged application manifest and generates a distinct non-exported provider
for every declared process. Each provider calls `ShieldStartup.requireClean`, which runs inspection
on a worker and waits at most 2100 ms before allowing startup. Only CLEAN permits startup; failure,
timeout, cancellation and exceptions reject it. This adds startup latency and is not a 50 ms guarantee.
Application.attachBaseContext and earlier static initialization precede the gate. Isolated/app-zygote
services currently fail protection builds explicitly. API33 device tests passed for a clean sample,
a same-signer protected-asset mutation and a different-signer sample. API19/20 and multi-process
runtime validation remain pending.

## Integer method VM preview

`ShieldVm.execute(String programHex, int[] initialLocals)` loads `appshield_vm` and executes
the bounded protocol in [`INTEGER_VM_V1.md`](../docs/INTEGER_VM_V1.md). The published AAR
includes armeabi-v7a, arm64-v8a, x86 and x86_64; consuming projects need no NDK. Building the
runtime itself uses NDK25.2.9519653 and CMake3.22.1 (32-bit API19, 64-bit API21). Consumer
rules retain the JNI class/method name. The desktop removes VM libraries when disabled and
retains only original native ABIs when enabled for an existing native application.

Java integer overflow, signed comparisons, shifts and division semantics are preserved;
division by zero throws ArithmeticException. Malformed programs, invalid slots/stack and
the 10-million-instruction limit throw IllegalStateException. Programs are reversibly
encoded and may still be reverse engineered. Host JNI and four-ABI ELF validation pass;
Android runtime, low-API devices and performance validation remain pending.
