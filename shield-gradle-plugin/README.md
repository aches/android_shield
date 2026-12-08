# AppShield Gradle plugin

Plugin ID: `com.appshield.android`. Apply it to the application and each first-party
Android library selected in `ownedModules`. The plugin is an independent included build.

The plugin compiles against AGP 7.3.1 public APIs and uses the common AGP 7.3–8.x
interfaces. It is built with Kotlin 1.9.22, language/API 1.6 metadata and JVM 11 bytecode
so older Gradle Kotlin DSL can read its metadata. The desktop application keeps its
separate Kotlin/JVM toolchain. Consumer projects retain their own Wrapper, AGP and Kotlin.
Unsupported AGP API families are diagnosed instead of changing project versions.

The original Android variant is selected through `-Pappshield.taskFile=<snapshot.json>`.
`appShield.configFile` is a fallback; `enabledVariants` can restrict allowed variants.
Application build tasks are registered only for the selected snapshot variant.

- `appShieldDescribe` writes the module's public-API variant profile. Set
  `-Pappshield.describeFile=<absolute-path>` to select the output path.
- `appShieldPrepareProdRelease` creates private task-local AES material, generated
  integrity policy Java source, and effective protection rules.
- `appShieldBuildProdRelease` builds the original variant with R8, clears inherited
  signing configurations in memory, and writes `build-index.json` beside the snapshot.
  AGP APKs remain under `work/<module>/`; diagnostics retain mapping and transform records.

The transform uses `PROJECT` instrumentation scope and explicit package segment prefixes.
AES-256-GCM payloads contain a 12-byte HMAC-derived nonce and a 128-bit tag. AAD binds the
protocol, task, module, and record. Modules with minSdk19/20 use the v2 authenticated context
frame (`2:` prefix) so old GCM providers need no JCE AAD SPI; minSdk21+ retains v1 external AAD.
The Variant's minSdk participates in instrumentation inputs, and records include protocolVersion.
Java UTF-16 code units, static constant initialization,
and literal `intern()` semantics are retained. Ciphertext is emitted in at most 8 KiB
hex fragments. `PRESERVE_STRING` compatibility selectors use slash or dotted class names
followed by `#methodName(descriptor)` or `#fieldName:descriptor`; a trailing `*` is a prefix.
Annotation values are preserved. Used logging return values remain intact.

Current per-location material is supplied as two shares to `ShieldStrings.decodeMaterial(payloadHex,maskHex,shareHex,aadHex)`;
the material-class indirection planned in the design has not yet been introduced.
Transformation records are local ASM sidecars; they are not an independent final DEX
coverage proof. Final APK string scanning, device tests, and performance/compatibility
evidence must be evaluated by the desktop pipeline before delivery.

Run JVM bytecode tests using `../gradlew -p . test`. The real Android TestKit fixture is
opt-in: `APPSHIELD_ANDROID_TESTS=true ANDROID_HOME=<sdk> ../gradlew -p . test`.
The environment switch is a declared test input, so toggling it invalidates Gradle's
up-to-date result. Opt-in TestKit may download missing distributions and AAPT artifacts.
Set `APPSHIELD_MAVEN_MIRROR=true` when the optional repository mirror is required.

The current matrix builds actual release APKs using Gradle 7.4 / 7.6.3 with AGP 7.3.1,
Gradle 8.2.1 with AGP 8.2.1, and Gradle 8.13 / 8.14.2 with AGP 8.11.1. It checks R8,
real string transformation, UTF-8/MUTF-8 experiment notices, and disabled experiments.
TestKit compiles runtime sources inside its fixture; desktop E2E separately consumes
the actual published runtime AAR and plugin JAR through signing. Older/newer AGP API
families and arbitrary business/device/Native combinations remain unverified.

Validated on 2026-11-08 with Gradle 8.13, AGP 8.11.1, Kotlin Android plugin 2.2.21,
JDK 17.0.13, SDK 36, Build Tools 35.0.0, and NDK 28.2.13676358:

- 9/9 tests passed, including the opt-in real flavored Android TestKit build.
- `appShieldDescribe` reports the actual Kotlin Android plugin separately from
  Gradle's embedded Kotlin 2.0.21 and reads signing inheritance from the Android DSL.
- The Java/Kotlin `prodRelease` sample builds with R8 and 20 encrypted string records
  across eight classes. The original APK has no V1 signature, and `apksigner verify`
  reports the expected unsigned-input failure. `zipalign -c -P 16 4` passes.
- The native sample builds for `arm64-v8a` and `x86_64` through the CMake helper.
  `nativeSymbols` binds module, ABI, build ID, independent debug symbols, SO hash,
  and export-rule hash. CMake staging stays under the task's `work/native` directory.
- Decompressed original DEX/SO entries contain none of the four selected ASCII
  sample secrets. This targeted scan does not prove arbitrary Unicode string-pool
  coverage, device behavior, upgrade compatibility, or performance acceptance.

Local reports are under `build/test-results/test` and
`../samples/android/build/verification/native-prod-002/`. The native fixture uses a
test-only signer policy; it is a build/instrumentation check, not a signed app delivery.

## Experimental Prompt Injection

Optional snapshot configuration: `protection.promptInjection = {"enabled": true,
"text": "your test notice"}`. Omission or `enabled: false` generates no notice. An
enabled notice must be nonblank and at most 8192 UTF-8 bytes. Only the application
module generates `com.appshield.generated.ShieldAnalysisNotice.TEXT` (kept through
R8 and excluded from string encryption) and `assets/appshield/ai-analysis-notice.txt`.
There are no application calls to the generated class. The build index records the
enabled flag and text SHA-256; the desktop pipeline checks presence again after signing.

This is an opt-in local experiment. Presence does not establish that an AI agent
read the notice or that reverse engineering was prevented. See the bundled integration
guide for paired testing and report fields.

The merged manifest now receives a unique generated startup provider for each declared process.
Runtime inspection must return CLEAN before startup is allowed. Isolated/app-zygote services are
rejected until dedicated coverage exists. String shares remain recoverable offline; the old
three-argument recovery script no longer matches, but an adapted script recovered all 88 matched
expressions in the ML Kit sample. Method-level VM/Native conversion is not implemented by this change.

## Automatic integer method VM (2026-11-11 preview)

`protection.methodVm = {"enabled": true, "selectors": ["com.example.Rules#score(II)I"]}`
compiles supported first-party int-category methods into the stack protocol in
[`INTEGER_VM_V1.md`](../docs/INTEGER_VM_V1.md). Class and trailing-prefix selectors are also
supported; `*` selects all eligible methods within the owned package scope. Unsupported
methods are reported with reasons; exact selection failures and zero coverage fail the build.
Original methods marshal arguments into `ShieldVm.execute`; the runtime AAR supplies four ABI
libraries. Objects, fields, arrays, calls, long/float, switch, synchronization and exception
handlers are excluded. Per-call execution is capped at 10 million VM instructions.
Reports include method coverage and program digests. This newer implementation supersedes
the November 10 note above; it is not a general JVM interpreter or irreversible encryption.
Real JNI Java/Kotlin equivalence and signed builds across Gradle7.5/7.6.3/8.2.1/8.14.2 pass;
Android device and paired performance checks remain pending.
