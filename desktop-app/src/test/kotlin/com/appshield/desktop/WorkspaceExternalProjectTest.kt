package com.appshield.desktop

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.*
import org.gradle.tooling.GradleConnector
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.io.path.*

/** Existing checkout smoke test; optional Native compilation uses a public snapshot without signing secrets. */
@EnabledIfEnvironmentVariable(named = "APPSHIELD_WORKSPACE_PROJECT", matches = ".+")
class WorkspaceExternalProjectTest {
    @TempDir lateinit var storage: Path

    @Test @Timeout(value = 15, unit = TimeUnit.MINUTES)
    fun `business project and external siblings configure entirely inside the automatic workspace`() = runBlocking {
        val original = Path.of(System.getenv("APPSHIELD_WORKSPACE_PROJECT")).toRealPath()
        val gradleHome = System.getenv("APPSHIELD_WORKSPACE_GRADLE_HOME").orEmpty()
        val settings = ProjectSettings(project = original.toString(),
            gradleHome = gradleHome, autoGradle = gradleHome.isBlank(),
            variant = System.getenv("APPSHIELD_WORKSPACE_VARIANT")?.takeIf { it.isNotBlank() } ?: "release",
            packages = System.getenv("APPSHIELD_WORKSPACE_PACKAGES") ?: "",
            promptInjection = System.getenv("APPSHIELD_WORKSPACE_PROMPT_INJECTION")?.toBooleanStrict() ?: true,
            ownedModules = System.getenv("APPSHIELD_WORKSPACE_MODULES") ?: "")
        val evidenceRoot = System.getenv("APPSHIELD_WORKSPACE_EVIDENCE")?.takeIf { it.isNotBlank() }?.let { Path.of(it) }
        val selected = resolveProjectGradle(original, settings.autoGradle, settings.gradleHome)
        val jdk = resolveProjectBuildJdk(original, settings.javaHome, true, selected.version)
        ShieldEngine(storage.resolve("client")).use { engine ->
            engine.describe(settings)
            val inspected = withTimeout(180_000) { engine.state.first { !it.busy && (it.profile != null || it.error != null) } }
            assertNull(inspected.error, inspected.logs.joinToString("\n"))
            val job = Files.createDirectories(storage.resolve("Application Support/workspace-job"))
            val workspace = try { ProjectWorkspace.create(original, requireNotNull(inspected.profile), settings, job, AutoIntegrationTools.locate()) {} }
                catch (failure: Exception) { cleanupProjectWorkspace(job); throw failure }
            val log = java.io.ByteArrayOutputStream()
            try {
                val nativeSnapshot = System.getenv("APPSHIELD_NATIVE_SMOKE_SNAPSHOT")?.takeIf { it.isNotBlank() }
                val arguments = mutableListOf("--init-script", workspace.initScript.toString(), "--no-configure-on-demand", "--no-configuration-cache",
                    "-Dorg.gradle.java.home=$jdk", "-Pappshield.workspaceFile=${workspace.manifest}")
                val tasks = mutableListOf("${settings.module}:appShieldDescribe")
                if (nativeSnapshot != null) {
                    val prior = reportJson.parseToJsonElement(Path.of(nativeSnapshot).readText()).jsonObject
                    atomicJson(job.resolve("snapshot.json"), buildJsonObject {
                        for ((key, value) in prior) put(key, value)
                        put("taskId", "native-smoke-${java.util.UUID.randomUUID()}")
                        put("projectDirectory", workspace.project.toString()); put("sourceSha256", workspace.sourceSha256)
                        put("dependencySha256", sha256(workspace.manifest))
                    })
                    arguments.add("-Pappshield.taskFile=${job.resolve("snapshot.json")}")
                    tasks.add("${settings.module}:externalNativeBuildRelease")
                }
                val connector = GradleConnector.newConnector().forProjectDirectory(workspace.project.toFile())
                if (selected.installation != null) connector.useInstallation(selected.installation.toFile()) else connector.useBuildDistribution()
                connector.useGradleUserHomeDir(selected.userHome.toFile()).connect().use { connection ->
                        connection.newBuild().forTasks(*tasks.toTypedArray())
                            .setJavaHome(jdk.toFile())
                            .withArguments(arguments)
                            .setEnvironmentVariables(System.getenv() + mapOf("ANDROID_HOME" to settings.sdk, "ANDROID_SDK_ROOT" to settings.sdk))
                            .setStandardOutput(log).setStandardError(log).run()
                    }
                workspace.verifySourceUnchanged()
                val integration = reportJson.parseToJsonElement(job.resolve("diagnostics/auto-integration.json").readText()).jsonObject
                assertTrue(integration.getValue("modules").jsonArray.any { it.jsonObject.getValue("path").jsonPrimitive.content == settings.module })
                val evidence = evidenceRoot?.resolve("configuration") ?: Path.of(System.getProperty("appshield.root"), "desktop-app/build/business-workspace-evidence")
                Files.createDirectories(evidence)
                atomicJson(evidence.resolve("project-profile.json"), requireNotNull(inspected.profile))
                Files.copy(workspace.manifest, evidence.resolve("workspace.json"), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                Files.copy(job.resolve("diagnostics/auto-integration.json"), evidence.resolve("auto-integration.json"), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                evidence.resolve("configuration.log").writeText(log.toString(Charsets.UTF_8))
                if (nativeSnapshot != null) {
                    val binaries = Files.walk(job.resolve("work")).use { paths -> paths.filter { it.isRegularFile() && it.extension == "so" }.toList() }
                    assertTrue(binaries.any { it.name == "libsentencepiece.so" }, log.toString(Charsets.UTF_8))
                    assertFalse(workspace.project.toString().any { it.isWhitespace() })
                    atomicJson(evidence.resolve("native-compilation.json"), buildJsonObject {
                        put("passed", true); put("jobPathContainsSpaces", true); put("sourcePathContainsSpaces", false)
                        put("scope", "NATIVE_COMPILATION_ONLY")
                        put("binaries", buildJsonArray { binaries.forEach { file -> add(buildJsonObject {
                            put("path", job.relativize(file).joinToString("/")); put("sha256", sha256(file))
                        }) } })
                    })
                }
                println("Business configuration-only workspace evidence: $evidence")
            } catch (error: Exception) {
                throw AssertionError(log.toString(Charsets.UTF_8), error)
            } finally { cleanupProjectWorkspace(job) }
            assertFalse(workspace.directory.exists())
            val application = requireNotNull(inspected.profile).getValue("modules").jsonArray.map { it.jsonObject }
                .single { it.getValue("path").jsonPrimitive.content == settings.module }
            val variant = application.getValue("variants").jsonArray.map { it.jsonObject }
                .single { it.getValue("name").jsonPrimitive.content == settings.variant }
            val minSdk = variant.getValue("minSdk").jsonPrimitive.int
            if (System.getenv("APPSHIELD_WORKSPACE_BUILD") == "true") {
                // Use a disposable test certificate; never open the business project's signing material.
                val keystore = storage.resolve("test.p12")
                val keytool = ProcessBuilder(jdk.resolve("bin/${executable("keytool")}").toString(), "-genkeypair", "-storetype", "PKCS12",
                    "-keystore", keystore.toString(), "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048", "-validity", "2",
                    "-dname", "CN=AppShield Business Test", "-storepass", "fixture-password", "-keypass", "fixture-password").redirectErrorStream(true).start()
                val keyOutput = keytool.inputStream.bufferedReader().readText()
                assertTrue(keytool.waitFor(30, TimeUnit.SECONDS), keyOutput)
                assertEquals(0, keytool.exitValue(), keyOutput)
                val before = sourceFingerprint(original)
                val password = "fixture-password".toCharArray()
                requireNotNull(engine.build(settings.copy(keystore = keystore.toString(), alias = "fixture",
                    packages = settings.packages.ifBlank { variant.getValue("applicationId").jsonPrimitive.content }), password)).join()
                password.fill('\u0000')
                val result = engine.state.value
                if (result.error != null && evidenceRoot != null) {
                    val failedEvidence = Files.createDirectories(evidenceRoot.resolve("failed-${requireNotNull(result.jobDirectory).fileName}"))
                    Files.walk(requireNotNull(result.jobDirectory)).use { paths -> paths.filter { it.isRegularFile() }.forEach { file ->
                        val relative = requireNotNull(result.jobDirectory).relativize(file)
                        if (relative.first().toString() == "diagnostics" || relative.toString() in setOf("snapshot.json", "state.json")) {
                            val target = failedEvidence.resolve(relative)
                            Files.createDirectories(target.parent)
                            Files.copy(file, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                        }
                    } }
                }
                assertNull(result.error, result.logs.joinToString("\n"))
                assertTrue(result.outputs.isNotEmpty())
                for (apk in result.outputs) {
                    ArtifactPipeline.verifyIntegrity(apk)
                    if (settings.promptInjection) assertTrue(ArtifactPipeline.verifyPromptInjection(apk, settings.promptInjectionText).getValue("markerPresent").jsonPrimitive.boolean)
                    val dump = ProcessBuilder(findBuildTools(Path.of(settings.sdk)).resolve(executable("aapt2")).toString(), "dump", "badging", apk.toString())
                        .redirectErrorStream(true).start()
                    val badging = dump.inputStream.bufferedReader().readText()
                    assertTrue(dump.waitFor(30, TimeUnit.SECONDS), badging)
                    assertEquals(0, dump.exitValue(), badging)
                    assertEquals(minSdk, Regex("(?m)^(?:minSdkVersion|sdkVersion):'(\\d+)'").find(badging)?.groupValues?.get(1)?.toInt(), badging)
                }
                if (minSdk < 24) assertTrue(result.logs.any { it.contains("Verified using v1 scheme (JAR signing): true") }, result.logs.joinToString("\n"))
                val buildJob = requireNotNull(result.jobDirectory)
                assertFalse(buildJob.resolve("workspace").exists())
                assertFalse(buildJob.resolve("workspace-location.json").exists())
                assertEquals(before, sourceFingerprint(original))
                val evidence = evidenceRoot?.resolve("protected") ?: Path.of(System.getProperty("appshield.root"), "desktop-app/build/business-build-evidence")
                Files.walk(buildJob).use { paths -> paths.filter { it.isRegularFile() }.forEach { file ->
                    val relative = buildJob.relativize(file)
                    if (relative.first().toString() in setOf("artifacts", "diagnostics") || relative.toString() in setOf("report.json", "report.md", "snapshot.json", "build-index.json")) {
                        val target = evidence.resolve(relative)
                        Files.createDirectories(target.parent)
                        Files.copy(file, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                    }
                } }
                atomicJson(evidence.resolve("validation.json"), buildJsonObject {
                    put("scope", "SIGNED_BUSINESS_BUILD"); put("minSdk", minSdk)
                    put("runtimeMinSdk", 19); put("sourceUnchanged", true); put("testCertificate", true)
                    put("workspaceCleaned", true); put("signedBusinessApk", true); put("deviceValidation", "NOT_RUN")
                })
                evidence.resolve("build.log").writeText(result.logs.joinToString("\n"))
                if (evidenceRoot != null) {
                    // Preserve this disposable identity for same-signer device tamper tests only.
                    val exported = evidenceRoot.resolve("test-signing.p12")
                    Files.copy(keystore, exported, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                    exported.toFile().setReadable(false, false)
                    exported.toFile().setReadable(true, true)
                }
            }
        }
    }
}
